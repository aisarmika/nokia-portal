# Nokia 3210 4G Pi Portal

A private, self-hosted, anti-doomscroll web portal for the **Nokia 3210 4G (2024)**
browser, running on a Raspberry Pi. Every page is plain HTML under 5 KB with no
JavaScript, and every action has a keypad shortcut.

```
┌ Pi Portal ─────────────────┐    1 News        RSS → clean text, paginated
│ 1 News                     │    2 Files       Pi → phone downloads (MP3s to the SD card)
│ 2 Files to phone           │    3 Upload      photo/video to the Pi, metadata stripped
│ 3 Send photo/video to Pi   │    4 Security    portal log, scanners, homelab health,
│ 4 Security                 │                  exploited vulns for your stack, sec news
│ 0 PANIC                    │    9 = Home · 0 = PANIC · * / # = prev / next page
└────────────────────────────┘
```
The home screen lists only modules that are set up. Optional modules (Spotify remote,
Messages, Maps, Threads) appear in the menu once configured.

YouTube was removed in Dec 2026. On the real phone, Opera's servers fetched each live
stream themselves and dropped it after ~44 s, and the phone has its own YouTube app.

## Architecture

```
               HTML (always)                                   ┌─ app (FastAPI, uid 1000, read-only rootfs)
Nokia ─4G─▶ Opera Mini proxy (AS39832/21837) ─TLS─▶ Caddy :443 ─┤   edge filter → rate limit → session/TOTP
  │                                                (RSA cert,   │   ffmpeg, /data
  └──────── media (native player, direct) ─TLS──▶   no-query    ├──▶ icecast ◀── spotify (librespot)  [profile]
                                                    logs)       └──▶ whatsapp (whatsmeow REST)         [profile]
```

- **Ingress:** either a router port forward to Caddy, or Tailscale Funnel
  (`docker-compose.funnel.yml`). With Funnel, tailscaled hands Caddy the raw TLS stream
  plus a PROXY v2 header carrying the real client IP. Caddy accepts that header only
  from tailscaled.
- **Caddy** sets `X-Forwarded-For` to the IP that connected (an Opera node or the
  phone). It forwards what that peer claimed as `X-Orig-Forwarded-For`.
- **The app** trusts `X-Orig-Forwarded-For` only when the connecting IP belongs to an
  Opera ASN. It also trusts `X-Forwarded-For` only from Caddy's fixed address
  (172.30.0.10), not from the Docker gateway.
- **Networks:** `edge` connects Caddy and the app. `backend` is internal (no
  internet) and holds Icecast, which is never published.

## Status

| Module | State |
|---|---|
| TOTP login, server-side sessions, step-up, panic, single-claim media links | **Working** (unit + integration tested) |
| Opera/carrier edge filter | Unit-tested with simulated Opera/carrier IPs; ASN data checked against the real DB-IP database. **Not yet tested from a real Nokia**: see [Open questions](#open-questions-test-on-the-phone) |
| News, uploads with metadata stripping | **Working** (tested end-to-end behind Caddy; news used daily on the Nokia) |
| Spotify relay | Relay tested; controller needs your Spotify app + Premium |
| Telegram, WhatsApp, Maps, Threads | Implemented against the documented APIs; need your credentials (not tested live) |

---

## 1. Raspberry Pi deployment

**Hardware:** a Pi 4 (4 GB) or Pi 5 with a 64-bit OS. An SSD is strongly recommended
over an SD card for the media cache.

```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER && newgrp docker

git clone <this repo> /srv/nokia-portal && cd /srv/nokia-portal
./scripts/setup.sh          # data dirs, .env with a fresh TOTP secret, ASN database
nano .env                   # set PORTAL_DOMAIN and ACME_EMAIL
docker compose up -d --build
docker compose exec app python -m portal.cli totp-setup   # scan the QR into your authenticator
docker compose exec app python -m portal.cli check
```

**Reachability: pick one.**

*A. Tailscale Funnel (no router changes; works behind CGNAT and double NAT).* Free on
Tailscale's Personal plan. Tailscale's relays only pass encrypted bytes. TLS ends in
Caddy on the Pi, and the real client IP arrives via the PROXY protocol, so the Opera and
carrier filter works unchanged.
1. Create a free account at https://login.tailscale.com/start.
2. In `.env`, set:
   ```
   COMPOSE_FILE=docker-compose.yml:docker-compose.funnel.yml
   PORTAL_TS_HOSTNAME=nokia
   ```
3. Run `docker compose up -d tailscale`, then `docker compose logs tailscale`. Open the
   login link it prints, then approve Funnel and HTTPS when the admin page asks.
4. Run `docker compose exec tailscale tailscale status --json | grep -m1 DNSName`. That
   gives `nokia.<tailnet>.ts.net`; put it in `.env` as `PORTAL_DOMAIN`.
5. Run `docker compose up -d`. Caddy gets the `*.ts.net` certificate from Tailscale.
   It's usually ECDSA; the cipher list covers both RSA and ECDSA.

Funnel only offers port 443 and has unpublished bandwidth limits. The portal's 96–200
kbps streams are well inside them.

*B. Router port forwards.*
1. Point a DNS name at your home IP. Dynamic DNS such as DuckDNS works.
2. Forward TCP 80 and 443 on your router to the Pi. Port 80 is needed for the Let's
   Encrypt HTTP challenge and redirects.
3. This doesn't work behind CGNAT; use A instead. Avoid tunnels that terminate HTTPS
   at a third party (e.g. Cloudflare Tunnel) if privacy is the goal.

**Logging in on the phone:**
1. Bookmark `https://DOMAIN/login`.
2. Type the 6-digit code from your authenticator app and press **5 OK**.
3. You stay logged in for **30 days**, also across restarts and updates. Nothing secret
   is ever in a URL.

**No authenticator phone at hand?** Make backup codes once and keep them on paper:
`docker compose exec app python -m portal.cli recovery-codes`. Each 10-digit code
works once instead of the 6-digit code (login and step-up). Running it again replaces
the whole set. You can also add the same TOTP secret to a second authenticator (e.g.
Bitwarden on your PC).

**Monthly:** refresh the ASN database with a cron job:
```
0 4 2 * * /srv/nokia-portal/scripts/update-asn-db.sh
```

## 2. Security model (Opera proxy assumed)

### What Opera can and cannot see
Opera Mini renders pages **on Opera's servers**. They terminate TLS to your Pi, so
Opera sees every page, every form post (including the 6-digit codes, messages and
uploaded photos) and holds your session cookie. **No server-side setting can change
that.** `HttpOnly` doesn't hide a cookie from the proxy that *is* the browser. What
this design does is make everything Opera sees short-lived and hard to reuse:

| What Opera sees | Why it is of little use to anyone who copies it |
|---|---|
| 6-digit TOTP code | Expires within 30–90 s and is **single-use**. The last accepted time step is persisted, so a replay fails even after a restart. |
| Session cookie | Lives **2 h**, never extended. Bound to a hash of your carrier subnet (/16) plus User-Agent. Used from anywhere else, it is **destroyed**, not just refused. Killed by Panic. |
| Pages, messages, upload forms | Sent with `Cache-Control: no-store, no-cache, must-revalidate, private`, `Pragma: no-cache` and `Expires: 0` on **every** response. Opera *should* not store them; that can't be enforced. |
| Media play links | Must be used within **60 s**. The first phone network (/16) to use one owns it; any other network gets 404. Panic voids all of them. On this phone Opera fetches media itself, so Opera sees these streams too. |
| Uploaded photos/videos | Pass through Opera. Location metadata is stripped on the Pi, which doesn't help in transit. For sensitive media use [Bluetooth](#5-bluetooth-photo-transfer-obex-zero-mobile-data). |

### Layers
| Layer | What it does |
|---|---|
| **Edge filter** | **HTML** is allowed only if the connecting IP belongs to an Opera ASN (AS39832, AS21837 or your extra CIDRs) **and** the phone IP Opera reports belongs to a Malaysian carrier ASN. **Media** is allowed only if the connecting IP itself is a Malaysian carrier IP (the native player connects directly). Everything else gets `403`. Optionally, Caddy can silently drop it first (below). With no ASN data the filter fails **closed**. |
| **TOTP login** | `/login` form, numeric input, RFC 6238 (works with Google Authenticator, Bitwarden, Aegis). Codes are single-use. **3 wrong codes → that phone IP is banned for 15 min.** The ban follows the phone's carrier IP, **not** the Opera node: banning a shared Opera proxy would ban you too, and Opera load-balances anyway. A global ceiling (20 wrong codes per 15 min from all IPs) stops distributed guessing, at the cost that an attacker could temporarily lock you out. Set `PORTAL_LOGIN_GLOBAL_FAIL_LIMIT=0` to disable it. |
| **Sessions** | Random 256-bit ID in a `__Host-sid` cookie (`HttpOnly; Secure; SameSite=Strict; Max-Age=7200`). The server stores only its SHA-256 and keeps sessions **in memory**, so a restart logs everyone out. Every login issues a new ID. |
| **Tier 1** | `/news`, `/maps`, `/spotify` (not in your list; I treated playback control as low risk), plus home: a session is enough. |
| **Tier 2** | `/chat`, `/threads`, `/upload`: you must have entered a code in the **last 15 minutes**, or you're sent to `/login/step-up`. Logging in counts as fresh. Each step-up needs a new code. |
| **Panic (key 0)** | A button on every page. It kills **all** sessions, all media links and all running streams immediately. Out-of-band equivalent over SSH: `docker compose exec app python -m portal.cli panic`. Restarting the app has the same effect. |
| **CSRF** | Per-session random token on every POST, on top of `SameSite=Strict`. |
| **Rate limits** | 30 req/min per phone IP for pages, 120/min for media. |
| **Headers** | Strict CSP (no scripts at all), `no-referrer`, `nosniff`, `DENY` framing, HSTS, plus the no-cache set above. |
| **Logs** | Caddy and the app never log query strings (media tokens, searches), cookies or `X-Forwarded-For`. The app logs the phone IP and whether the request came via Opera. |
| **Containers** | The app runs as **uid/gid 1000:1000** with `cap_drop: [ALL]`, `no-new-privileges`, a read-only rootfs, and pids/memory limits. |

> **About uid 1000:** on Raspberry Pi OS, uid 1000 is normally your own login user,
> often in the `sudo` and `docker` groups. If someone ever escaped the container they
> would land as that user. A dedicated uid is safer: set `PORTAL_UID=10001` and
> `PORTAL_GID=10001` in `.env`, re-run `scripts/setup.sh`, then
> `docker compose up -d --build`.

### Carrier ASNs (checked against RIPE registry data, Dec 2026)
Opera: **39832**, **21837**. Malaysia:

| Carrier | ASNs |
|---|---|
| Maxis | 9534 |
| CelcomDigi | 10030, 4818, 10081 |
| U Mobile | 38466 |
| Yes (YTL) | 45960 |
| Unifi Mobile (TM) | 4788 |

An ASN means "this company's network", **not** "mobile". TM's AS4788 also carries
Unifi home fibre, and Maxis fibre shares AS9534. Override the lists with
`PORTAL_CARRIER_ASNS` and `PORTAL_OPERA_ASNS`, or add ranges with `*_CIDRS`. To see
which ASNs your phone actually uses, look at refused requests with
`docker compose logs app | grep edge`.

### Optional: silent drop at Caddy
```bash
docker compose exec -T app python -m portal.cli edge-cidrs > deploy/caddy/edge-allow.caddy
docker compose restart caddy
```
Caddy then closes the connection without any response for IPs outside the Opera and
carrier ranges (about 200 CIDRs), before the app ever sees them.
`scripts/update-asn-db.sh` regenerates the list monthly.

### Observed on a real Nokia 3210 4G (Dec 2026, U Mobile)
1. **Opera Mini proxies every page.** All page requests arrived from Opera's
   AS39832 (e.g. 141.0.9.x), and the phone's U Mobile IP (AS38466) was in
   `X-Forwarded-For`. Login, home, news and Spotify pages all passed the filter.
2. **Opera's servers fetch media themselves.** Selecting a play link did *not* hand it
   to the native player directly; the request came from an Opera node. So
   `PORTAL_MEDIA_ALLOW_VIA_OPERA=true` is needed (now the `.env.example` value). Media
   then also passes through Opera, and the filter still requires the phone's IP to be a
   Malaysian carrier's.
3. **The carrier rotates the phone's IP within minutes** (27.125.250.42 → .216 in 90 s).
   Sessions and claimed media links are bound to the /16, so this is harmless. If you
   are logged out unexpectedly, the log shows `session cookie presented from a
   different subnet/User-Agent`. Then widen `PORTAL_SESSION_BIND_V4_PREFIX` or set
   `PORTAL_SESSION_BIND_UA=false`.
4. **Audio: downloaded files play, live streams don't.** Opera offers every audio or
   playlist link as a download. A live stream (Spotify relay, test tone) can't finish
   downloading, and the phone has no app for `.m3u`/`.pls` playlists. A finished MP3
   file (with a known length), saved to *Phone memory → Audio*, plays fine in the
   music player. So audio features must serve whole files (e.g. podcast episodes),
   not streams.

## 3. Modules

### News (1)
- Edit `config/feeds.toml` (max 8 feeds per group) and run `docker compose restart app`.
  Feeds with `group = "security"` appear under Security → Security news instead.
- The top 10 headlines are cached for 30 min; `#` refreshes.
- Articles are extracted with trafilatura (no ads, images or scripts) and split into
  ~1,600-character pages. Use `*`/`#` to page.
- Some sites block automated fetches (The Hacker News did during testing). For those
  the portal shows the RSS summary and labels it "Summary only".

### Files to phone (2)
Copy files into `data/to-phone/` on the Pi; the Nokia lists them and downloads one at a
time. This is how to get music onto the SD card without a cable (tested Dec 2026: a
finished MP3 downloaded through Opera saves to Audio and plays).
- **From your PC:** `scripts/to-phone.sh song.mp3 more/*.mp3` (scp over SSH; set
  `PI=user@host` if needed). It copies under a hidden `.part` name and renames when done,
  so half-copied files never show up.
- **Download:** open a file, then **1 Download to phone** (a single-claim link: start
  within 60 s; after that it only works from the phone's network). Save music to Audio.
- **Safety:** only regular files directly in the folder are listed: no symlinks,
  subfolders, dotfiles or `.part` files. Everything downloads as an attachment, and
  anything that isn't audio/video/image/PDF/text is sent as `application/octet-stream`,
  so a stray HTML file can never run as a page on the portal.
- **2 Delete from Pi** removes a file once it's on the phone.

### Security (4)
Nothing here needs step-up: it's read-only apart from ending sessions. Opera can read
these pages like any other (IPs, login times, lab status).
1. **Portal log:** logins, wrong codes, lockouts, backup codes used, step-ups, Panic and
   cookies replayed from another network (session killed). Wrong codes, lockouts,
   backup codes and hijacks count as *alerts* and show on the home screen for 24 h.
   **Sessions** lists every logged-in browser (network, User-Agent, last seen) with an
   *End* button each.
2. **Scanner watch:** every request the edge filter refused: top IPs with ASN owner
   and their most-probed paths, the most-probed paths overall, the latest hits, and
   7 days of counts. Capped at 400 IPs / 200 paths, saved to `data/seclog.json` at most
   every 30 s. (If you enable the Caddy silent drop, Caddy refuses scanners before the
   app sees them, so this list goes quiet.)
3. **Homelab health:** written every 5 min by `scripts/host-health.py`, run from your
   Pi user's crontab (no sudo; uses the `docker`, `adm` and `video` groups). Install
   once: `bash scripts/install-health-cron.sh`. It is read-only and shows:
   - Power: under-voltage/throttling, now and since boot.
   - Temperature, disk, RAM, load and uptime.
   - Pending (security) updates and whether a reboot is required.
   - Whether `harden-pi.sh` has been applied: auto updates, SSH drop-in, LAN-only firewall.
   - Failed and successful SSH logins in the last 24 h.
   - Every container's state; one that exited cleanly (code 0) counts as OK.
   - Pi-hole query and block counts, plus the top blocked domains.
   - Uptime Kuma monitor states.
4. **Exploited vulns:** CISA's Known Exploited Vulnerabilities catalogue (bugs attackers
   are using now; refreshed every 6 h, cached in `data/cache/kev.json`) matched against
   `config/stack.toml`: your work stack (CI/CD, containers/k8s, cloud/identity, network
   edge, web/runtime, data/ops, home lab). Entries added since you last opened the list
   are marked NEW and counted on the home screen. **CVE lookup** accepts keypad input
   (`2024 3094`, `20243094`) and adds FIRST's EPSS (chance of exploitation in the next
   30 days) and NVD's CVSS score.
5. **Security news:** MyCERT, CISA advisories, SANS ISC, Kubernetes CVEs, AWS security
   bulletins, Krebs, Schneier (edit in `config/feeds.toml`).

### Spotify remote (optional), Premium required
**The Nokia can't play Spotify** (tested: live streams never finish downloading, and the
phone has no playlist app). With Premium, it can act as a **remote** for Spotify playing
on another device: search, play, pause and skip on your PC, TV or a speaker on the Pi.
The steps below set up the Pi as a Spotify Connect device; the Icecast relay is only
useful for players other than the Nokia.

1. Create an app at developer.spotify.com. Add the redirect URI
   `http://127.0.0.1:8888/callback`, then set `PORTAL_SPOTIFY_CLIENT_ID/_SECRET`.
2. Build and log in the librespot device once. Compiling takes 20–40 min on a Pi 4.
   ```bash
   docker compose --profile spotify build
   docker compose --profile spotify run --rm -it spotify login   # paste the redirect URL; Ctrl-C after "Authenticated"
   ```
3. Authorise the controller:
   `docker compose run --rm -it app python -m portal.cli spotify-login`
4. Start it: `docker compose --profile spotify up -d`
5. On the phone, search with **2**, then play; **6 Move playback to Pi** switches the
   output device. Panic cuts the relay.

### Messages (optional)
- **Telegram (recommended):**
  1. Get an API ID and hash at my.telegram.org and put them in `.env`.
  2. Run `docker compose run --rm -it app python -m portal.cli telegram-login`.

  The inbox shows unread chats only (`#` toggles all chats). Broadcast channels are
  hidden and media shows as `[photo]` etc., never downloaded. Opening a chat marks it read.
- **WhatsApp (optional, at your own risk):**
  - **Ban risk:** unofficial clients break WhatsApp's ToS and accounts can be banned.
  - Uses the self-hosted
    [go-whatsapp-web-multidevice](https://github.com/aldinokemal/go-whatsapp-web-multidevice)
    whatsmeow bridge. Setup:
    1. Run `docker compose --profile whatsapp up -d`.
    2. Pair through an SSH tunnel, `ssh -L 3000:127.0.0.1:3000 pi`, then open
       `http://localhost:3000` with the basic-auth credentials from `.env`.
    3. Set `PORTAL_WHATSAPP_URL=http://whatsapp:3000`.
    4. Remove the `ports:` line from the compose file after pairing.

### Maps (optional)
- Set `PORTAL_ORS_API_KEY` (free key from openrouteservice.org).
- Type the origin and destination (the phone has no GPS). Choose car, walk or bike.
- You get numbered text steps, 10 per page. Geocoding is biased to `PORTAL_MAPS_COUNTRY=MY`.
- **Optional 240×240 JPEG route map:** set `PORTAL_MAPS_STATIC=true` and
  `PORTAL_MAPS_TILE_USER_AGENT="NokiaPortal/1.0 you@example.com"`. The OSM tile policy
  requires an identifying User-Agent. Tiles are cached for 7 days.

### Threads (optional)
- **Setup:** create a Meta app with the Threads use case. It needs these scopes:
  `threads_basic`, `threads_content_publish`, `threads_read_replies`,
  `threads_manage_replies`. Put a **long-lived** token in `PORTAL_THREADS_ACCESS_TOKEN`.
- **Token refresh:** the token auto-refreshes every 30 days into `data/threads/`.
  To force it: `docker compose exec app python -m portal.cli threads-refresh`.
- **Features:** compose posts (`#` Post), list your own posts, and open one to read or
  answer its replies. There is no feed. This is Tier 2: it needs a fresh code every 15 min.

### Game Boy (optional)
- **Setup:** copy a `.gb`/`.gbc` file you are entitled to use into `data/roms/` on the Pi
  (group-writable, like the other data dirs). "Game Boy" then appears on the home menu.
  `tests/gbrom.py` builds a home-made test game (`python tests/gbrom.py portal-test.gb`):
  the D-pad scrolls a line and A/B switch colours.
- **How it works:** PyBoy runs on the Pi, and the phone sees a 240×216 PNG of the screen.
  This Opera Mini ignores `accesskey` (checked on the real phone), and moving the cursor scrolls
  the page if it is taller than the display. So the game page is only the screen plus two rows of
  links, reached with the scroll key: `← ↑ ↓ → A B` and `Start Sel Wait ×4 Type Home`
  (no title bar or PANIC footer on this page). `×4` repeats the last move 4 times. `Type` opens a
  box for many moves at once: `2 4 6 8` D-pad, `5` A, `1` B, `3` Start, `7` Select, `0` wait 1 s,
  so `6666` walks 4 tiles right (up to 20 keys per Go). In the phone's Edit screen, **hold** a key
  to type its digit.
  One key holds the button (18 frames for the D-pad, which is about one tile), then lets the
  game run 0.5 s.
- Every link and Go carries a one-time nonce, so an Opera re-send never presses twice.
- **Saving:** position is saved to `data/gb/<game>.state` after 5 s without a press
  (saving takes about 0.5 s on a Pi 3, so it never runs inside a press). The battery save
  (in-game SAVE) is written to `data/gb/<game>.ram` when the game unloads: after 30 min idle,
  on switching games, or on shutdown.
- With more than one game, the menu item always opens the list (the loaded one is marked "playing now"). Only one game is loaded at a time.

### Live Game Boy on Cloud Phone (optional)
Smooth play with real keys. Cloud Phone (CloudMosa's cloud apps on the 3210 4G) runs a full
browser in the cloud and passes every key press, including holding a key. The Pi runs the
game in real time and streams the screen to it over a WebSocket (`/cp/ws`). That is up to
20 frames/s, sent only when the picture changes, at 1-3 KB per frame.
- **Keys:**
  - D-pad or `2 4 6 8`: move (hold to keep walking)
  - OK or `5`: A
  - right soft key, `1` or `*`: B
  - left soft key, `3` or `#`: Start
  - `7` or `9`: Select
  - `0`: 2× speed
  - red key: exit
- **Pause:** after 2 min without a key it pauses, which saves CPU, data and the screen;
  any key resumes. Saves work as in the Opera version. A newer screen takes over from an
  older one, and PANIC or ending the session also stops the stream.
- **Security:** CloudMosa's servers (`PORTAL_CLOUDPHONE_CIDRS`, published ranges) are allowed
  only for `/cp` and `/login`. When they forward the phone's IP, it must be a Malaysian
  carrier IP. Seen live: CloudMosa opens WebSockets from its own servers *without* the
  phone's IP, and not every request carries it. So:
  - Cloud Phone sessions are bound to "via CloudMosa" plus the User-Agent, not to the
    phone's subnet. A cookie replayed via Opera or with another UA is still killed.
  - The WebSocket authenticates with a one-time ticket from `GET /cp/ticket`: single use,
    60 s, dies with the session. The query string is kept out of logs.
  - It also gets the edge, rate-limit and Origin checks.
  CloudMosa sees the game screen and your keys, as Opera sees pages.
- **Setup:**
  1. On the Pi, set `PORTAL_CLOUDPHONE_ENABLED=true` in `.env`, then run `docker compose up -d`.
  2. Register free at the Cloud Phone developer portal (developer.cloudfone.com links to it)
     with your email.
  3. Add a widget. Name: `Game Boy`. URL: `https://<PORTAL_DOMAIN>/cp/`.
     Icon: `deploy/cloudphone/icon.png` (80×80).
  4. Add your phone's IMEI as a test device. Dial `*#06#` to see it.
  5. On the phone, open Cloud Phone. Press the left soft key for Settings, then About,
     then press the left soft key 7 times and confirm Developer Mode.
  6. Close and reopen Cloud Phone. The widget appears at the bottom with a wrench icon.
     Log in with your 6-digit code once (hold a key to type its digit); the session lasts 30 days.
- **If it says Forbidden:** check `docker compose logs app | grep -i "cloud phone"`. A new
  CloudMosa range shows as "cloud phone from unlisted range". Add it to
  `PORTAL_CLOUDPHONE_CIDRS`. That setting replaces the defaults, so list them all.
- **Browser test:** `.venv/bin/python tests/e2e_cloudphone.py` drives headless Firefox through
  login, the game list, held keys, A/B, the back key, 2× speed, keypad digits, a phone that
  sends no keyup, and the 240×320 fit.

### Upload (3), Tier 2
- **Form:** a standard `multipart/form-data` form, so the Nokia's file picker works.
- **Streaming:** the body is parsed while it arrives and written straight to disk, never
  buffered in RAM. The CSRF field must arrive **before** the file, so forged uploads are
  rejected before any data is written.
- **Type check:** **magic bytes** on the first 32 bytes. Only **JPEG, MP4 and 3GP**
  are accepted, whatever the filename or MIME type claims.
- **Metadata stripping:**
  - **JPEG:** EXIF (including GPS), XMP, IPTC and comments are removed
    **losslessly**. The image data is copied byte for byte. If the photo has an EXIF
    rotation, it is applied to the pixels and the file is re-encoded once, so the
    photo isn't sideways after stripping.
  - **MP4/3GP:** remuxed with ffmpeg (`-c copy`, no quality loss), dropping all
    container metadata (location, device, dates), chapters and data tracks.
  - **Checks:** a file that fails to decode or remux is rejected. Images over
    40 MP are refused (decompression-bomb guard).
- **Storage:** `data/uploads/YYYY-MM/<uuid4>.<ext>`, mode `0640`, owned by the app
  user. Nothing is ever served back over HTTP. Limit 25 MB (Caddy 26 MB body, enforced
  again while streaming), with a free-disk floor.

## 4. TLS (1.2 + 1.3)

**Caddy (default),** configured in `deploy/caddy/Caddyfile`:
- `protocols tls1.2 tls1.3`.
- An **RSA-2048** certificate (`key_type rsa2048`), because older embedded TLS stacks
  often lack ECDSA.
- A broad list of ECDHE-RSA cipher suites, including AES-CBC as a last resort.

Test from a PC:
```bash
openssl s_client -connect $DOMAIN:443 -tls1_2 </dev/null | grep -E "Protocol|Cipher"
openssl s_client -connect $DOMAIN:443 -tls1_3 </dev/null | grep -E "Protocol|Cipher"
```

**Nginx (alternative):** `deploy/nginx/portal.conf` provides equivalent TLS settings,
upload limits, unbuffered streaming and a redacted log format. It also includes the
**`X-Orig-Forwarded-For`** header the edge filter needs. Use it with certbot
(`--key-type rsa`):
1. Remove the `caddy` service.
2. Publish the app on `127.0.0.1:8000`.
3. Set `PORTAL_TRUSTED_PROXIES` as described in that file.

## 5. Bluetooth photo transfer (OBEX, zero mobile data)

Receive photos sent over Bluetooth from the Nokia's gallery (**Share → Bluetooth**)
straight into the upload folder:

```bash
sudo apt install obexpushd bluez
sudo useradd --system --no-create-home obex
sudo mkdir -p /srv/nokia-portal/data/uploads/bluetooth
sudo chown obex:1000 /srv/nokia-portal/data/uploads/bluetooth   # group = PORTAL_GID && sudo chmod 2770 /srv/nokia-portal/data/uploads/bluetooth

# BlueZ 5 needs the legacy SDP interface for obexpushd: add --compat to bluetoothd
sudo systemctl edit bluetooth   # [Service]\nExecStart=\nExecStart=/usr/libexec/bluetooth/bluetoothd --compat
sudo systemctl restart bluetooth
sudo sdptool add --channel=9 OPUSH

sudo cp deploy/obex/obexpushd.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now obexpushd
bluetoothctl   # power on / discoverable on / pairable on / pair <nokia MAC> / trust <nokia MAC>
```

Flags differ slightly between obexpushd versions, so check them with `obexpushd -h`.
Bluetooth transfers skip the magic-byte check and metadata stripping (they never touch the portal or Opera). Only pair devices you own.

## 6. Operations

```bash
docker compose logs -f app                      # phone IP, opera/direct, path, status
docker compose logs app | grep -E "edge refused|PANIC|TOTP|session cookie"
docker compose exec app python -m portal.cli panic         # kill switch from SSH
docker compose exec app python -m portal.cli totp-setup --new   # rotate the TOTP secret
docker compose build --pull app && docker compose up -d    # update Python packages, ffmpeg
./scripts/update-asn-db.sh                                  # monthly
tar czf backup.tgz .env data/telegram data/spotify data/threads data/librespot data/uploads
```

**If you lose the authenticator:**
1. SSH to the Pi.
2. Run `docker compose exec app python -m portal.cli totp-setup --new`.
3. Put the new secret in `.env`.
4. Run `docker compose up -d`.

**Tests:**
```bash
cd app && python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/pytest -q
```
The 129 tests cover:
- **Login:** RFC 6238 test vector, single-use codes, 3-strike ban and its expiry, the
  global ceiling, cookie flags, 30-day expiry, sessions surviving restarts (and Panic
  wiping them), backup codes (single-use, lockout, step-up), subnet/User-Agent binding, new session ID
  per login, open-redirect guard, rate limits.
- **Step-up and panic:** 15-min Tier 2 expiry, panic (button and CLI) killing
  sessions, links and streams.
- **Edge filter:** Opera + carrier allowed; direct HTML, foreign IPs, spoofed
  `X-Orig-Forwarded-For` and untrusted peers refused; media direct-only; fail-closed;
  ASN lookups.
- **Media links:** claimed by the first network (/16), expire after 60 s, bound to their
  path.
- **Uploads:** lossless EXIF/GPS strip, rotation baked in, PNG/MOV/corrupt files
  refused, CSRF ordering, size limits, 0640 permissions.
- **News:** feeds, article extraction and pagination, security feed group.
- **Security:** scanner tracking (caps, sanitising, persistence), event log (wrong code,
  lockout, backup code, hijack, Panic), ending sessions (CSRF, own session), health
  decoding (power bits, stale data, container states), KEV parsing, whole-word stack
  matching, NEW markers, cache fallback, keypad CVE lookup, EPSS/NVD enrichment.
- **Files to phone:** single-claim downloads, attachment + safe content types, symlinks,
  dotfiles, partial copies and traversal refused, delete.
- **Every screen:** < 5 KB (also with worst-case data: 400 scanner IPs, 200-char file
  names, 20 containers), unique keypad keys, with 0 (PANIC) and 9 (Home); the menu
  shows only configured modules.

## Project layout

```
docker-compose.yml        app + caddy; profiles: spotify (librespot+icecast), whatsapp
docker-compose.funnel.yml optional Tailscale Funnel ingress (no port forwards needed)
.env.example              all settings (scripts/setup.sh generates secrets)
scripts/                  setup.sh, update-asn-db.sh (DB-IP ASN Lite, monthly), harden-pi.sh,
                          host-health.py + install-health-cron.sh, to-phone.sh (PC → Pi)
config/feeds.toml         RSS feeds (≤ 8 per group: news, security)
config/stack.toml         your stack, for the exploited-vulnerability watch
deploy/caddy/Caddyfile    TLS 1.2/1.3, RSA cert, X-Orig-Forwarded-For, optional silent drop, log redaction
deploy/nginx/portal.conf  Nginx alternative
deploy/icecast/           internal-only Icecast image
deploy/spotify/           librespot (built from source) → ffmpeg → Icecast
deploy/obex/              obexpushd systemd unit
app/Dockerfile            python:3.12-slim + ffmpeg + tini, uid PORTAL_UID (default 1000)
app/portal/
  main.py                 app factory + lifespan
  config.py               PORTAL_* settings (pydantic)
  cli.py                  totp-setup, panic, edge-cidrs, check, telegram/spotify login, threads-refresh
  templating.py           Jinja env, CSRF form dependency, filters
  security/               totp, sessions (store, lockouts, media links), edge (Opera/carrier),
                          middleware (filter → limit → auth → tiers → headers), ratelimit
  services/               news, media (live-relay registry), uploads, tophone, seclog,
                          health, vulns (CISA KEV + EPSS + NVD), spotify,
                          messaging/{telegram,whatsapp}, maps, threads, http (SSRF-safe)
  routers/                one per module
  templates/              240x320 HTML, inline CSS, accesskeys
app/tests/                pytest suite
```
