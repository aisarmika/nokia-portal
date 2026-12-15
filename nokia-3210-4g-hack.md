\# Project: Anti-Doomscroll Private Feature-Phone Hub ("Nokia 3210 4G Pi Portal")

\#\# 1\. Project Overview & Goal  
Build a 100% private, self-hosted web portal and media proxy running on a Raspberry Pi (ARM64/Linux) designed specifically for the \*\*Nokia 3210 4G (2024 edition)\*\* native Opera browser over 4G cellular data.   
\- \*\*Primary Objective:\*\* Replace smartphone doomscrolling with a distraction-free, low-bandwidth utility portal while keeping all user data, credentials, and media strictly self-hosted (no third-party cloud rendering proxies).  
\- \*\*Target Client Constraints:\*\*   
  \- Screen Resolution: \`240x320\` pixels (portrait), physical D-pad \+ numeric keypad (\`0-9\`).  
  \- Browser: Embedded Opera Mini / S30+ browser (limited JS/CSS support, low RAM, high latency on heavy pages).  
  \- UI Requirement: Sub-5KB pure semantic HTML1.0/HTML5 with inline minimal CSS, zero external fonts/scripts, and physical keypad \`accesskey="1"\` through \`accesskey="9"\` shortcuts on every menu item and action.

\#\# 2\. System Architecture & Security Requirements  
\- \*\*Backend Framework:\*\* Python 3.11+ with \*\*FastAPI\*\* (or \*\*Flask\*\*) \+ Jinja2 templates, containerized via \*\*Docker & Docker Compose\*\*.  
\- \*\*Reverse Proxy / TLS:\*\* \*\*Caddy\*\* or \*\*Nginx\*\* configured to support both TLS 1.2 and TLS 1.3 (for compatibility with the Nokia's embedded TLS stack).  
\- \*\*Authentication & Hardening (Cybersecurity Focus):\*\*  
  \- High-entropy URL path/query token authentication (e.g., \`/u/\<SECRET\_TOKEN\>/...\`) setting an \`HttpOnly\`, \`Secure\`, \`SameSite=Strict\` session cookie so the user does not have to type complex passwords on a T9 keypad.  
  \- Strict rate limiting (e.g., 30 req/min per IP) and IP/ASN allowlisting support for Malaysian mobile carriers.  
  \- Non-root Docker containers, read-only root filesystems where possible, and strict input sanitization.

\#\# 3\. Core Feature Modules (MVP)

\#\#\# Module 1: Home Launcher (\`/\`)  
\- Numbered D-pad menu (\`1\` to \`7\`) with \`accesskey\` attributes:  
  1\. News (RSS)  
  2\. YouTube (Audio/Video Search)  
  3\. Spotify (Stream & Controller)  
  4\. Messages (WhatsApp/Telegram Bridge)  
  5\. Maps (Turn-by-Turn Text Directions)  
  6\. Threads (Post & Reply Only)  
  7\. Upload Media (Camera Roll Backup)

\#\#\# Module 2: Distraction-Free RSS News (\`/news\`)  
\- Fetch and cache top 10 daily headlines from configurable RSS feeds (e.g., Malaysian news: \*Malay Mail\*, \*Free Malaysia Today\*, \*SoyaCincau\*; Tech/Sec: \*The Hacker News\*, \*BleepingComputer\*).  
\- Extract clean article body text using \`trafilatura\` or \`readability-lxml\` (strip ads, trackers, and heavy images).  
\- Render crisp, paginated plain-text articles with zero infinite scroll.

\#\#\# Module 3: Private YouTube Search & Transcoder (\`/yt\`)  
\- Search-only interface using \`yt-dlp\` (no algorithmic home feed, no Shorts).  
\- Display top 8 search results with title, channel, and duration.  
\- \*\*Two playback options per video\*\* (served directly to the Nokia's native hardware media player):  
  \- \*\*Audio Mode (Default):\*\* On-the-fly transcode via \`yt-dlp\` \+ \`ffmpeg\` to a lightweight \`96kbps\` MP3/AAC HTTP stream.  
  \- \*\*Video Mode:\*\* On-the-fly transcode via \`ffmpeg\` downscaled to \`320x240\` baseline H.264 \`.mp4\` (\`\~200kbps\` video, mono AAC audio).

\#\#\# Module 4: Headless Spotify Streamer & Controller (\`/spotify\`)  
\- Integrate \`librespot\` \+ \`Icecast2\` in Docker Compose to expose a private MP3 stream endpoint (\`/stream/spotify.mp3\`).  
\- Build a lightweight HTML controller using \`spotipy\` (Spotify Web API) allowing the user to search tracks/playlists, play/pause, and skip via keypad shortcuts.

\#\#\# Module 5: Simplified Messaging Bridge (\`/chat\`)  
\- Minimal HTML inbox and reply form connected to a self-hosted \*\*Telegram\*\* client (\`Telethon\`) and/or \*\*WhatsApp\*\* bridge (\`whatsmeow\` REST API).  
\- Text-only view of recent unread conversations (no status feeds, channels, or heavy media auto-downloads).

\#\#\# Module 6: Point-to-Point Text Directions (\`/maps\`)  
\- Simple Origin \+ Destination text input form (since the Nokia 3210 4G lacks GPS).  
\- Query OpenRouteService or Google Maps Directions API to return clean, numbered step-by-step text directions (plus optional static PNG map tiles resized to \`240x240\`).

\#\#\# Module 7: Minimal Threads Client (\`/threads\`)  
\- Integrate Meta's official \*\*Threads API\*\* to allow publishing short text posts and viewing/replying to comments on the user's own posts—intentionally omitting algorithmic feeds.

\#\#\# Module 8: Direct Media Uploader (\`/upload\`)  
\- Standard HTML \`\<form enctype="multipart/form-data"\>\` with \`\<input type="file" accept="image/\*,video/\*"\>\` so the Nokia's native file picker can upload photos (\`.jpg\`) and videos (\`.mp4\`/\`.3gp\`) directly over 4G.  
\- \*\*Security controls:\*\* Enforce \`MAX\_CONTENT\_LENGTH\` (25MB), validate magic bytes/MIME types, rename files using random UUIDs, and store in a non-executable directory organized by \`YYYY-MM/\` outside the web root.

\#\# 4\. Deliverables Expected from Claude Code  
1\. Complete project directory structure with \`docker-compose.yml\`, \`Dockerfile\`, and \`.env.example\`.  
2\. Modular FastAPI/Flask backend with token auth middleware and rate limiting.  
3\. Ultra-lightweight Jinja2 HTML templates optimized for \`240x320\` screens with \`1-9\` keypad \`accesskey\` navigation.  
4\. Working implementations for \*\*Home, Token Auth, RSS News, YouTube (\`yt-dlp\` \+ \`ffmpeg\`), and Secure Media Upload\*\* first, with clean stubbed service modules/APIs ready for \*\*Spotify, Messaging, Maps, and Threads\*\* credentials.  
5\. A \`README.md\` with Raspberry Pi deployment instructions, Nginx/Caddy TLS 1.2+ config, and optional Bluetooth OBEX push receiver setup (\`obexpushd\`) for local zero-data photo transfers.  
