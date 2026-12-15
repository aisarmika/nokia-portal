"""Runtime configuration, loaded from environment variables (prefix PORTAL_).

Threat model: the phone's browser (Opera Mini) ALWAYS renders pages through
Opera's TLS-terminating compression proxies. Opera can therefore read every
HTML page, form post and cookie. The settings below keep what Opera sees
short-lived and low-value. Nothing here can make Opera blind; see README.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
from functools import cached_property
from pathlib import Path
from typing import Annotated

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

CSV = Annotated[list[str], NoDecode]
CSVInt = Annotated[list[int], NoDecode]

# ASNs checked against RIPE registry data (2026-12). Re-check yearly.
CLOUDPHONE_CIDRS = [
    "203.116.120.0/24", "203.116.121.0/24", "203.116.134.0/24", "203.116.135.0/24",  # Singapore
    "203.208.133.0/24",  # Singapore
    "45.33.128.0/20",  # US (Cogent), covers 45.33.136.0/22 and 45.33.140.0/22
    "107.178.32.0/20",  # US
]
OPERA_ASNS = [39832, 21837]  # Opera Norway AS, Opera Software Americas
MY_CARRIER_ASNS = [
    9534,   # Maxis (Binariang Berhad)
    10030,  # Celcom Axiata (CelcomDigi)
    4818,   # DiGi Telecommunications (CelcomDigi)
    10081,  # DiGi (CelcomDigi)
    38466,  # U Mobile
    45960,  # YTL Communications (Yes)
    4788,   # TM / Unifi (shared with Unifi home fibre: ASNs can't tell mobile from fixed)
]


def _split_csv(v):
    if isinstance(v, str):
        return [p.strip() for p in v.replace("\n", ",").split(",") if p.strip()]
    return v


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PORTAL_", extra="ignore", env_ignore_empty=True)

    # --- Authentication -----------------------------------------------------
    # Base32 TOTP secret (Google Authenticator / Bitwarden / Aegis).
    # Generate with: python -m portal.cli totp-setup
    totp_secret: str = Field(min_length=16)
    totp_window: int = 1  # accept codes from +/- this many 30 s steps (clock drift)
    session_ttl_s: int = 30 * 86400  # absolute session lifetime (30 days), never extended
    stepup_ttl_s: int = 900  # Tier 2 needs a fresh code every 15 min
    # Session cookie is bound to hash(client subnet + User-Agent). Mobile CGNAT
    # addresses drift, so bind to a /16 (v4) or /48 (v6) by default.
    session_bind_v4_prefix: int = 16
    session_bind_v6_prefix: int = 48
    session_bind_ua: bool = True
    cookie_secure: bool = True  # only disable for plain-HTTP LAN testing
    login_fail_limit: int = 3  # wrong codes per client IP...
    login_ban_s: int = 900  # ...then banned for 15 min
    # Ceiling on wrong codes from ALL IPs per ban window. Stops distributed
    # guessing, but an attacker could use it to lock you out. 0 disables.
    login_global_fail_limit: int = 20

    # --- Paths --------------------------------------------------------------
    data_dir: Path = Path("/data")
    feeds_file: Path = Path("/config/feeds.toml")
    tz: str = "Asia/Kuala_Lumpur"

    # --- Edge filtering (Opera Mini + Malaysian carriers) --------------------
    edge_filter: bool = True
    asn_db_path: Path | None = Path("/data/asn.mmdb")  # DB-IP ASN Lite or GeoLite2-ASN
    opera_asns: CSVInt = OPERA_ASNS
    opera_cidrs: CSV = []  # extra Opera proxy ranges, if you observe any
    carrier_asns: CSVInt = MY_CARRIER_ASNS
    carrier_cidrs: CSV = []
    # Allow LAN/private source IPs (home Wi-Fi, admin from the LAN). Off = strict.
    allow_private_ips: bool = False
    # If Opera's servers fetch media themselves instead of handing the link to
    # the phone's native player, media will be refused. Set true only if so.
    media_allow_via_opera: bool = False
    # Also require an Opera marker (Via / X-OperaMini-* / "Opera Mini" UA) on
    # HTML requests. Spoofable, so only an extra condition on top of the ASN check.
    opera_require_header: bool = False
    # Cloud Phone (CloudMosa) cloud browsers, for the live Game Boy widget (/cp).
    # Allowed only for /cp and /login. Ranges from developer.cloudfone.com
    # (Architecture page) plus older published ones; more may be added there.
    cloudphone_enabled: bool = False
    cloudphone_cidrs: CSV = CLOUDPHONE_CIDRS
    # Peers allowed to set X-Forwarded-For: Caddy's fixed address only.
    trusted_proxies: CSV = ["127.0.0.1/32", "::1/128", "172.30.0.10/32"]

    # --- Rate limits ----------------------------------------------------------
    rate_limit_per_min: int = 30
    media_rate_limit_per_min: int = 120
    game_rate_limit_per_min: int = 600  # /gb and /cp: every press is a request

    # --- Media links ------------------------------------------------------------
    media_link_ttl_s: int = 60  # unclaimed link lifetime
    media_claim_ttl_s: int = 4 * 3600  # after first use: that IP only (Range/seek)

    # --- Uploads ---------------------------------------------------------------
    upload_max_mb: int = 25
    upload_min_free_mb: int = 500

    # --- Security dashboard ----------------------------------------------------
    # Your stack for the exploited-vulnerability watch (CISA KEV list).
    stack_file: Path = Path("/config/stack.toml")
    kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    kev_refresh_h: int = 6
    kev_auto_refresh: bool = True  # background refresh every kev_refresh_h
    # host-health.json is written by scripts/host-health.py (cron on the Pi).
    health_stale_min: int = 15

    # --- Live audio (Spotify relay) ----------------------------------------------
    max_live_streams: int = 1
    ffmpeg_bin: str = "ffmpeg"

    # --- News --------------------------------------------------------------------
    news_items: int = 10
    news_cache_min: int = 30
    article_page_chars: int = 1600

    # --- Spotify -------------------------------------------------------------------
    spotify_client_id: str = ""
    spotify_client_secret: str = ""
    spotify_redirect_uri: str = "http://127.0.0.1:8888/callback"
    spotify_device_name: str = "Nokia Portal"
    icecast_stream_url: str = "http://icecast:8000/spotify.mp3"

    # --- Messaging -------------------------------------------------------------------
    telegram_api_id: int = 0
    telegram_api_hash: str = ""
    whatsapp_url: str = ""
    whatsapp_basic_auth: str = ""

    # --- Maps --------------------------------------------------------------------------
    ors_api_key: str = ""
    maps_country: str = "MY"
    maps_static: bool = False
    maps_tile_url: str = "https://tile.openstreetmap.org/{z}/{x}/{y}.png"
    maps_tile_user_agent: str = ""

    # --- Threads -------------------------------------------------------------------------
    threads_access_token: str = ""

    # --- Validators --------------------------------------------------------------------------
    @field_validator("trusted_proxies", "opera_cidrs", "carrier_cidrs", "opera_asns", "carrier_asns",
                     "cloudphone_cidrs", mode="before")
    @classmethod
    def _csv(cls, v):
        return _split_csv(v)

    @field_validator("trusted_proxies", "opera_cidrs", "carrier_cidrs", "cloudphone_cidrs")
    @classmethod
    def _valid_cidrs(cls, v: list[str]) -> list[str]:
        for c in v:
            ipaddress.ip_network(c, strict=False)
        return v

    @field_validator("totp_secret")
    @classmethod
    def _valid_totp(cls, v: str) -> str:
        v = v.replace(" ", "").upper()
        try:
            raw = base64.b32decode(v + "=" * (-len(v) % 8))
        except (binascii.Error, ValueError):
            raise ValueError("not base32; run `python -m portal.cli totp-setup`")
        if len(raw) < 10:
            raise ValueError("TOTP secret too short (need >= 80 bits)")
        return v

    # --- Derived -------------------------------------------------------------------------------
    @cached_property
    def trusted_proxy_nets(self):
        return [ipaddress.ip_network(c, strict=False) for c in self.trusted_proxies]

    @cached_property
    def opera_nets(self):
        return [ipaddress.ip_network(c, strict=False) for c in self.opera_cidrs]

    @cached_property
    def cloudphone_nets(self):
        return [ipaddress.ip_network(c, strict=False) for c in self.cloudphone_cidrs]

    @cached_property
    def carrier_nets(self):
        return [ipaddress.ip_network(c, strict=False) for c in self.carrier_cidrs]

    @property
    def upload_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def files_dir(self) -> Path:
        """Files you drop here on the Pi can be downloaded on the phone."""
        return self.data_dir / "to-phone"

    @property
    def health_file(self) -> Path:
        return self.data_dir / "host-health.json"

    @property
    def cache_dir(self) -> Path:
        return self.data_dir / "cache"

    @property
    def upload_max_bytes(self) -> int:
        return self.upload_max_mb * 1024 * 1024

    @property
    def cookie_name(self) -> str:
        # __Host- prefix: browsers refuse it unless Secure, Path=/ and no Domain.
        return "__Host-sid" if self.cookie_secure else "sid"
