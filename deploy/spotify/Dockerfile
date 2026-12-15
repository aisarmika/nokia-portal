# librespot (headless Spotify Connect device) -> ffmpeg (MP3) -> Icecast.
# Compiling on a Pi 4 takes ~20-40 min the first time.
FROM rust:1-slim-trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev \
 && rm -rf /var/lib/apt/lists/*
ARG LIBRESPOT_VERSION=0.8.0
RUN cargo install librespot --version "${LIBRESPOT_VERSION}" --locked \
      --no-default-features --features "native-tls with-libmdns" \
 && strip /usr/local/cargo/bin/librespot

FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg ca-certificates libssl3t64 tini \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10002 --home-dir /data --shell /usr/sbin/nologin spotify
COPY --from=build /usr/local/cargo/bin/librespot /usr/local/bin/librespot
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh
USER 10002
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]
