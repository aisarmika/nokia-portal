FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends icecast2 \
 && rm -rf /var/lib/apt/lists/*
COPY icecast.xml.tmpl /etc/icecast-portal/icecast.xml.tmpl
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh
USER icecast2
EXPOSE 8000
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
