FROM debian:12-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential libpcap-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN make

FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends libpcap0.8 wget && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 packetguard \
 && useradd --system --uid 10001 --gid packetguard --home-dir /nonexistent --shell /usr/sbin/nologin packetguard
WORKDIR /opt/packetguard2
COPY --from=build --chown=packetguard:packetguard /src/packetguard2 ./packetguard2
COPY --chown=packetguard:packetguard config ./config
RUN mkdir -p logs && chown packetguard:packetguard logs && chmod 0750 logs config
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s CMD ["/bin/sh", "-c", "wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1"]
ENTRYPOINT ["/opt/packetguard2/packetguard2", "-d", "/opt/packetguard2"]
CMD ["--demo"]
