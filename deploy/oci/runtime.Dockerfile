# Supply the independently reviewed 64-hex base digest. No floating fallback.
ARG UBUNTU_SHA256
FROM ubuntu:24.04@sha256:${UBUNTU_SHA256}
ENV container=docker
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        systemd systemd-sysv dbus ca-certificates libssl3t64 libgcc-s1 postgresql-client \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system setjoin \
    && useradd --system --gid setjoin --home-dir /var/lib/setjoin --shell /usr/sbin/nologin setjoin \
    && mkdir -p /opt/setjoin /etc/setjoin /var/lib/setjoin/search \
    && truncate -s 0 /etc/machine-id
STOPSIGNAL SIGRTMIN+3
ENTRYPOINT ["/sbin/init"]
