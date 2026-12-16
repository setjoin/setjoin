# Supply the independently reviewed 64-hex base digest. No floating fallback.
ARG UBUNTU_SHA256
FROM ubuntu:24.04@sha256:${UBUNTU_SHA256}
ENV container=docker
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        systemd systemd-sysv dbus ca-certificates libssl3t64 libgcc-s1 \
    && transient="" \
    && for pkg in curl gpg; do \
        if ! dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q '^install ok installed$'; then \
            transient="$transient $pkg"; \
        fi; \
    done \
    && if [ -n "$transient" ]; then DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $transient; fi \
    && gpghome="$(mktemp -d)" && chmod 700 "$gpghome" \
    && curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc -o "$gpghome/pgdg.asc" \
    && fprs="$(gpg --batch --homedir "$gpghome" --show-keys --with-colons "$gpghome/pgdg.asc" | awk -F: '$1 == "pub" { want=1; next } want && $1 == "fpr" { print $10; want=0 }')" \
    && test "$fprs" = "B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8" \
    && install -d -m 0755 /usr/share/keyrings \
    && gpg --batch --homedir "$gpghome" --yes --dearmor -o /usr/share/keyrings/pgdg.gpg "$gpghome/pgdg.asc" \
    && chmod 0644 /usr/share/keyrings/pgdg.gpg \
    && rm -rf "$gpghome" \
    && printf 'deb [signed-by=/usr/share/keyrings/pgdg.gpg] https://apt.postgresql.org/pub/repos/apt noble-pgdg main\n' > /etc/apt/sources.list.d/pgdg.list \
    && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postgresql-client-18 \
    && if [ -n "$transient" ]; then apt-get purge -y --auto-remove $transient; fi \
    && pg_dump --version | grep -qE '(^| )18\.' \
    && pg_restore --version | grep -qE '(^| )18\.' \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system setjoin \
    && useradd --system --gid setjoin --home-dir /var/lib/setjoin --shell /usr/sbin/nologin setjoin \
    && mkdir -p /opt/setjoin /etc/setjoin /var/lib/setjoin/search \
    && truncate -s 0 /etc/machine-id
STOPSIGNAL SIGRTMIN+3
ENTRYPOINT ["/sbin/init"]
