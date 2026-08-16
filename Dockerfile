# Nexus SSO — self-contained image.
#
# This app is a much better container citizen than the rest of the suite: it
# runs no privileged operation, shells out to nothing except openssl for its
# own self-signed cert, and needs no host integration at all. Compare the
# dashboard (sudo, systemd, zfs/lvm tooling) or DNSMAQ-MGR (port 53, host
# networking) — neither containerises cleanly. This one has exactly one piece
# of state and one port, so bridge networking and a named volume are enough.
FROM python:3.13-slim

# openssl is only used to generate a self-signed certificate on first run when
# the container terminates its own TLS. Behind a reverse proxy it is unused,
# but keeping it means the image works standalone too.
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /srv

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py ./
COPY nexussso ./nexussso
COPY static ./static
COPY templates ./templates

# All mutable state — auth.json (session secret, password hashes AND the
# Ed25519 signing seed), audiences.json, certs/ — lives in the volume. Nothing
# is written into the image layer.
ENV NEXUSSSO_DATA_DIR=/data \
    NEXUSSSO_PORT=8450 \
    NEXUSSSO_BIND=0.0.0.0 \
    PYTHONUNBUFFERED=1

# Runs as uid/gid 1000, matching nexus-ipam and unifi-dash on the docker host.
# The volume must be owned by 1000 or the first write fails.
RUN mkdir -p /data && chown 1000:1000 /data
VOLUME ["/data"]
USER 1000:1000

EXPOSE 8450

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os,sys,urllib.request,ssl; \
p=os.environ.get('NEXUSSSO_PORT','8450'); \
tls=os.environ.get('NEXUSSSO_TLS','1').lower() not in ('0','false','no','off'); \
c=ssl._create_unverified_context() if tls else None; \
u=('https' if tls else 'http')+'://127.0.0.1:'+p+'/sso/jwks'; \
sys.exit(0 if urllib.request.urlopen(u,timeout=4,context=c).status==200 else 1)"

CMD ["python", "app.py"]
