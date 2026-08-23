#!/usr/bin/env bash
# Install the Nexus SSO high-availability pieces on one node of a two-node
# active-passive pair. Run it on both nodes — once with --role primary, once
# with --role standby. See "High availability" in the README for the design
# and the full walkthrough, including what must exist BEFORE this runs
# (a seeded data volume on the standby, and a TLS front proxy on each node).
#
# What it installs:
#   * keepalived, managing the VIP with a health-tracked VRRP instance
#   * /usr/local/bin/nexus-sso-ha-check   — end-to-end local health check
#   * /usr/local/bin/nexus-sso-ha-sync    — VIP-gated one-way state pull
#   * a systemd timer running the sync every minute
#   * /etc/nexus-sso-ha/ha.env            — this node's HA configuration
#   * /etc/nexus-sso-ha/known_hosts       — peer SSH host keys, pinned, also
#     filed under the VIP (an SSH to the VIP reaches whichever node holds it,
#     so both nodes' keys must be acceptable for that one address)
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: install-ha.sh --role primary|standby --vip A.B.C.D/PREFIX
                     --interface IFACE --peer IP [--peer IP ...]
                     --sso-host NAME [options]

Required:
  --role primary|standby   primary gets VRRP priority 150, standby 100
  --vip A.B.C.D/PREFIX     the shared virtual IP, with its subnet prefix
  --interface IFACE        interface the VIP lives on (e.g. eth0)
  --peer IP                the OTHER node's address (repeatable)
  --sso-host NAME          the issuer hostname (what NEXUSSSO_ISSUER_URL names)

Options:
  --ssh-user USER          remote user the sync connects as   [root]
  --ssh-key PATH           private key to copy to /etc/nexus-sso-ha/ssh-key
  --router-id N            VRRP virtual_router_id, 1-255      [84]
  --expect-kid KID         signing-key id the health check must see (strongly
                           recommended: it stops a wrong-keyed instance from
                           ever holding the VIP)
  --state-dir DIR          local state dir  [docker volume nexus-sso_nexus-sso-data]
  --remote-state-dir DIR   peer's state dir [same as --state-dir]
  --src-ip IP              VRRP unicast source [first IPv4 on --interface]
EOF
    exit 1
}

ROLE= VIP_CIDR= IFACE= SSO_HOST= SSH_USER=root SSH_KEY= ROUTER_ID=84
EXPECT_KID= STATE_DIR= REMOTE_STATE_DIR= SRC_IP=
PEERS=()
while [ $# -gt 0 ]; do
    case $1 in
        --role)             ROLE=$2; shift 2 ;;
        --vip)              VIP_CIDR=$2; shift 2 ;;
        --interface)        IFACE=$2; shift 2 ;;
        --peer)             PEERS+=("$2"); shift 2 ;;
        --sso-host)         SSO_HOST=$2; shift 2 ;;
        --ssh-user)         SSH_USER=$2; shift 2 ;;
        --ssh-key)          SSH_KEY=$2; shift 2 ;;
        --router-id)        ROUTER_ID=$2; shift 2 ;;
        --expect-kid)       EXPECT_KID=$2; shift 2 ;;
        --state-dir)        STATE_DIR=$2; shift 2 ;;
        --remote-state-dir) REMOTE_STATE_DIR=$2; shift 2 ;;
        --src-ip)           SRC_IP=$2; shift 2 ;;
        *) usage ;;
    esac
done

[ -n "$ROLE" ] && [ -n "$VIP_CIDR" ] && [ -n "$IFACE" ] && \
    [ -n "$SSO_HOST" ] && [ "${#PEERS[@]}" -gt 0 ] || usage
case $ROLE in
    primary) PRIORITY=150 ;;
    standby) PRIORITY=100 ;;
    *) usage ;;
esac
case $VIP_CIDR in
    */*) VIP=${VIP_CIDR%%/*}; VIP_PREFIX=${VIP_CIDR##*/} ;;
    *) echo "--vip needs a prefix, e.g. ${VIP_CIDR}/24" >&2; exit 1 ;;
esac
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

HERE=$(cd "$(dirname "$0")" && pwd)

echo "== installing packages (keepalived rsync curl)"
DEBIAN_FRONTEND=noninteractive apt-get install -y keepalived rsync curl >/dev/null

echo "== writing /etc/nexus-sso-ha"
install -d -m 700 /etc/nexus-sso-ha
if [ -n "$SSH_KEY" ]; then
    install -m 600 "$SSH_KEY" /etc/nexus-sso-ha/ssh-key
elif [ ! -f /etc/nexus-sso-ha/ssh-key ]; then
    echo "note: no --ssh-key given and /etc/nexus-sso-ha/ssh-key absent;" \
         "the sync will fail until one is installed" >&2
fi

if [ -z "$STATE_DIR" ]; then
    STATE_DIR=$(docker volume inspect -f '{{.Mountpoint}}' nexus-sso_nexus-sso-data) || {
        echo "cannot find volume nexus-sso_nexus-sso-data — is the compose" \
             "stack created? Pass --state-dir to override." >&2
        exit 1
    }
fi
REMOTE_STATE_DIR=${REMOTE_STATE_DIR:-$STATE_DIR}

cat > /etc/nexus-sso-ha/ha.env <<EOF
# Written by ha/install-ha.sh on $(hostname -f) — role: ${ROLE}
SSO_HOST=${SSO_HOST}
SSO_VIP=${VIP}
SSO_EXPECT_KID=${EXPECT_KID}
SSO_STATE_DIR=${STATE_DIR}
SSO_REMOTE_STATE_DIR=${REMOTE_STATE_DIR}
SSO_SSH_USER=${SSH_USER}
SSO_SSH_KEY=/etc/nexus-sso-ha/ssh-key
EOF
chmod 600 /etc/nexus-sso-ha/ha.env

echo "== pinning peer SSH host keys (also under the VIP)"
: > /etc/nexus-sso-ha/known_hosts
for p in "${PEERS[@]}"; do
    scan=$(ssh-keyscan -T 5 "$p" 2>/dev/null) || {
        echo "warning: could not scan SSH host key of ${p}" >&2; continue; }
    printf '%s\n' "$scan" >> /etc/nexus-sso-ha/known_hosts
    printf '%s\n' "$scan" | awk -v vip="$VIP" '{ $1 = vip; print }' \
        >> /etc/nexus-sso-ha/known_hosts
done
chmod 600 /etc/nexus-sso-ha/known_hosts

echo "== installing scripts and units"
install -m 755 "$HERE/nexus-sso-ha-check" "$HERE/nexus-sso-ha-sync" /usr/local/bin/
install -m 644 "$HERE/nexus-sso-ha-sync.service" \
               "$HERE/nexus-sso-ha-sync.timer" /etc/systemd/system/
systemctl daemon-reload

echo "== rendering /etc/keepalived/keepalived.conf"
if [ -z "$SRC_IP" ]; then
    SRC_IP=$(ip -4 -o addr show dev "$IFACE" | awk '{print $4}' | cut -d/ -f1 | head -1)
    [ -n "$SRC_IP" ] || { echo "no IPv4 on ${IFACE}; pass --src-ip" >&2; exit 1; }
fi
PEER_LINES=$(printf '        %s\n' "${PEERS[@]}")
if [ -f /etc/keepalived/keepalived.conf ]; then
    cp -a /etc/keepalived/keepalived.conf \
        "/etc/keepalived/keepalived.conf.bak-$(date +%Y%m%d%H%M%S)"
fi
install -d /etc/keepalived
sed -e "s|@INTERFACE@|$IFACE|g" \
    -e "s|@ROUTER_ID@|$ROUTER_ID|g" \
    -e "s|@PRIORITY@|$PRIORITY|g" \
    -e "s|@SRC_IP@|$SRC_IP|g" \
    -e "s|@VIP@|$VIP|g" \
    -e "s|@VIP_PREFIX@|$VIP_PREFIX|g" \
    -e "s|@PEERS@|${PEER_LINES//$'\n'/\\n}|g" \
    "$HERE/keepalived.conf.template" > /etc/keepalived/keepalived.conf

echo "== enabling services"
systemctl enable --now nexus-sso-ha-sync.timer
systemctl enable keepalived
systemctl restart keepalived

echo
echo "Done (role: ${ROLE}, priority ${PRIORITY})."
echo "  VIP:      ${VIP}/${VIP_PREFIX} on ${IFACE} (router id ${ROUTER_ID})"
echo "  state:    ${STATE_DIR}"
echo "  check:    nexus-sso-ha-check          (local instance)"
echo "  sync:     systemctl list-timers nexus-sso-ha-sync.timer"
echo
if [ "$ROLE" = standby ]; then
    cat <<'EOF'
Standby checklist — the installer cannot do these for you:
  1. The data volume must be SEEDED from the active node before the app's
     first start (same auth.json: secret_key, signing seed, users). An empty
     volume mints a fresh key and the health check will refuse it.
     With the active node holding the VIP, a seed is just: nexus-sso-ha-sync
  2. A TLS front proxy on this node must serve the issuer hostname on :443
     (all addresses, VIP included) and proxy to the app on loopback.
  3. Verify before trusting: nexus-sso-ha-check
EOF
fi
