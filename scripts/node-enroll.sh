#!/usr/bin/env bash
# ============================================================================
# 0trust node enrolment — runs on every boot, before meshd
# ============================================================================
# A mesh node's disk is tmpfs. That is the point: web/privacy.html and
# docs/AUDIT.md §5.3 tell customers the WireGuard private key never touches
# persistent storage, and the only way to keep that true is for the key to be
# generated fresh in RAM each time the box starts.
#
# The consequence is this script. After a reboot the node has no key, no node
# id and no PSK, so something has to register it again before meshd has
# anything to run on. It:
#
#   1. generates a fresh WireGuard keypair (in tmpfs)
#   2. works out this box's public address, and whether v6 egress works
#   3. calls the control plane to register — as a NEW node the first time, and
#      as the SAME node id on every boot after that
#   4. writes meshd's environment
#   5. reapplies NAT, the abuse egress filter and the mesh resolver, none of
#      which survive a reboot on their own
#
# It reads /etc/0trust-node.env, written by `install.sh --mode node` — the one
# 0trust file deliberately left on real disk, because without it step 3 needs
# a human with a fresh token every time the machine restarts.
#
# Exit codes matter here: systemd orders meshd after this unit, so failing
# loudly is better than leaving meshd to start against a half-written env.
# ============================================================================
set -euo pipefail

# ZTV_ROOT prefixes every system path this writes. Empty in production, which
# is the only value a node ever uses. It exists so the whole script can be run
# end to end against a scratch directory — the alternative was a test that
# needed real root to write /etc, which meant the enrolment path went
# unexercised on exactly the unprivileged CI that was supposed to be checking
# it.
ROOT="${ZTV_ROOT:-}"
ENVFILE="${ZTV_NODE_ENV:-$ROOT/etc/0trust-node.env}"
LIBDIR="${ZTV_LIBDIR:-/usr/local/lib/0trust}"
WG_DIR="${ZTV_WG_DIR:-$ROOT/etc/wireguard}"
CONF_DIR="${ZTV_CONF_DIR:-$ROOT/etc/0trust}"
STATE_DIR="${ZTV_STATE_DIR:-$ROOT/var/0trust}"
WG_IFACE="${ZTV_WG_IFACE:-wg0}"
MESH_GATEWAY="${ZTV_MESH_GATEWAY:-10.64.0.1/10}"

log() { printf '[enroll] %s\n' "$*"; }
die() { printf '[enroll] %s\n' "$*" >&2; exit 1; }

[[ -r "$ENVFILE" ]] || die "$ENVFILE is missing — run install.sh --mode node"
# shellcheck disable=SC1090
set -a; source "$ENVFILE"; set +a

: "${CONTROL_URL:?CONTROL_URL not set in $ENVFILE}"
: "${REGION:?REGION not set in $ENVFILE}"
: "${ZTV_PROVISION_TOKEN:?ZTV_PROVISION_TOKEN not set in $ENVFILE}"
NODE_ROLE="${NODE_ROLE:-both}"
WG_PORT="${WG_PORT:-51820}"
# The stealth relay's port, UDP and TCP. 0 means this node does not run one:
# the control plane then does not offer it, and clients connect as plain
# WireGuard, which any filter recognizes.
OBFS_PORT="${OBFS_PORT:-0}"
RELAY_BIN="${ZTV_RELAY_BIN:-/usr/local/bin/0trust-obfs}"
CONTROL_URL="${CONTROL_URL%/}"

umask 077
mkdir -p "$WG_DIR" "$CONF_DIR" "$STATE_DIR"

# --- 1. a key that has never existed before this boot -----------------------
# On tmpfs, a key that is there was made since the last boot, so this run is a
# software refresh: keep it, or every connected customer is cut off until they
# reconnect by hand. If /etc/wireguard is somehow NOT tmpfs, it is overwritten
# every time, which is what stops yesterday's key living on.
KEEP="${ZTV_KEEP_KEY:-0}"
grep -qE "[[:space:]]$WG_DIR[[:space:]]+tmpfs" /proc/mounts && KEEP=1
[[ -s "$WG_DIR/$WG_IFACE.key" ]] || KEEP=0
[[ "$KEEP" == 1 ]] || wg genkey > "$WG_DIR/$WG_IFACE.key"
wg pubkey < "$WG_DIR/$WG_IFACE.key" > "$WG_DIR/$WG_IFACE.pub"
chmod 600 "$WG_DIR/$WG_IFACE.key"
PUBKEY="$(cat "$WG_DIR/$WG_IFACE.pub")"

# The relay key, kept or minted fresh on the same schedule as the WireGuard key and
# for the same reason: this box keeps nothing across a reboot. A client
# holding the previous one is not stranded by that — the node's WireGuard key
# changed too, so its tunnel was already dead and the next connect re-fetches
# both.
OBFS_KEY="" TLS_PIN="" TLS_CERT="" TLS_HOST="" KEM_EK="" KEM_SEED=""
if [[ "$OBFS_PORT" != "0" ]]; then
    if [[ "$OBFS_PORT" == "$WG_PORT" ]]; then
        die "OBFS_PORT ($OBFS_PORT) is the WireGuard port — pick another"
    fi
    [[ "$KEEP" != 1 ]] || OBFS_KEY="$(sed -n 's/^ZTV_OBFS_KEY=//p' \
        "$CONF_DIR/obfs.env" 2>/dev/null || true)"
    [[ -n "$OBFS_KEY" ]] || OBFS_KEY="$(openssl rand -base64 32)" \
        || die "could not mint an obfuscation key (is openssl installed?)"
    [[ -x "$RELAY_BIN" ]] || die "$RELAY_BIN is missing — run install.sh --refresh-node-files"
fi

if [[ -z "$ROOT" ]] \
   && ! grep -qE "[[:space:]]/etc/wireguard[[:space:]]+tmpfs" /proc/mounts; then
    log "WARNING: /etc/wireguard is not tmpfs — the private key is on disk,"
    log "         which contradicts what the site tells customers."
fi

# --- 2. where we are --------------------------------------------------------
# Three services, because the node cannot register at all if this fails, and
# any one of them can be down or blocked by a provider. ZTV_IP_URLS overrides
# the list — for an operator who would rather not ask a third party, or who
# knows their address and can point this at something of their own.
: "${ZTV_IP_URLS:=https://api.ipify.org https://ifconfig.co/ip https://icanhazip.com}"
PUBLIC_IP="${ZTV_PUBLIC_IP:-}"
if [[ -z "$PUBLIC_IP" ]]; then
    for u in $ZTV_IP_URLS; do
        if candidate="$(curl -4 -fsS --max-time 10 "$u" 2>/dev/null | tr -d '[:space:]')" \
           && [[ "$candidate" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
            PUBLIC_IP="$candidate"; break
        fi
    done
fi
[[ -n "$PUBLIC_IP" ]] || die "could not determine this box's public IPv4"

# --- 2b. the relay's HTTPS side ---------------------------------------------
# The certificate, and the name a client asks for when it connects. That name
# crosses the network in clear, so it has to be one that fits this address:
# the name the hosting provider gave it, if it leads back here. Never ours. A
# name that says VPN would be all a filter needs. With none, clients ask for
# no name, as they do for any bare address.
if [[ "$OBFS_PORT" != "0" ]]; then
    TLS_HOST="${STEALTH_HOST:-}"
    [[ -n "$TLS_HOST" ]] || TLS_HOST="$(timeout 10 python3 - "$PUBLIC_IP" <<'PY' 2>/dev/null || true
import re, socket, sys
ip = sys.argv[1]
name = socket.gethostbyaddr(ip)[0].rstrip(".").lower()
if ("." in name and re.fullmatch(r"[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})+", name)
        and not re.search(r"0trust|vpn|wireguard|proxy|localdomain", name)
        and ip in socket.gethostbyname_ex(name)[2]):
    print(name)
PY
    )"
    if [[ "$KEEP" == 1 ]]; then
        TLS_PIN="$(sed -n 's/^ZTV_OBFS_PIN=//p' "$CONF_DIR/obfs.env" 2>/dev/null || true)"
        TLS_CERT="$(sed -n 's/^ZTV_OBFS_TLS=//p' "$CONF_DIR/obfs.env" 2>/dev/null || true)"
    fi
    if [[ -z "$TLS_PIN" || -z "$TLS_CERT" ]]; then
        read -r TLS_PIN TLS_CERT <<<"$("$RELAY_BIN" -new-cert "${TLS_HOST:-$PUBLIC_IP}")" \
            || die "could not make the relay's certificate"
    fi
    # What the control plane seals customers' pre-shared keys to, so that they
    # do not rest on the connection to it.
    read -r KEM_EK KEM_SEED <<<"$("$RELAY_BIN" -new-kem)" || die "could not make an ML-KEM key"
    [[ -n "$TLS_CERT" && -n "$KEM_SEED" ]] || die "$RELAY_BIN gave no keys"
fi

# Whether v6 actually leaves this machine, not whether an address exists. A
# provider that hands out a v6 address and routes nothing is common, and
# claiming v6 we cannot carry is how traffic leaks around the tunnel. The
# heartbeat re-reports this every 30s, so a provider enabling or withdrawing
# v6 later corrects itself without anyone editing a database.
: "${ZTV_IP6_PROBE_URL:=https://api6.ipify.org}"
HAS_V6="${ZTV_NODE_IPV6:-}"
if [[ -z "$HAS_V6" ]]; then
    if curl -6 -fsS --max-time 8 "$ZTV_IP6_PROBE_URL" >/dev/null 2>&1; then
        HAS_V6=true
    else
        HAS_V6=false
    fi
fi

# --- 3. register ------------------------------------------------------------
REQ="$(printf '{"pubkey":"%s","public_ip":"%s","region":"%s","role":"%s","ipv6":%s,"wg_port":%s,"obfs_port":%s,"obfs_key":"%s","tls_pin":"%s","tls_host":"%s","kem_ek":"%s"}' \
       "$PUBKEY" "$PUBLIC_IP" "$REGION" "$NODE_ROLE" "$HAS_V6" "$WG_PORT" \
       "$OBFS_PORT" "$OBFS_KEY" "$TLS_PIN" "$TLS_HOST" "$KEM_EK")"

RESP="$(curl -fsS --max-time 30 -X POST \
        -H 'Content-Type: application/json' \
        -H "X-Provision-Token: $ZTV_PROVISION_TOKEN" \
        -d "$REQ" "$CONTROL_URL/api/v1/node/provision")" || {
    # The body of a 4xx says which of the several ways this can go wrong it
    # was — expired, revoked, bound elsewhere, region mismatch — and without
    # it the operator gets "curl exited 22" and nothing else.
    BODY="$(curl -sS --max-time 30 -X POST \
            -H 'Content-Type: application/json' \
            -H "X-Provision-Token: $ZTV_PROVISION_TOKEN" \
            -d "$REQ" "$CONTROL_URL/api/v1/node/provision" 2>&1 || true)"
    die "control plane refused this node: ${BODY:0:300}"
}

read -r NODE_ID NODE_PSK REJOINED <<<"$(printf '%s' "$RESP" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print(d["node_id"], d["node_psk"], "rejoined" if d.get("rejoined") else "joined")
')" || die "could not parse the control plane response"
[[ -n "$NODE_ID" && -n "$NODE_PSK" ]] || die "control plane returned no node id"

if [[ "$REJOINED" == "rejoined" ]]; then
    log "rejoined the mesh as $NODE_ID ($([[ "$KEEP" == 1 ]] && echo "same key" || echo "fresh key after reboot"))"
else
    log "joined the mesh as $NODE_ID"
fi

# --- 4. meshd's environment -------------------------------------------------
# shellcheck source=node-runtime.sh
source "$LIBDIR/node-runtime.sh"
ztv_meshd_env "$CONTROL_URL" "$NODE_PSK" "$NODE_ID" "$NODE_ROLE" \
              "$WG_IFACE" "$WG_PORT" "$MESH_GATEWAY" ztv_forward \
              > "$CONF_DIR/meshd.env"
if [[ "$OBFS_PORT" != "0" ]]; then
    printf 'ZTV_NODE_KEM_SEED=%s\nZTV_HOPS_FILE=%s\n' "$KEM_SEED" "$ZTV_HOPS_FILE" \
        >> "$CONF_DIR/meshd.env"
fi
chmod 600 "$CONF_DIR/meshd.env"

# --- 4b. the relay's environment -------------------------------------------
# Written only when this node runs one. The file's ABSENCE is what the unit's
# ConditionPathExists keys on, so a node with the relay turned off does not
# get a service restart-looping on an empty key — and removing a stale file
# from a previous configuration matters for the same reason.
if [[ "$OBFS_PORT" != "0" ]]; then
    ztv_obfs_env "$OBFS_KEY" "0.0.0.0:$OBFS_PORT" \
                 "$(ztv_obfs_ports "$WG_PORT")" "$TLS_PIN" "$TLS_CERT" \
                 "$(ztv_control_addr "$CONTROL_URL")" > "$CONF_DIR/obfs.env.new"
    chmod 600 "$CONF_DIR/obfs.env.new"
    mv "$CONF_DIR/obfs.env.new" "$CONF_DIR/obfs.env"
    log "stealth relay on udp and tcp $OBFS_PORT, as ${TLS_HOST:-an address with no name}"
else
    rm -f "$CONF_DIR/obfs.env"
fi

# Not a secret: the id and address this box is known by, for the installer and
# for anyone reading the box later. The PSK stays out of it.
cat > "$STATE_DIR/enrol.state" <<STATE
NODE_ID=$NODE_ID
PUBLIC_IP=$PUBLIC_IP
WG_PORT=$WG_PORT
OBFS_PORT=$OBFS_PORT
REGION=$REGION
NODE_ROLE=$NODE_ROLE
IPV6=$HAS_V6
ENROLLED_AT=$(date -u +%FT%TZ)
STATE
chmod 644 "$STATE_DIR/enrol.state"

# --- 5. the runtime a reboot would otherwise lose ---------------------------
# NAT, the abuse egress filter and the mesh resolver, in one place shared with
# the persistent-node path so the two cannot drift.
ZTV_ROOT="$ROOT" ZTV_LIBDIR="$LIBDIR" ZTV_MESH_GATEWAY="$MESH_GATEWAY" \
    "${ZTV_RUNTIME_APPLY:-$LIBDIR/node-runtime-apply.sh}"

# The relay is skipped, not queued, when obfs.env is missing as it is about to
# start, and nothing tries again. So a boot where the first enrolment attempt
# failed came back with working WireGuard and no relay until somebody logged
# in. --no-block: the unit is ordered after this one, so waiting would hang.
if [[ "$OBFS_PORT" != "0" ]]; then
    systemctl --no-block restart 0trust-obfs.service >/dev/null 2>&1 || true
fi

log "ready — meshd starts next"
