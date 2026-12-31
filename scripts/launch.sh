#!/usr/bin/env bash
# ============================================================================
# 0trust — the whole deployment, in one command
# ============================================================================
# Run this on YOUR OWN COMPUTER (Linux, a Mac, or Ubuntu under Windows/WSL).
# It needs four fresh Ubuntu 24.04 servers you can ssh into and a domain that
# points at the first one. It does everything in between:
#
#   control plane  website, API, dashboard, certificate, Bitcoin payments,
#                  the app downloads, encrypted hourly backups
#   three nodes    zur, rey, buc: RAM-only, enrolled, carrying traffic
#   proof          a real tunnel through every node and across countries, and
#                  a real invoice whose address your own wallet derives
#
#   ./scripts/launch.sh             set everything up; asks what it needs once
#   ./scripts/launch.sh --plan      check the answers and the servers, change
#                                   nothing on them
#   ./scripts/launch.sh --verify    only prove that a finished setup works
#   ./scripts/launch.sh dashboard   open a private way in to the dashboard
#
# Run it again at any time: to pick up new code, or to carry on after a
# failure. It keeps the secrets, the database and the connected customers.
#
# Why from your computer and not from the control plane: whoever ran it holds
# ssh access to every node. Keeping that on the control plane would mean that
# taking one server takes all four.
#
# Answers live in ~/.0trust-launch/launch.conf, one NAME=value per line:
#
#   DOMAIN=0trustvpn.com
#   EMAIL=you@example.com       certificate expiry notices, nothing else
#   CONTROL=203.0.113.10        or user@address where root login is off
#   NODE_ZUR=...                leave a node out and it is skipped; run again
#   NODE_REY=...                once you have it
#   NODE_BUC=...
#   SPARE_ZUR=                  more addresses rented for the same server, with
#   SPARE_REY=                  commas. Stealth customers are sent to these, so
#   SPARE_BUC=                  blocking one address does not cut them off
#   NAME_ZUR=                   names of your own that lead to a node's address,
#   NAME_REY=                   with commas. Each gets a public certificate, so
#   NAME_BUC=                   the node looks like a website. Certificates are
#                               published, so nothing in a name may say VPN
#   WALLET_BTC=zpub...          PUBLIC key, or "later" for free trials only
#   BACKUP_KEY=                 age1..., "skip", or empty: use or make the one
#                               in ~/.0trust-keys
#   CLOUDFLARE=no               yes if Cloudflare proxies the domain
#   ADMIN_ALLOW=                an address allowed to open /admin directly
#   OBFS_PORT=443               the stealth relay's port on the nodes, 0 = off
#   WG_PORT=51820               plain WireGuard's, for phones without the app
#
# The same directory holds the ssh key made for this, the dashboard login and
# a log per server. Back it up, and keep it off the servers.
# ============================================================================
set -euo pipefail
umask 077

RED=$'\033[0;31m'; GRN=$'\033[0;32m'; YLW=$'\033[1;33m'; DIM=$'\033[2m'; NC=$'\033[0m'
step() { printf '\n%s━━━ %s ━━━%s\n' "$YLW" "$*" "$NC"; }
ok()   { printf '%s[✓] %s%s\n' "$GRN" "$*" "$NC"; }
note() { printf '%s    %s%s\n' "$DIM" "$*" "$NC"; }
warn() { printf '%s[!] %s%s\n' "$YLW" "$*" "$NC"; TODO+=("$*"); }
die()  { printf '%s[!] %s%s\n' "$RED" "$*" "$NC" >&2; exit 1; }

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIR="${ZTV_LAUNCH_DIR:-$HOME/.0trust-launch}"
CONF="$DIR/launch.conf"
KEYS="${KEY_OUT_DIR:-$HOME/.0trust-keys}"
SRC=/opt/0trust-src
MODE=launch
TODO=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --plan)    MODE=plan ;;
        --verify)  MODE=verify ;;
        dashboard) MODE=dashboard ;;
        --config)  CONF="${2:?--config needs a file}"; shift ;;
        -h|--help) sed -n '2,49p' "$0" | sed 's/^# \?//'; exit 0 ;;
        *) die "unknown option $1 (see --help)" ;;
    esac
    shift
done

for t in ssh ssh-keygen git python3 curl openssl; do
    command -v "$t" >/dev/null || die "$t is missing. On Ubuntu: sudo apt install -y openssh-client git python3 curl openssl gpg age"
done
[[ ! -d /etc/0trust ]] || die "this looks like one of the servers. Run it on your own computer."
mkdir -p "$DIR/logs"; chmod 700 "$DIR"

# ---------------------------------------------------------------------------
# Answers
# ---------------------------------------------------------------------------
DOMAIN="" EMAIL="" CONTROL="" NODE_ZUR="" NODE_REY="" NODE_BUC=""
WALLET_BTC="" BACKUP_KEY="" CLOUDFLARE=no ADMIN_ALLOW="" WG_PORT=51820 OBFS_PORT=443
SPARE_ZUR="" SPARE_REY="" SPARE_BUC="" NAME_ZUR="" NAME_REY="" NAME_BUC=""

# Read, not sourced: this is a list of answers, not a program.
read_conf() {
    local line k v
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
        [[ "$line" == *=* ]] || die "$CONF: not a NAME=value line: $line"
        k="${line%%=*}"; v="${line#*=}"
        v="${v#"${v%%[![:space:]]*}"}"; v="${v%"${v##*[![:space:]]}"}"
        case "$k" in
            DOMAIN|EMAIL|CONTROL|NODE_ZUR|NODE_REY|NODE_BUC|WALLET_BTC|BACKUP_KEY|\
            CLOUDFLARE|ADMIN_ALLOW|WG_PORT|OBFS_PORT|\
            SPARE_ZUR|SPARE_REY|SPARE_BUC|NAME_ZUR|NAME_REY|NAME_BUC) printf -v "$k" '%s' "$v" ;;
            *) die "$CONF: unknown setting $k" ;;
        esac
    done < "$CONF"
}
write_conf() {
    local k
    { echo "# 0trust launch answers. See scripts/launch.sh --help."
      for k in DOMAIN EMAIL CONTROL NODE_ZUR NODE_REY NODE_BUC WALLET_BTC \
               BACKUP_KEY CLOUDFLARE ADMIN_ALLOW WG_PORT OBFS_PORT \
               SPARE_ZUR SPARE_REY SPARE_BUC NAME_ZUR NAME_REY NAME_BUC; do
          printf '%s=%s\n' "$k" "${!k}"
      done; } > "$CONF.new"
    mv "$CONF.new" "$CONF"
}

v_domain() { [[ "$1" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ && "$1" == *.* && ! "$1" =~ ^[0-9.]+$ ]]; }
v_email()  { [[ "$1" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]]; }
v_host()   {
    local o a="${1##*@}"
    [[ "$1" =~ ^([a-z_][a-z0-9_-]*@)?[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    for o in ${a//./ }; do (( 10#$o <= 255 )) || return 1; done
}
v_host_or_none() { [[ -z "$1" ]] || v_host "$1"; }
v_wallet() { [[ "$1" == later || "$1" =~ ^[xyz]pub[A-Za-z0-9]{100,}$ ]]; }

ask() {   # ask VAR check "question" "what a good answer looks like"
    local ans
    [[ -n "${!1}" ]] && return 0
    while true; do
        printf '%s  ? %s: %s' "$YLW" "$3" "$NC"
        IFS= read -r ans || die "no answer; nothing was changed"
        ans="${ans//[[:space:]]/}"
        if "$2" "$ans"; then printf -v "$1" '%s' "$ans"; return 0; fi
        printf '%s    %s%s\n' "$RED" "$4" "$NC"
    done
}

CAN_ASK=0; [[ -t 0 && -t 1 ]] && CAN_ASK=1
if [[ -f "$CONF" ]]; then
    read_conf
elif (( CAN_ASK )); then
    printf '\n%s  Seven answers, asked once and kept in %s.%s\n\n' "$DIM" "$CONF" "$NC"
    ask DOMAIN  v_domain "Domain" "a bare name such as 0trustvpn.com"
    ask EMAIL   v_email  "Email for certificate notices" "an email address"
    ask CONTROL v_host   "Main server's IP address" "an IPv4 address, or user@address if you don't log in as root"
    ask NODE_ZUR v_host_or_none "Zurich server's IP address (Enter to add it later)" "an IPv4 address"
    ask NODE_REY v_host_or_none "Reykjavik server's IP address (Enter to add it later)" "an IPv4 address"
    ask NODE_BUC v_host_or_none "Bucharest server's IP address (Enter to add it later)" "an IPv4 address"
    ask WALLET_BTC v_wallet "Bitcoin wallet's PUBLIC key (zpub/xpub), or \"later\"" \
        "the account's extended PUBLIC key. Never a private key or seed words"
    write_conf
else
    die "$CONF does not exist and there is no terminal to ask on. ./scripts/launch.sh --help lists the settings."
fi

DOMAIN="${DOMAIN,,}"
v_domain "$DOMAIN" || die "DOMAIN must be a bare name such as 0trustvpn.com"
v_email "$EMAIL"   || die "EMAIL is not an email address"
v_host "$CONTROL"  || die "CONTROL must be an IPv4 address, or user@address"
for v in NODE_ZUR NODE_REY NODE_BUC; do
    v_host_or_none "${!v}" || die "$v must be an IPv4 address, or user@address"
done
for v in SPARE_ZUR SPARE_REY SPARE_BUC; do
    printf -v "$v" '%s' "${!v//[[:space:]]/}"
    for a in ${!v//,/ }; do
        [[ "$a" != *@* ]] && v_host "$a" || die "$v must be IPv4 addresses with commas between them"
    done
done
for v in NAME_ZUR NAME_REY NAME_BUC; do
    printf -v "$v" '%s' "${!v//[[:space:]]/}"
    for a in ${!v//,/ }; do
        v_domain "$a" || die "$v must be host names with commas between them"
        [[ ! "$a" =~ vpn|0trust|wireguard|proxy ]] || die "$v: '$a' tells a filter what the server is. Use a name that does not."
    done
done
WALLET_BTC="${WALLET_BTC:-later}"
[[ "$WALLET_BTC" != ?prv* ]] || die "WALLET_BTC is a PRIVATE key. Take it out of $CONF, treat that wallet as compromised, and use the public key (zpub)."
v_wallet "$WALLET_BTC" || die "WALLET_BTC must be an extended public key (zpub/xpub), or \"later\""
case "$CLOUDFLARE" in yes|no) ;; *) die "CLOUDFLARE must be yes or no" ;; esac
for v in WG_PORT OBFS_PORT; do
    [[ "${!v}" =~ ^[0-9]{1,5}$ ]] && (( ${!v} <= 65535 )) || die "$v must be a port number"
done
(( WG_PORT > 0 )) || die "WG_PORT must be a port number"
[[ "$WG_PORT" != "$OBFS_PORT" ]] || die "WG_PORT and OBFS_PORT must differ"
# The multi-hop range is forwarded away before either could see a packet.
for v in WG_PORT OBFS_PORT; do
    (( ${!v} < 52000 || ${!v} > 59999 )) || die "$v must be outside 52000-59999, which multi-hop uses"
done

ip_of() { printf '%s' "${1##*@}"; }
REGIONS=()
declare -A NODE COUNTRY=([zur]=CH [rey]=IS [buc]=RO)
for r in zur rey buc; do
    v="NODE_${r^^}"
    [[ -n "${!v}" ]] && { NODE[$r]="${!v}"; REGIONS+=("$r"); }
done
dup="$( { ip_of "$CONTROL"; echo; for r in ${REGIONS[@]+"${REGIONS[@]}"}; do ip_of "${NODE[$r]}"; echo; done; } | sort | uniq -d)"
[[ -z "$dup" ]] || die "$dup is listed twice. Each role needs its own server."

(( ${#REGIONS[@]} == 3 )) \
    || warn "${#REGIONS[@]} of 3 nodes are listed in $CONF. The website promises Zurich, Reykjavik and Bucharest."

# ---------------------------------------------------------------------------
# ssh
# ---------------------------------------------------------------------------
KEY="$DIR/id_ed25519"
MUX="$(mktemp -d /tmp/ztv.XXXXXX)"
trap 'for s in "$MUX"/*; do [[ -S "$s" ]] && ssh -o ControlPath="$s" -O exit x >/dev/null 2>&1 || true; done; rm -rf "$MUX"' EXIT
SSH_OPTS=(-i "$KEY" -o UserKnownHostsFile="$DIR/known_hosts"
          -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15
          -o ServerAliveInterval=20 -o ServerAliveCountMax=6
          -o ControlMaster=auto -o ControlPersist=120 -o ControlPath="$MUX/%C")
login() { [[ "$1" == *@* ]] && printf '%s' "$1" || printf 'root@%s' "$1"; }

# on HOST [NAME=value...] <<'SH' : run a script there as root. The values and
# the script travel on stdin, so no secret is ever in a process list.
# The braces make bash read all of it before running any, and give commands
# inside it an empty stdin instead of the rest of the script.
on() {
    local host="$1" kv; shift
    { for kv in "$@"; do printf 'export %s=%q\n' "${kv%%=*}" "${kv#*=}"; done
      echo '{ set -euo pipefail'; cat; printf '\nexit 0; } </dev/null\n'
    } | ssh "${SSH_OPTS[@]}" -o BatchMode=yes "$(login "$host")" \
        'if [ "$(id -u)" = 0 ]; then exec bash -s; else exec sudo -n bash -s; fi'
}

# The same, with the full output in a log and only its headlines on screen.
on_logged() {
    local name="$1" log="$DIR/logs/$1.log" rc=0; shift
    printf '\n===== %s =====\n' "$(date -u +%FT%TZ)" >> "$log"
    on "$@" 2>&1 | tee -a "$log" | { grep --line-buffered -E '\[(✓|!)\]' || true; } || rc=$?
    [[ "$rc" == 0 || -n "${NO_TAIL:-}" ]] || {
        printf '%s\n' "--- the last lines from $name:" >&2
        tail -n 25 "$log" >&2
    }
    return "$rc"
}

if [[ "$MODE" == dashboard ]]; then
    [[ -s "$KEY" ]] || die "no ssh key in $DIR yet. Run ./scripts/launch.sh first."
    echo "Leave this window open, then open https://localhost:8443/admin"
    echo "The browser warns that the certificate is for $DOMAIN. That is expected here."
    [[ -s "$DIR/dashboard-login.txt" ]] && echo "Your login is in $DIR/dashboard-login.txt"
    exec ssh "${SSH_OPTS[@]}" -o ControlMaster=no -o ControlPath=none \
        -N -L 8443:127.0.0.1:443 "$(login "$CONTROL")"
fi

ALL=("$CONTROL"); for r in ${REGIONS[@]+"${REGIONS[@]}"}; do ALL+=("${NODE[$r]}"); done
label() {
    local r
    [[ "$1" == "$CONTROL" ]] && { printf 'control plane (%s)' "$(ip_of "$1")"; return; }
    for r in "${REGIONS[@]}"; do [[ "${NODE[$r]}" == "$1" ]] && printf '%s (%s)' "$r" "$(ip_of "$1")"; done
}

step "Checking the wallet and the backup key"
PIN="$(cat "$REPO/scripts/wallet.pin")"
# A wrong wallet key has no symptom at all: customers pay, and the money goes
# where the owner cannot reach it. So a person compares the first address
# once, whatever the pin says.
if [[ "$WALLET_BTC" != later ]]; then
    digest="$(printf '%s' "$WALLET_BTC" | openssl dgst -sha256 | awk '{print $NF}')"
    rc=0; out="$("$REPO/scripts/check-wallet.sh" --count 1 "$WALLET_BTC" 2>&1)" || rc=$?
    (( rc == 0 || rc == 3 )) || die "the wallet key was refused:
$out"
    if ! grep -qxF "$digest" "$DIR/wallet-confirmed" 2>/dev/null; then
        first="$(awk '$1=="0" {print $2; exit}' <<<"$out")"
        if (( CAN_ASK )); then
            echo "  The first address customers would pay into is:"
            printf '\n      %s%s%s\n\n' "$GRN" "$first" "$NC"
            echo "  Open your wallet and look at the first receive address of that account."
            printf '%s  ? Is it exactly the same? [y/N]: %s' "$YLW" "$NC"
            read -r a || a=n
            [[ "${a,,}" == y || "${a,,}" == yes ]] \
                || die "stopped, nothing was changed. Copy the account's extended public key again, and put it in $CONF"
            echo "$digest" >> "$DIR/wallet-confirmed"
        elif (( rc == 3 )); then
            die "this is not the wallet recorded in scripts/wallet.pin. If the change is meant:
    ./scripts/check-wallet.sh --pin <key>"
        else
            warn "nobody has compared the first payment address, $first, with the wallet. Do that before taking money."
        fi
    fi
    # The servers get this wallet's fingerprint, so nothing there accepts
    # another one. The repository's own pin file stays as it is.
    PIN="$(sed "s/^sha256:.*/sha256:$digest/" "$REPO/scripts/wallet.pin")"
    ok "payments go to your own Bitcoin wallet"
else
    warn "no wallet set, so customers can take the free trial and cannot pay. Add WALLET_BTC to $CONF and run this again."
fi

if [[ -z "$BACKUP_KEY" ]]; then
    if [[ ! -s "$KEYS/backup-age.pub" && "$MODE" == launch ]]; then
        command -v age-keygen >/dev/null && command -v gpg >/dev/null \
            || die "backups need a key made on this computer: sudo apt install -y age gpg, then run this again.
    (BACKUP_KEY=skip in $CONF goes without backups.)"
        KEY_OUT_DIR="$KEYS" "$REPO/scripts/generate-keys.sh" backup >/dev/null \
            || die "could not make a backup key. Run ./scripts/generate-keys.sh backup to see why."
        warn "a backup key was made in $KEYS. Copy that directory somewhere safe: without it no backup can be read."
    fi
    [[ -s "$KEYS/backup-age.pub" ]] && BACKUP_KEY="$(tr -d '[:space:]' < "$KEYS/backup-age.pub")"
fi
case "$BACKUP_KEY" in
    skip) BACKUP_KEY=""; warn "backups are off. If the main server dies, every customer loses what they paid for." ;;
    "")   note "a backup key will be made in $KEYS" ;;
    AGE-SECRET-KEY-*) die "BACKUP_KEY is the PRIVATE key. The servers must only get the public one (age1...)." ;;
    age1*) [[ "$BACKUP_KEY" =~ ^age1[0-9a-z]{58}$ ]] || die "BACKUP_KEY is not a whole age public key"
           ok "hourly backups that only your key can open" ;;
    *) die "BACKUP_KEY must be an age public key (age1...), \"skip\", or empty" ;;
esac

step "Reaching the servers"
[[ -s "$KEY" ]] || ssh-keygen -q -t ed25519 -N '' -C 0trust-launch -f "$KEY"
bad=0
for h in "${ALL[@]}"; do
    if ! err="$(on "$h" 2>&1 >/dev/null <<<'true')"; then
        if grep -q 'HOST IDENTIFICATION HAS CHANGED' <<<"$err"; then
            printf '%s[!] %s is not the machine it was last time%s\n' "$RED" "$(label "$h")" "$NC" >&2
            note "If you had it reinstalled: ssh-keygen -R $(ip_of "$h") -f $DIR/known_hosts"
            bad=1; continue
        fi
        if (( CAN_ASK )) && command -v ssh-copy-id >/dev/null; then
            echo "  $(label "$h"): type the password your provider gave you, once."
            ssh-copy-id -i "$KEY.pub" -o UserKnownHostsFile="$DIR/known_hosts" \
                -o StrictHostKeyChecking=accept-new "$(login "$h")" >/dev/null 2>&1 || true
        fi
        if ! err="$(on "$h" 2>&1 >/dev/null <<<'true')"; then
            if grep -q 'sudo:' <<<"$err"; then
                printf '%s[!] %s: the login works, but it may not use sudo without a password%s\n' "$RED" "$(label "$h")" "$NC" >&2
                note "On that server: echo '${h%%@*} ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/launch"
                note "Or let root log in with the key below, and drop \"${h%%@*}@\" from $CONF"
                bad=1; continue
            fi
            printf '%s[!] cannot log in to %s%s\n' "$RED" "$(label "$h")" "$NC" >&2
            note "$(tail -n 1 <<<"$err")"
            bad=1; continue
        fi
    fi
    ok "$(label "$h")"
done
(( bad == 0 )) || die "add this key to those servers in your provider's panel, then run this again:

$(cat "$KEY.pub")

    Nothing has been changed on any server."

if [[ "$MODE" != verify ]]; then
step "Checking the servers can do the job"
# Every server before any server, so a wrong one costs a minute and not a
# half-built deployment.
for h in "${ALL[@]}"; do
    role=node; [[ "$h" == "$CONTROL" ]] && role=control
    fine=1
    on "$h" ROLE=$role <<'SH' || fine=0
no() { echo "    - $*"; BAD=1; }
BAD=0
. /etc/os-release
[ "${ID:-}" = ubuntu ] && [ "${VERSION_ID:-}" = 24.04 ] || no "it runs ${PRETTY_NAME:-an unknown system}; reinstall it with Ubuntu 24.04"
[ "$(ps -p 1 -o comm= 2>/dev/null || cat /proc/1/comm)" = systemd ] || no "it does not run systemd"
case "$(uname -m)" in x86_64|aarch64) ;; *) no "unsupported processor $(uname -m)" ;; esac
[ "$(df -Pm / | awk 'NR==2{print $4}')" -ge 2048 ] || no "less than 2 GB of disk is free"
[ "$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)" -ge 400 ] || no "less than 512 MB of memory"
if [ "$ROLE" = node ]; then
    [ ! -f /etc/0trust/api.env ] || no "a control plane is installed on it"
    if ip link add dev ztvprobe type wireguard 2>/dev/null; then ip link del ztvprobe
    else no "it cannot run WireGuard. It is probably an LXC or OpenVZ server; order a KVM one"; fi
else
    [ ! -f /etc/0trust-node.env ] || no "a VPN node is installed on it"
    for p in 80 443; do
        who="$(ss -lntpH "sport = :$p" | awk 'NR==1')"
        [ -z "$who" ] || case "$who" in *nginx*) ;; *) no "something else is using port $p" ;; esac
    done
fi
[ $BAD = 0 ]
SH
    if (( ! fine )); then
        bad=1
        printf '%s[!] %s is not suitable, for the reasons above%s\n' "$RED" "$(label "$h")" "$NC" >&2
    else ok "$(label "$h")"; fi
done
(( bad == 0 )) || die "nothing has been changed on any server"

for r in ${REGIONS[@]+"${REGIONS[@]}"}; do
    c="$(on "${NODE[$r]}" <<<'curl -4 -fsS --max-time 10 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null | sed -n s/^loc=//p || true' || true)"
    if [[ "$c" == "${COUNTRY[$r]}" ]]; then ok "$r is seen in the right country ($c)"
    elif [[ -n "$c" ]]; then
        warn "$r should be in ${COUNTRY[$r]} but the internet places it in $c. The website promises the country, so check with the provider."
    else note "$r: could not look up its country"; fi
done

step "Checking the domain"
WANT="$(ip_of "$CONTROL")"
for n in "$DOMAIN" "www.$DOMAIN"; do
    got="$(on "$CONTROL" N="$n" <<<'getent ahostsv4 "$N" | cut -d" " -f1 | sort -u | tr "\n" " " || true' || true)"
    got="${got% }"
    if [[ "$got" == "$WANT" || ( "$CLOUDFLARE" == yes && -n "$got" ) ]]; then ok "$n points at ${got}"
    else
        printf '%s[!] %s points at %s, not at the main server%s\n' "$RED" "$n" "${got:-nothing}" "$NC" >&2
        bad=1
    fi
done
(( bad == 0 )) || die "at the company where you registered $DOMAIN, set these two records, wait
    a few minutes and run this again. Nothing has been changed on any server.

        A   @     $WANT
        A   www   $WANT

    If the domain goes through Cloudflare's proxy, put CLOUDFLARE=yes in $CONF."
[[ "$DOMAIN" == 0trustvpn.com ]] \
    || warn "the apps and the website are built for 0trustvpn.com, not $DOMAIN. Customers' apps will not find this server until they are rebuilt."
fi

if [[ "$MODE" == plan ]]; then
    printf '\n%s  Everything is ready. ./scripts/launch.sh does it for real.%s\n' "$GRN" "$NC"
    for t in ${TODO[@]+"${TODO[@]}"}; do echo "    - $t"; done
    exit 0
fi

# ---------------------------------------------------------------------------
# Install
# ---------------------------------------------------------------------------
# The code goes over ssh as one commit without history: the servers need no
# access to the repository, and old history stays off machines that could be
# seized. Fixed dates make the same code the same commit.
send_code() {
    local host="$1" when tree
    if ! on_logged "$2" "$host" SRC="$SRC" <<'SH'
command -v cloud-init >/dev/null && timeout 600 cloud-init status --wait >/dev/null 2>&1 || true
# A fresh VPS updates itself on first boot and holds apt's locks meanwhile.
echo 'DPkg::Lock::Timeout "600";' > /etc/apt/apt.conf.d/50-0trust-lock-wait
export DEBIAN_FRONTEND=noninteractive
for i in $(seq 60); do
    if apt-get update -qq && apt-get install -y -qq git sudo curl iproute2 ca-certificates >/dev/null; then break; fi
    [ "$i" -lt 60 ] || { echo "[!] apt does not work on this server"; exit 1; }
    sleep 10
done
[ -d "$SRC/.git" ] || git init -q "$SRC"
cd "$SRC"
# Edits made by hand on the server are put aside, not lost: git stash list
if git rev-parse -q --verify HEAD >/dev/null && [ -n "$(git status --porcelain -uno | grep -v ' scripts/wallet.pin$' || true)" ]; then
    git -c user.name=0trust -c user.email=launch@localhost stash push -q -m "before launch.sh"
    echo "[!] $SRC had been edited by hand. The edits are in: git -C $SRC stash list"
fi
git checkout -q --detach 2>/dev/null || true
SH
    then die "could not prepare $(label "$host")"; fi
    when="$(git -C "$REPO" log -1 --format=%ct)"
    tree="$(GIT_AUTHOR_NAME=0trust GIT_AUTHOR_EMAIL=launch@localhost GIT_AUTHOR_DATE="@$when +0000" \
            GIT_COMMITTER_NAME=0trust GIT_COMMITTER_EMAIL=launch@localhost GIT_COMMITTER_DATE="@$when +0000" \
            git -C "$REPO" commit-tree -m "deploy $(git -C "$REPO" rev-parse HEAD)" 'HEAD^{tree}')"
    GIT_SSH_COMMAND="ssh $(printf '%q ' "${SSH_OPTS[@]}" -o BatchMode=yes)" \
        git -C "$REPO" push -q --force \
            --receive-pack="$([[ "$(login "$host")" == root@* ]] || echo 'sudo -n ')git-receive-pack" \
            "ssh://$(login "$host")$SRC" "$tree:refs/heads/deploy" \
        || die "could not send the code to $(label "$host")"
    on "$host" SRC="$SRC" PIN="$PIN" <<'SH'
cd "$SRC"; git checkout -q -f --detach refs/heads/deploy
printf '%s\n' "$PIN" > scripts/wallet.pin
SH
}

if [[ "$MODE" == launch ]]; then
[[ -z "$(git -C "$REPO" status --porcelain -uno -- .)" ]] \
    || note "uncommitted changes in $REPO are not sent, only the last commit is"

step "Main server: website, API, payments"
send_code "$CONTROL" control
wallet=""; [[ "$WALLET_BTC" == later ]] || wallet="$WALLET_BTC"
on_logged control "$CONTROL" SRC="$SRC" DOMAIN="$DOMAIN" EMAIL="$EMAIL" WALLET_BTC="$wallet" \
    BACKUP_KEY="$BACKUP_KEY" CLOUDFLARE="$CLOUDFLARE" ADMIN_ALLOW="$ADMIN_ALLOW" <<'SH' \
    || die "the main server did not install. The full log is $DIR/logs/control.log
    Nothing needs undoing: fix the cause and run this again."
set -- --mode production --non-interactive --domain "$DOMAIN" --email "$EMAIL"
[ -z "$BACKUP_KEY" ] || set -- "$@" --backup-key "$BACKUP_KEY"
[ "$CLOUDFLARE" = no ] || set -- "$@" --cloudflare
[ -z "$ADMIN_ALLOW" ] || set -- "$@" --admin-allow "$ADMIN_ALLOW"
if [ "$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)" -lt 3000 ] && ! swapon --show --noheadings | grep -q .; then
    set -- "$@" --swap 1G
fi
"$SRC/scripts/install.sh" "$@"
curl -fsS --max-time 10 -o /dev/null http://127.0.0.1:8080/api/v1/health
SH

step "App downloads"
origin="$(git -C "$REPO" remote get-url origin 2>/dev/null | sed -E 's#^(git@|ssh://git@)([^:/]+)[:/]#https://\2/#' || true)"
rc=0
on_logged control "$CONTROL" SRC="$SRC" ORIGIN="$origin" <<'SH' || rc=$?
cd "$SRC"
ref=refs/remotes/origin/claude/app-builds
git remote get-url origin >/dev/null 2>&1 || git remote add origin "$ORIGIN"
GIT_TERMINAL_PROMPT=0 git fetch -q --depth 1 origin "+refs/heads/claude/app-builds:$ref"
rc=0; ./scripts/publish-releases.sh --no-fetch || rc=$?
[ $rc = 0 ] || [ $rc = 3 ]
SH
if (( rc != 0 )); then warn "the app downloads were not published. The reason is in $DIR/logs/control.log"
elif ! on "$CONTROL" <<<'ls /var/www/0trust/releases/*/SHA256SUMS.asc >/dev/null 2>&1'; then
    warn "the apps are not signed yet. After scripts/sign-release.sh, run this again to publish the signed ones."
fi

step "Dashboard login"
# Whoever reaches the setup page first owns the dashboard, so take it now.
if on "$CONTROL" <<<'curl -fsS http://127.0.0.1:8080/api/v1/admin/state | grep -q "\"needs_setup\":true"'; then
    pass="$(openssl rand -hex 16)"
    # Written before it is used: a login nobody knows cannot be recovered.
    printf 'https://%s/admin\nusername: operator\npassword: %s\n' "$DOMAIN" "$pass" > "$DIR/dashboard-login.txt"
    on "$CONTROL" BODY="{\"username\":\"operator\",\"password\":\"$pass\"}" <<'SH' >/dev/null \
        || die "could not create the dashboard login"
printf %s "$BODY" | curl -fsS -X POST -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:8080/api/v1/admin/setup
SH
    ok "created; the password is in $DIR/dashboard-login.txt"
else ok "already created"; fi

for r in ${REGIONS[@]+"${REGIONS[@]}"}; do
    h="${NODE[$r]}"
    step "Node $r"
    send_code "$h" "$r"

    arch="$(on "$h" <<<'dpkg --print-architecture')"
    if (( OBFS_PORT != 0 )) && [[ -n "${RELAY_DIR:-}" ]]; then
        # A relay built here, for trying out one that is not released.
        on "$h" SRC="$SRC" <<<'mkdir -p "$SRC/client/dist"'
        f="$SRC/client/dist/0trust-obfs-linux-$arch"
        ssh "${SSH_OPTS[@]}" -o BatchMode=yes "$(login "$h")" \
            "s=; [ \$(id -u) = 0 ] || s='sudo -n'; \$s sh -c 'cat > $f.new && chmod 755 $f.new && mv $f.new $f'" \
            < "$RELAY_DIR/0trust-obfs-linux-$arch" || die "could not send the relay in $RELAY_DIR to $r"
    elif (( OBFS_PORT != 0 )); then
        # The relay is built with the apps. Its hash is read over ssh, so the
        # download itself needs no trust.
        read -r sum file < <(on "$CONTROL" ARCH="$arch" <<'SH' || true
cd /var/www/0trust/releases 2>/dev/null || exit 0
f="$(ls -d */0trust-obfs-linux-"$ARCH" 2>/dev/null | sort -V | tail -n 1)"
[ -z "$f" ] || sha256sum "$f"
SH
) || true
        if [[ -z "${file:-}" ]] || ! on "$h" SRC="$SRC" URL="https://$DOMAIN/releases/$file" SUM="$sum" <<'SH'
f="$SRC/client/dist/0trust-obfs-linux-$(dpkg --print-architecture)"
mkdir -p "${f%/*}"
curl -fsS --max-time 120 -o "$f.new" "$URL"
echo "$SUM  $f.new" | sha256sum -c --quiet
chmod 755 "$f.new"
"$f.new" -version 2>/dev/null | grep -q "relay v2" || {
    echo "the published relay is from an older release than this code" >&2; exit 1; }
mv "$f.new" "$f"
SH
        then die "could not fetch the stealth relay for $r. OBFS_PORT=0 in $CONF does without it."; fi
    fi

    # An enrolled node keeps its token and its key, so customers stay
    # connected through an update. One the control plane no longer knows
    # (it was rebuilt) gets a new token. A revoked one does not.
    spare="SPARE_${r^^}" name="NAME_${r^^}"
    spare="${!spare}" name="${!name}"
    state="$(on "$h" URL="https://$DOMAIN" REGION="$r" WG_PORT="$WG_PORT" OBFS_PORT="$OBFS_PORT" \
        SPARE="$spare" NAME="$name" <<'SH'
e=/etc/0trust-node.env
if ! [ -f $e ] || ! grep -qxF "CONTROL_URL=$URL" $e || ! grep -qxF "REGION=$REGION" $e; then echo new
elif systemctl is-active -q 0trust-meshd && grep -qxF "WG_PORT=$WG_PORT" $e && grep -qxF "OBFS_PORT=$OBFS_PORT" $e \
    && grep -qxF "EXTRA_IPS=$SPARE" $e && grep -qxF "STEALTH_HOST=$NAME" $e; then echo running
else echo installed; fi
SH
)"
    install_node() {   # install_node [token]; without one it uses the node's own
        on_logged "$r" "$h" SRC="$SRC" URL="https://$DOMAIN" REGION="$r" TOKEN="${1:-}" \
            WG_PORT="$WG_PORT" OBFS_PORT="$OBFS_PORT" SPARE="$spare" NAME="$name" <<'SH'
[ -n "$TOKEN" ] || TOKEN="$(sed -n 's/^ZTV_PROVISION_TOKEN=//p' /etc/0trust-node.env)"
export ZTV_PROVISION_TOKEN="$TOKEN"; unset TOKEN
set -- --mode node --non-interactive --control-url "$URL" --region "$REGION" \
    --role both --wg-port "$WG_PORT" --obfs-port "$OBFS_PORT"
[ -z "$SPARE" ] || set -- "$@" --extra-ip "$SPARE"
[ -z "$NAME" ] || set -- "$@" --stealth-host "$NAME"
"$SRC/scripts/install.sh" "$@"
SH
    }
    new_token() {
        # Five years, because an expired token shows only when the node next
        # reboots and cannot come back. It works from that node's address
        # alone, and the dashboard can revoke it.
        on "$CONTROL" REGION="$r" <<'SH' | sed -n 's/.*--provision-token \([A-Za-z0-9_-]*\).*/\1/p'
sudo -u 0trust python3 /opt/0trust/api/mint-provision-token.py --region "$REGION" --role both --uses 20 --ttl 157680000
SH
    }
    done_=0
    case "$state" in
        running)   on_logged "$r" "$h" SRC="$SRC" <<<'"$SRC/scripts/install.sh" --refresh-node-files' && done_=1 ;;
        installed) install_node && done_=1 ;;
        new)       ;;
        *) die "could not read the state of node $r" ;;
    esac
    if (( ! done_ )); then
        [[ "$state" == new ]] || on "$h" <<<'journalctl -u 0trust-node-enroll -n 20 --no-pager | grep -qE "Invalid provisioning token|Token expired"' \
            || die "node $r did not come up: $(on "$h" <<<'journalctl -u 0trust-node-enroll -n 20 -o cat --no-pager | grep "^\[enroll\]" | tail -n 1' || true)
    The full log is $DIR/logs/$r.log"
        token="$(new_token)"
        [[ -n "$token" ]] || die "the main server would not issue a token for $r"
        install_node "$token" || die "node $r did not install. The full log is $DIR/logs/$r.log
    Nothing needs undoing: fix the cause and run this again."
    fi
done
fi   # MODE == launch

# ---------------------------------------------------------------------------
# Proof
# ---------------------------------------------------------------------------
FAILED=()
fail() { printf '%s[!] %s%s\n' "$RED" "$*" "$NC"; FAILED+=("$*"); }

step "Proof: what a customer's computer sees"
if curl -fsS --max-time 20 -o /dev/null "https://$DOMAIN/"; then ok "https://$DOMAIN opens with a valid certificate"
else fail "https://$DOMAIN does not open from this computer"; fi
conf="$(curl -fsS --max-time 20 "https://$DOMAIN/api/v1/config" || true)"
if [[ "$WALLET_BTC" != later ]]; then
    if grep -q '"BTC"' <<<"$conf"; then ok "Bitcoin is offered at checkout"
    else fail "the checkout does not offer Bitcoin"; fi
fi
# The dashboard login was made over ssh; from outside it must be shut.
if [[ -z "$ADMIN_ALLOW" ]]; then
    code="$(curl -s --max-time 20 -o /dev/null -w '%{http_code}' "https://$DOMAIN/api/v1/admin/state" || true)"
    if [[ "$code" == 403 ]]; then ok "the dashboard is closed to the internet"
    else fail "the dashboard answers strangers (HTTP $code instead of 403)"; fi
fi

if [[ "$WALLET_BTC" != later ]]; then
    step "Proof: payments"
    # Once per wallet: each invoice uses up one of its addresses, and wallets
    # stop looking after about twenty unused ones.
    if grep -qxF "$digest" "$DIR/payment-proved" 2>/dev/null; then ok "already proved for this wallet"
    elif NO_TAIL=1 on_logged control "$CONTROL" SRC="$SRC" WALLET_BTC="$WALLET_BTC" <<<'python3 "$SRC/scripts/live-check.py" payment'; then
        echo "$digest" >> "$DIR/payment-proved"
    else fail "a test invoice did not work"; fi
fi

if [[ -n "$BACKUP_KEY" ]]; then
    step "Proof: backups"
    if on "$CONTROL" <<<'systemctl start 0trust-backup.service; systemctl is-enabled -q 0trust-backup.timer; find /var/lib/0trust/backups -name "*.db.age" -mmin -5 | grep -q .'; then
        ok "a backup was made just now, and one follows every hour"
        warn "backups stay on the main server until you set ZTV_OFFSITE in /etc/0trust/backup.env there (docs/DR.md)"
    else fail "the backup did not run: journalctl -u 0trust-backup on the main server"; fi
fi

if (( ${#REGIONS[@]} )); then
    step "Proof: real traffic through every node (a few minutes)"
    rc=0
    NO_TAIL=1 on_logged control "$CONTROL" SRC="$SRC" R="${REGIONS[*]}" IP_URLS="${ZTV_IP_URLS:-}" <<'SH' || rc=$?
[ -z "$IP_URLS" ] && unset IP_URLS || export ZTV_IP_URLS="$IP_URLS"
python3 "$SRC/scripts/live-check.py" tunnel $R
SH
    (( rc == 0 )) || fail "traffic does not flow on every route, see above"
fi

step "What only you can do"
on "$CONTROL" SRC="$SRC" <<'SH' > "$DIR/logs/preflight.log" 2>&1 || true
# The code checks ran on GitHub; this server has no toolchain for them.
ZTV_SKIP_VALIDATE=1 "$SRC/scripts/preflight.sh"
SH
sed 's/\x1b\[[0-9;]*m//g' "$DIR/logs/preflight.log" \
    | awk '/BLOCKED$/ {sub(/^ *[^ ]+ +/,""); sub(/ +BLOCKED$/,""); d=$0; next}
           d && /^ +fix:/ {sub(/^ +fix: /,""); print "    - not yet: " d "\n        " $0; d=""}'
grep -q 'passed' "$DIR/logs/preflight.log" || fail "the launch checklist did not run, see $DIR/logs/preflight.log"
for t in ${TODO[@]+"${TODO[@]}"}; do echo "    - $t"; done

echo
if (( ${#FAILED[@]} )); then
    printf '%s  Not working yet:%s\n' "$RED" "$NC"
    printf '    - %s\n' "${FAILED[@]}"
    printf '  Logs are in %s. Running this again is safe.\n\n' "$DIR/logs"
    exit 1
fi
printf '%s  https://%s is up, and everything tested above works.%s\n' "$GRN" "$DOMAIN" "$NC"
printf '    dashboard   ./scripts/launch.sh dashboard\n'
printf '    update      git pull, then ./scripts/launch.sh\n\n'
