# Deploying 0trust

## Everything at once

One command on your own computer sets up all four servers and proves they
work. It takes about five minutes once the servers and the domain exist.

**What you need first**

1. **Four servers** with a fresh Ubuntu 24.04, each with its own IPv4 address.
   One main server (2 GB of memory) anywhere, and one node (1 GB) each in
   Zurich, Reykjavik and Bucharest. The nodes must be **KVM**: LXC and OpenVZ
   servers cannot run WireGuard. If the provider has its own firewall, open
   TCP 22, 80 and 443 on the main server, and TCP 22, TCP and UDP 443, UDP 51820 and
   UDP 52000-59999 on the nodes.
2. **The domain**, with two DNS records of type A, `@` and `www`, holding the
   main server's address.
3. **Your Bitcoin wallet's extended public key** (`zpub...` or `xpub...`). It
   can receive and not spend. Leave it for later if you like: free trials work
   without it.

**Then**, on Linux, a Mac, or Ubuntu under Windows (WSL):

```bash
sudo apt install -y openssh-client git python3 curl openssl gpg age
git clone https://github.com/triedtrueconsulting/0trustvpn && cd 0trustvpn
./scripts/launch.sh --plan      # checks everything, changes no server
./scripts/launch.sh             # does it
```

It asks seven questions the first time, and each server's password once. You
compare one Bitcoin address with your wallet, because a wrong key has no other
symptom: customers pay, and nobody can reach the money.

It then installs the website, API, certificate, payments, app downloads and
encrypted backups on the main server, enrols the three nodes, and creates the
dashboard login. At the end it tests the result as a customer would: it takes
a free trial, opens a real tunnel through every node and between countries,
checks which address websites see, and opens a real invoice and checks that
its address belongs to your wallet. A server that is up and does not work is
reported as not working.

| later | |
| --- | --- |
| open the dashboard | `./scripts/launch.sh dashboard` |
| ship new code, or publish signed apps | `git pull && ./scripts/launch.sh` |
| test everything again | `./scripts/launch.sh --verify` |
| add a node or a wallet | edit `~/.0trust-launch/launch.conf`, run it again |

Running it again is always safe. It keeps the secrets, the database and the
nodes' keys, so connected customers stay connected. `~/.0trust-launch` holds
the ssh key to all four servers and the dashboard password, and
`~/.0trust-keys` the key that opens the backups. Copy both somewhere safe and
never onto a server.

It takes Bitcoin. Zcash and Monero are added afterwards on the main server;
see [Mode 2](#mode-2--production). The rest of this page is what the command
does underneath, for doing it by hand.

## By hand: one server at a time

One script, three modes. All idempotent — re-run to pick up new code or to
repair a half-finished run.

Ubuntu 24.04, root or sudo, 2 GB free disk. Nothing else is assumed — the
installer brings its own packages and refuses early if the box cannot host
what you asked for.

```bash
sudo apt-get update && sudo apt-get install -y git
sudo git clone https://github.com/triedtrueconsulting/0trustvpn /opt/0trust-src
cd /opt/0trust-src

# 0. See exactly what a run would do, changing nothing.
sudo ./scripts/install.sh --dry-run --mode production \
     --domain 0trustvpn.com --email you@example.com

# 1. Kick the tyres: no domain, no TLS, serves on the box's IP
sudo ./scripts/install.sh --mode test

# 2. Real deployment: domain + Let's Encrypt
sudo ./scripts/install.sh --mode production \
     --domain 0trustvpn.com --email you@example.com

# 3. A mesh node, joined to an existing control plane in one command
sudo ./scripts/install.sh --mode node \
     --control-url https://0trustvpn.com \
     --region zur --role both --provision-token ztvp-...
```

`--dry-run` renders everything and touches nothing, which is the safe way to
see what a run would do before letting it near a live box. It still runs the
host checks and reports what it finds; it just does not refuse.

## Before it changes anything

A host preflight runs first, so a box that cannot host what you asked for
costs five seconds rather than a half-finished install:

| check | why |
| --- | --- |
| 2 GB free on `/` | the venv, packages and site need well under a gigabyte; this catches the VPS that is already full |
| ports 80/443 free | another web server already bound means this install will not be reachable. Our own nginx on a re-run is fine |
| the domain resolves | Let's Encrypt has to reach it by name, and certbot runs LAST — discovering it there means everything else is already written. Resolving somewhere else is a warning, not a refusal: behind NAT or a proxy that is legitimate, so it prints both sides and lets you judge |
| the kernel can make a WireGuard interface | fatal for `--mode node`, a warning for `--mode test`. Common to fail on LXC and OpenVZ VPSes; a node needs a KVM host |

`--skip-preflight` opts out.

## Before it says it worked

`systemctl enable --now` returning 0 means systemd accepted the unit, not that
anything is listening. So the installer curls `/api/v1/status/public` and the
site through nginx, and — in test mode with the mesh — checks each WireGuard
interface actually exists, before the summary claims any of it. If something
did not come up it says so, names the `journalctl` line to read, and reminds
you that a re-run is safe.

`--swap 4G` adds a swapfile, enables it, puts it in `/etc/fstab` and sets
`vm.swappiness=10` so a database box reaches for it late. Worth it on a 2GB
control plane, where the alternative is the OOM killer taking out the API
mid-request. It is **refused on `--mode node`**: swap is a persistent file the
kernel can page the WireGuard private key into, and the RAM-only claim on
web/privacy.html depends on there being none. A node short of memory needs
more RAM, not paging — it uses very little.

## What gets installed

| | |
| --- | --- |
| `0trust-api` | control plane on 127.0.0.1:8080 |
| `0trust-proxy` | `/surf` visitor proxy on 127.0.0.1:8081 |
| `0trust-sweep.timer` | hourly account expiry and garbage collection |
| `0trust-backup.timer` | installed but **not enabled** — needs an age key first, see `docs/DR.md` |
| nginx | TLS termination, rate limits, static site |
| `/etc/0trust/api.env` | generated with fresh `NODE_API_PSK` and `ZTV_TRIAL_SECRET` |
| `/var/lib/0trust/0trust.db` | SQLite, schema initialised |
| `0trust-meshd@wg0/1/2` | **test mode only** — three mesh nodes on this box |
| `dnsmasq` | **test mode only** — the mesh resolver on 10.64.0.1 |

Secrets are generated once. A re-run never rotates them — rotating
`NODE_API_PSK` would lock out every mesh node, and rotating
`ZTV_TRIAL_SECRET` would invalidate every challenge in flight. A re-run does
add any config keys your `api.env` predates, leaving your edits alone.

## Mode 1 — test

For seeing the thing work. One VPS becomes the entire product: website,
control plane, admin dashboard, `/surf` proxy, **and a real WireGuard mesh
carrying real traffic.** `0trust connect` works the moment the installer
finishes — there is no second box to build first.

It:

- serves plain HTTP on port 80 on the box's IP, no domain needed;
- brings up three WireGuard interfaces, one per region code, and registers
  each as a node with its real public key:

  | node | region | interface | port | mesh gateway |
  | --- | --- | --- | --- | --- |
  | `zur-01` | zur | `wg0` | 51820 | 10.64.0.1 |
  | `rey-01` | rey | `wg1` | 51821 | 10.64.0.2 |
  | `buc-01` | buc | `wg2` | 51822 | 10.64.0.3 |

- opens udp 52000-59999 for multi-hop entry ports, which nftables DNATs to
  whichever exit the control plane picked;
- masquerades customer traffic out the primary interface and loads the same
  abuse-mitigation egress filter a production node runs — no outbound SMTP, no
  pivoting into private ranges, connection-storm rate limit;
- runs `dnsmasq` on 10.64.0.1 and its IPv6 counterpart, the resolvers every
  client config names;
- carries IPv6 inside the tunnel when the box has working v6 egress. meshd
  probes for a v6 default route plus a global address and reports the answer
  on every heartbeat; where the answer is no, clients get no v6 address and v6
  is blackholed rather than leaked;
- leaves ssh alone, because locking password auth on a box you are holding
  open with a password is how you lose the box.

Then, from your laptop:

```bash
export ZTV_API_BASE=http://<ip>
0trust login                                  # or http://<ip>/trial
sudo 0trust connect --region zur              # single hop
sudo 0trust connect --entry zur --exit rey    # multi-hop
curl https://api.ipify.org                    # should print <ip>
```

### What a one-box deployment cannot prove

The installer prints all of this at the end too. It matters because the
product's claims are about topology, and this topology is not the product's.

- **No TLS.** Account tokens, the admin password and everything else cross the
  network in clear. Do not put a customer on it, and do not reuse a token you
  created here on the real deployment.
- **One machine, one jurisdiction.** `zur`/`rey`/`buc` are three interfaces on
  one host, not three countries. Nothing about the multi-jurisdiction argument
  is being demonstrated.
- **Multi-hop does not hide you here.** On a real deployment the entry node
  forwards UDP it cannot decrypt to an exit node elsewhere, so the exit never
  learns the client's address. Entry and exit are the same host here, so it
  does. The routing is real and worth testing; the privacy property is not.
- **Everything shares one IP.** Control plane, website, proxy and VPN egress.
  Seizing it gets all of them — the exact concentration the production
  topology exists to avoid.
- Payments are unconfigured, so `POST /api/v1/account` returns 502 until you
  fill them in at `/admin`. Free trials work, because they need no provider.

Pass `--no-vpn` to skip the mesh entirely and get the older behaviour:
placeholder node rows, no WireGuard, no packet forwarding. Useful when you
only care about the web side.

### Moving to real nodes

Nothing about the control plane changes. Mint an enrolment token — dashboard
**Nodes → Node enrolment token**, or `api/mint-provision-token.py` — and run
one command on each VPS:

```bash
sudo ./scripts/install.sh --mode node \
     --control-url https://<control plane> \
     --region zur --role both --provision-token ztvp-...
```

The node registers itself, so there are no `mesh_nodes` rows to write. Delete
the local placeholder rows once the real nodes are live.

## Mode 2 — production

Before you run it: point the domain's A/AAAA records at the box and make sure
port 80 is reachable, or certbot cannot complete the HTTP-01 challenge and the
installer stops with that message rather than leaving nginx half-configured.

Afterwards:

1. **Payments.** Edit `/etc/0trust/api.env`, then
   `systemctl restart 0trust-api`.
   - `ZTV_PAYMENT_PROVIDER=btcpay` with `BTCPAY_URL` / `BTCPAY_STORE_ID` /
     `BTCPAY_API_KEY` / `BTCPAY_WEBHOOK_SECRET`. Non-custodial. Your own
     BTCPay or someone else's — either way you run no blockchain node.
   - `ZTV_PAYMENT_PROVIDER=hosted` with the `ZTV_PAYMENT_*` keys. No
     infrastructure at all, but custodial and usually KYC'd. `api/payments.py`
     spells out the trade-off.
   - Webhook URL: `https://<domain>/api/v1/payment/webhook`
   **Taking more than Bitcoin.** The `watch` provider takes BTC, ZEC and XMR,
   and offers exactly the ones it has a wallet for — a coin with nothing
   behind it never appears at checkout.

   | | |
   | --- | --- |
   | BTC | `WALLET_BTC` = your account xpub/zpub. A fresh address per invoice, watched on an Esplora explorer. |
   | ZEC | `WALLET_ZEC` = an account xpub. **Transparent t1 addresses only** — shielded ones cannot be derived from a public key or seen by any explorer. |
   | XMR | No address to paste. Run `scripts/setup-monero-watch.sh` to stand up a view-only `monero-wallet-rpc` against a public remote node, then set `MONERO_WALLET_RPC`. No chain on disk, and nothing on this box can spend. |

   Prices come from a public ticker (`ZTV_PRICE_API`, Kraken by default) — no
   account needed. Confirm what a deployment actually offers with
   `curl -s https://<domain>/api/v1/config | jq .currencies`; the landing page
   renders its copy from the same endpoint.

2. **Mesh nodes.** Until at least one exists, `/wg/register` returns 503.
   `install.sh --mode node` on each VPS with a token from
   `api/mint-provision-token.py`; `scripts/bootstrap-node.sh` if you want to
   name the node yourself and insert its row by hand.
3. **Backups.** Generate an age key and enable `0trust-backup.timer`
   (`docs/DR.md`).
4. The rest of `docs/LAUNCH.md`: signing keys, warrant canary, legal review.

## Mode 3 — node

Turns a fresh VPS into a RAM-only mesh node and joins it to the mesh. It
installs no control plane: no nginx, no database, no website, no wallet.

| | |
| --- | --- |
| `/etc/wireguard`, `/etc/0trust`, `/var/0trust` | tmpfs — the private key and node PSK are RAM only |
| swap | off, and removed from `/etc/fstab` |
| journald | `Storage=volatile` |
| `0trust-node-enroll.service` | fresh key + registration on **every** boot |
| `0trust-meshd.service` | peer sync, DNAT, heartbeat |
| `/etc/0trust-node.env` | root-only, persistent: the enrolment token |
| dnsmasq | bound to the mesh gateway only, no query log |
| nftables | masquerade + abuse egress filter, reapplied at boot |

Get a token first — dashboard **Nodes → Node enrolment token**, or on the
control plane:

```bash
sudo -u 0trust python3 api/mint-provision-token.py \
     --region zur --role both --uses 20 --ttl 31536000
```

**One-shot vs enrolment token.** `--uses 1` is burned on first registration.
That is fine for a box you will never restart, and wrong for anything else:
the node's disk is RAM, so a reboot loses its key, its id and its PSK, and a
burned token cannot bring it back. The box comes up and never rejoins, while
the control plane keeps handing customers an endpoint whose key no longer
exists. `--uses` above 1 mints a token that pins itself to the node's public
IP on first use and re-registers that same node id afterwards.

That token sits on the node's disk, which is a deliberate trade and the only
0trust file there. It is scoped to one region and role, worthless from any
other address, grants no access to customer data, cannot read another node's
peers, and is revocable from the dashboard. Revoke it if the machine leaves
your control: the node keeps running on the PSK it already holds, and simply
cannot register again.

If the provider changes the node's public IP, the pin stops matching — mint a
new token and re-run the installer.

### Updating a node

`git pull` on a node changes nothing the node runs.

The installer copies the node-side scripts into `/usr/local/lib/0trust` and
`/usr/local/bin`, and the systemd units into `/etc/systemd/system`. That is
deliberate: those run at boot, and a node should not depend on a git working
tree still being there. It also means the checkout and the running code are
two different things, and pulling moves only the first.

```bash
cd /opt/0trust-src && git pull
sudo ./scripts/install.sh --refresh-node-files
```

That re-copies exactly what `--mode node` installs, restarts enrolment and
meshd, and then checks two things rather than announcing them: that the
nftables table holds one masquerade pair rather than an accumulated stack,
and that dnsmasq is answering on the mesh gateway. It needs no `--mode`, no
control URL and no token — everything it needs it reads back off the node.
It refuses a box that is not already a node.

The node keeps the WireGuard key it made at boot, so connected customers stay
connected. A **reboot** is different: the key is new, and every customer on
the node has to press Disconnect and then Connect. Connect alone fails, because
the request goes into the dead tunnel. Reboot nodes one at a time, at a quiet hour.

`scripts/audit-verify.sh node-code-current` is the check for this: it compares
the installed scripts against the checkout and fails if they differ. Worth
knowing why it exists. A live node was found running install-time copies while
the tree it had been pulled into was twelve commits ahead — its nftables table
had accumulated one masquerade pair per enrolment (24 rules, which is exactly
12 enrolments of the older script) and its resolver still carried the bind
mode that dies at boot. Both fixes were in the checkout. Both looked deployed,
because the operator had pulled. Every other node check reads the installed
files, so they all reported faithfully on code that was out of date.

### What the node does about being noticed

Every node runs `0trust-obfs`, the stealth relay, on port 443 over UDP and
TCP. The apps use it by default. It has two ways through:

- **Sealed UDP**, the fast one. Every byte is ciphertext, no field is constant
  and handshakes are padded to random lengths, so deep packet inspection has
  nothing to match.
- **HTTPS**, for networks that block UDP or slow it down. A TLS 1.3 connection
  with Chrome's handshake, to a machine that shows strangers a freshly
  installed nginx. The app switches to it by itself when UDP gets no answer, or
  when at least 8% of what it downloads goes missing for 15 seconds, and back
  when UDP works again. Losses on the way up are not measured.

**Maximum stealth** is a switch in the apps (`0trust connect --max-stealth`),
off by default. It uses only HTTPS, pads every packet to the same size, never
falls back to a direct tunnel, and refuses to connect to a node without a
relay. It costs data: a small packet takes as much as a large one.

A two-country route is sealed again between the two nodes, so your hosting
providers do not see WireGuard either. The same connection also reaches the
control plane, end to end encrypted. With stealth on the app goes that way
first, so the customer's network does not see our name being looked up either.
That needs one earlier connect, because that is where the app learns the
node's address: **the very first contact is always direct and shows our
name.** Only maximum stealth never goes direct after that.

`--obfs-port 0` turns the relay off. Clients that land on such a node connect
as plain WireGuard, which a filter recognizes in one packet, and say so.

What it does not do, all of which has to stay said:

- **Not authentication.** Every customer on a node holds the same relay key.
  WireGuard inside is the only thing that says who anybody is.
- **Not traffic-analysis resistance.** An observer sees which address a
  customer talks to, how much and when. By default only small packets are
  padded. Maximum stealth hides packet sizes, and not how much or when.
- **Not a perfect imitation of nginx.** The page, headers and errors are
  nginx's. The TLS handshake is Go's, and a scanner that compares TLS
  libraries can tell. It learns that this is an unusual web server, not that
  it is a VPN.
- **Not protection against a blocked address.** A network that has the node's
  address on a list blocks it whatever it speaks. A new server is the answer.
- **Not a way through a network that inspects HTTPS** with its own
  certificate, or that only allows sites on a list. The app refuses to talk
  to anything but the node's own certificate.
- **Not on every client.** The desktop apps and Android have it. The official
  WireGuard app, which is what an iPhone or an exported QR code uses, speaks
  plain WireGuard on `--wg-port`. On Android 8 and 9 there is no TLS 1.3, so
  only sealed UDP works.
- **On Windows it costs one protection.** WireGuard for Windows blocks all
  traffic outside the tunnel when it claims every address. With stealth on it
  cannot claim the node's own address, so that block does not apply. A
  customer who turns the kill switch on gets it, and a direct tunnel. Name
  lookups are covered either way: with stealth on, a Windows policy rule sends
  every one of them to the tunnel's resolver until the customer disconnects.

The relay runs as its own unprivileged unit, not inside meshd. It parses bytes
an unauthenticated stranger sent to a public port, and meshd holds
CAP_NET_ADMIN over WireGuard, nftables and routing. It forwards only to the
node's own WireGuard ports, to the exits meshd named, and to the control
plane: with a key every customer holds, anything more is an open proxy.

What the node does regardless:

| | |
| --- | --- |
| `--stealth-host <name>` | The name clients ask for in the TLS handshake. By default the name your hosting provider already gives the address, if it points back at it and does not say VPN. Otherwise none. A name of your own that leads to the node also gets a public certificate from Let's Encrypt, so a stranger finds an ordinary website. Certificates are published in open logs, so choose names that say nothing and that nothing connects to each other. |
| `--extra-ip <address>` | Spare addresses rented for the same server. Stealth customers are sent to these and plain WireGuard stays on the main one, which is the one that gets noticed. An account is told two of them and the main one, never the whole list, starts with a different one each day, and moves on by itself when one does not answer. To replace a blocked address, run the installer again with the new list. With `launch.sh`, set `SPARE_ZUR` and `NAME_ZUR`, and the same for `REY` and `BUC`. |
| `--wg-port` | Plain WireGuard, for phones without our app. 51820 by default. Leave 443 to the relay; the installer and the control plane refuse the same port for both. |
| Silence to strangers | Neither WireGuard nor sealed UDP replies to a packet it cannot open, or to a recorded one sent again. |
| Jittered check-in | meshd polls the control plane over its own outbound HTTPS, at an interval that varies (`ZTV_POLL_JITTER`, default ±35%), so there is no metronome in netflow. |
| Nothing branded on the wire | The node sets no hostname of its own, and its certificate names only what `--stealth-host` says. Without a name of your own it is self-signed. Its firewall drops everything but ssh, the ports above and the multi-hop range. |

```bash
sudo ./scripts/install.sh --mode node \
     --control-url https://0trustvpn.com \
     --region zur --role both \
     --provision-token ztvp-...
```

## Cloudflare

Cloudflare in front of the origin changes one thing that matters and one thing
that matters a great deal, so both are here rather than in a footnote.

### Why the install needs to be told

Behind a proxy every connection to the origin comes *from* the proxy, so
`$remote_addr` is a Cloudflare edge address and not the visitor. Four things
in this deployment read it, and all four are wrong without the realip config:

| Reads `$remote_addr` | What breaks |
|---|---|
| the six `limit_req` zones | every visitor behind one edge shares a bucket, so the signup and trial limits stop limiting anyone in particular and start throttling strangers at random |
| `X-Real-IP` → `admin._login_attempts` | eight failed guesses from anywhere lock the operator out — an admin-lockout DoS for anyone who can reach the login endpoint |
| the admin audit log | records a Cloudflare address for every failed login, on the one record read after an intrusion attempt |
| `$remote_addr_anon` | truncates an edge address to a /24, which is privacy-preserving the way a blank page is |

So:

```bash
sudo ./scripts/install.sh --mode production \
     --domain 0trustvpn.com --email you@example.com \
     --cloudflare
```

That fetches Cloudflare's published ranges, writes
`/etc/nginx/conf.d/0trust-realip.conf`, and enables a weekly refresh timer.
It **stops the install** if the list cannot be fetched: a guessed or stale
trust list is worse than none, and a box silently attributing every request
to an edge is the failure this flag exists to prevent.

`--cloudflare-lock-origin` does the same and firewalls 80/443 to Cloudflare's
ranges, so nobody reaches the origin directly. Port 22 stays open to
everything — Cloudflare does not proxy ssh, and locking it would lock you out;
`fail2ban` and the sshd hardening cover that port.

Check it later with:

```bash
sudo /opt/0trust/scripts/cloudflare-ips.sh --check
sudo ./scripts/audit-verify.sh | grep cdn-
```

### DNS records

| Name | Type | Value | Proxy |
|---|---|---|---|
| `0trustvpn.com` | A | origin IPv4 | **Proxied** (orange) |
| `www` | CNAME | `0trustvpn.com` | **Proxied** (orange) |
| `api` | A | origin IPv4 | see below |

Do not publish any record that points at the origin unproxied unless you
intend to — a grey-cloud `AAAA`, a stray `mail` or `cpanel` A record, or an
old record from a previous host all defeat `--cloudflare-lock-origin` by
handing out the address it is protecting.

### The decision you actually have to make

Cloudflare terminates TLS. It can read everything it carries, in clear. For
the marketing site that is which pages someone read and from where. **If
`/api/v1/` is served from a proxied hostname, it also carries
`X-Account-Token` — the entire customer credential — and the admin password
on login.**

For a product whose pitch is that we cannot hand over what we never
collected, a third party that *can* hand it over is not a detail. Two
defensible answers:

1. **Proxy everything.** Simplest, and you get the WAF and DDoS absorption on
   the API too. Cloudflare sees customer tokens. This is disclosed in
   privacy.html §5a, and the `cdn-disclosed` gate fails the audit if the
   disclosure is ever removed while the realip config is present.
2. **Leave the API unproxied.** Point `api.0trustvpn.com` at the origin with
   the orange cloud off, issue its certificate on the origin, and set
   `ZTV_API_BASE` accordingly in the clients. Tokens never cross Cloudflare.
   The cost is that the origin address is published, so the lock-origin
   firewall no longer buys you anything and the control plane absorbs its own
   traffic.

Whichever you choose, privacy.html §5a tells the customer how to check which
one is in force (`dig api.0trustvpn.com` against Cloudflare's ranges) rather
than asking them to take it on faith. Keep that paragraph true.

### Cache and page rules

The site is static and tiny, so most of the defaults are fine. Three that are
not:

- **`/api/*` — cache bypass.** The API is dynamic and some of it is
  authenticated. A cached `/api/v1/account/status` served to the wrong person
  would be the worst bug this product could have.
- **`/canary.txt` and `/canary.txt.sig` — no cache.** A cached canary cannot
  stop appearing, and not appearing is the only thing a canary does. The
  origin already sends `no-store`; make sure nothing overrides it.
- **`/admin*` — cache bypass, and restrict it.** It can ban customers and
  move money. The nginx config ships `allow`/`deny` lines commented out; use
  them, or put it behind Cloudflare Access.

Leave "Always Online" off. Serving a stale cached copy of the status page or
the canary while the origin is down tells people the opposite of the truth.

## Verifying a deployment

```bash
curl -fsS https://<domain>/api/v1/health
curl -fsS https://<domain>/api/v1/status/public | jq
curl -fsS https://<domain>/api/v1/regions | jq
systemctl status 0trust-api 0trust-proxy
journalctl -u 0trust-api -n 50
```

A region shows `degraded` when it has entry capacity but no exit, or the other
way round; `down` when it has neither. One healthy node per region reads
`operational` — that is the intended topology, not a warning.

On a test box the mesh is local, so check it too:

```bash
systemctl status '0trust-meshd@*'
wg show                             # three interfaces, peers appear as clients connect
nft list table inet ztv_fwd_wg0     # multi-hop DNAT for zur-01
nft list table inet ztv_nat         # masquerade
nft list table inet ztv_egress      # abuse filter
ss -ulnp | grep 10.64.0.1:53        # the resolver clients are told to use
```

Each node has its **own** nftables table (`ztv_fwd_wg0`, `..._wg1`, `..._wg2`).
They must not share one: meshd replaces its table wholesale on every poll, so
three daemons on one name would erase each other's rules every thirty seconds
and multi-hop would work only for whichever polled last.

`wg show` listing no peers is normal until a client connects. `wg0` not
existing at all means meshd has not completed a poll — check
`journalctl -u 0trust-meshd@wg0`.

## Firewall and ssh

`--no-firewall` skips UFW, for providers that firewall at the edge.
`--no-ssh-hardening` leaves sshd alone. Production hardening only disables
password auth when it can find an `authorized_keys` to fall back on.

## Uninstall

```bash
systemctl disable --now 0trust-api 0trust-proxy 0trust-sweep.timer
systemctl disable --now '0trust-meshd@*'          # test-mode mesh, if present
nft delete table inet ztv_nat    2>/dev/null || true
nft delete table inet ztv_egress 2>/dev/null || true
for i in wg0 wg1 wg2; do nft delete table inet "ztv_fwd_$i" 2>/dev/null || true; done
rm -f /etc/systemd/system/0trust-*.{service,timer}
systemctl daemon-reload
rm -f /etc/nginx/sites-enabled/0trust /etc/nginx/conf.d/0trust-zones.conf
systemctl reload nginx
# /var/lib/0trust holds the account database — back it up before removing it.
```
