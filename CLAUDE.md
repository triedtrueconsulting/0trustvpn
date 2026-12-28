# 0trust VPN — Claude Code project guide

> This file is read automatically by Claude Code at the start of every
> session. It carries over the context, locked decisions, conventions, and
> gotchas from the project's design so you don't start cold. Keep it current:
> when a decision changes or a new invariant appears, update this file.

## What this is

**0trust** is a commercial, privacy-first mesh VPN service (a Mullvad-style
product) built as a complete, launch-ready codebase. It is a real business:
it takes crypto payments, provisions WireGuard tunnels, and makes verifiable
no-logs claims. Everything parses/builds/validates; what remains before public
launch is operator action (provisioning servers, signing keys, compiling
installers, legal review), not core engineering.

The product routes customer traffic through a mesh of **three server nodes in
three jurisdictions outside the Five/Nine/Fourteen Eyes alliances**, with
single-hop or multi-hop (enter one country, exit another) routing. Accounts
are anonymous 16-char tokens; there's no email/password/identity.

## Repository layout

```
api/            FastAPI + SQLite control plane (main.py is the core)
                payments.py (watch / BTCPay / hosted / card providers),
                sweep.py (expiry sweeper), mint-provision-token.py,
                smoke_test.py
client/         Go module github.com/0trust/cli (Go 1.22, dep: skip2/go-qrcode)
  cmd/0trust/main.go              CLI entrypoint + help text
  internal/api/api.go             Backend HTTP client — CANONICAL wire contract
  internal/config/                Local state (~/.config/0trust/state.json)
  internal/wg/                     Cross-platform WireGuard control:
    wg.go        Shared: GenKeypair (stdlib crypto/ecdh), BuildConfig, WriteConfig
    wg_unix.go   Linux/macOS: wg-quick + wg syncconf
    wg_windows.go Windows: wireguard.exe /installtunnelservice (official service)
  internal/obfs/                  Shadowsocks AEAD transport, BOTH ends:
    shadowsocks.go  packet format (pure stdlib; Pack/Unpack, Overhead=55)
    relay.go        client-side Relay + node-side Server (allowlisted)
    lifecycle.go    Spawn/Stop the detached relay process
  internal/transport/transport.go The one place that decides direct vs
                                  obfuscated — connect, rotate and the GUI
  cmd/0trust-obfs/main.go         The node's relay daemon
  internal/gui/gui.go             Browser GUI server on 127.0.0.1:51827
  internal/gui/assets/            index.html, app.css, app.js (embedded)
  internal/export/export.go       Mobile QR config export
mobile/android/                   Complete Kotlin/Compose app (wireguard-android).
                                  ObfsCrypto/ObfsRelay/AllowedIps.kt are the
                                  app's own copy of the obfuscated transport
                                  and are PURE JVM — no android.* — so CI can
                                  compile and run them against the Go relay.
                                  gradlew + wrapper jar committed; syntax-check.sh
                                  parses the Kotlin with no Android SDK present.
mobile/ios/                       SwiftUI app + WireGuardKit packet-tunnel
                                  extension. project.yml (XcodeGen) generates
                                  the .xcodeproj; syntax-check.sh is a
                                  STRUCTURAL check, not a compile. build.sh
                                  archives and exports (--check runs off a Mac);
                                  fetch-fonts.sh keeps the bundled faces and
                                  the names Theme.swift asks for in step.
installer/windows/                WiX v4 MSI (0trust.wxs), build.ps1,
                                  resources/make-icon.py -> the committed .ico
installer/linux/deb/              build.sh → .deb (amd64+arm64+armhf), TESTED working
installer/linux/nfpm/             build.sh → .rpm (x86_64+aarch64) + Arch package
installer/linux/appimage/         build.sh → AppImage (auto-fetches appimagetool)
btcpay/                           BTCPay Server deploy + integration (lite path)
canary/                           Warrant canary (PGP-signed weekly statements)
support/                          PGP support workflow (WKD, auto-reply)
tor/                              v3 onion mirror (serves browsing, NOT /api)
nginx/0trustvpn.com.conf          Main site config (rate limits, routes, TLS)
scripts/                          bootstrap.sh, bootstrap-node.sh, audit-verify.sh,
                                  backup.sh, release.sh, verify-release.sh,
                                  launch.sh (all four servers over ssh, from the operator's
                   own computer, then live-check.py proves tunnels + payments),
                  install.sh (one-shot VPS), node-runtime.sh
                                  (sysctl/NAT/egress/resolver, shared by the
                                   node bootstrap and the test installer),
                                  preflight.sh (launch gate: is the DEPLOYMENT
                                   finished, as opposed to the code),
                                  generate-keys.sh (the four keys, on the
                                   operator's own machine — never the server),
                                  check-wallet.sh (derive and eyeball the
                                   receive addresses before taking money)
systemd/                          api / sweep / backup / meshd .service + .timer
proxy/                            Visitor web proxy (/surf):
                                  guards.py (the security argument),
                                  rewrite.py, server.py
tests/emulation/                  Full-stack suite: boots the product, drives it
tests/desktop/                    Real tunnels with the real client on macOS,
                                  Windows and Linux runners (apps.yml only)
web/                              (site.css is the shared look, map.svg the route
                                  chart, img/ real app screenshots)
                                  Landing + status/download/help/audit/privacy/
                                  terms/security + trial.html (free-trial signup)
                                  + renew.html (top up an existing token)
                                  + proxy.html / crypto-vpn.html /
                                    multi-hop-vpn.html / linux-vpn.html (the
                                    search landing pages), llms.txt, robots.txt
docs/                             README, LAUNCH, AUDIT, ABUSE, DR
```

## LOCKED operator decisions — do not change without explicit instruction

- **Domain:** `0trustvpn.com` (brand mark "0trustvpn", no slash). A backup
  domain at a different registrar is a launch to-do.
- **Contact email:** `0trustvpn@proton.me` — SINGLE inbox. All role addresses
  (security@, support@, abuse@, legal@) are optional aliases that route here.
  Every web page uses the proton.me address directly.
- **Operating entity: `0trust GmbH`, jurisdiction Switzerland** (chosen
  2026-09-05). Recorded in `web/.well-known/security.txt`, which terms.html §9
  makes the governing law of the contract. It was `0trust INC.` while the
  jurisdiction was undecided; INC. is not a company form that exists under
  Swiss law, so the two lines together were a self-contradiction in a binding
  clause. `test_audit.py` now checks the entity's form against its own
  jurisdiction and that the name does not drift between security.txt,
  AUDIT.md and LAUNCH.md. **This must match the Handelsregister entry exactly
  once registered, canton included** — the strings are set, the company is
  not. Jurisdiction remains a different question from where the servers are;
  see docs/AUDIT.md §2.6.
- **The Bitcoin xpub is NOT recorded here, deliberately.** It used to be. An
  extended public key reveals the wallet's entire balance and transaction
  history to anyone holding it, forever — you cannot rotate one without moving
  the funds — so committing the live key to a repository puts the operator's
  finances on display to everyone with read access. It lives in `WALLET_BTC`
  in `/etc/0trust/api.env` on the control plane and nowhere else.
  `install.sh --wallet <zpub>` puts it there and validates it on the way in;
  `scripts/check-wallet.sh` derives the first addresses from whatever is
  configured so a human can compare them against the wallet. Do that
  comparison: a wrong key issues addresses the operator cannot spend, and
  nothing anywhere reports an error.
- **The wallet's IDENTITY is pinned, in `scripts/wallet.pin`** — the SHA-256 of
  the chosen extended public key and nothing else. A digest reveals nothing
  about the wallet and still catches the realistic mistake: a truncated or
  wrong-account paste derives perfectly valid addresses belonging to somebody
  else. `check-wallet.sh` exits 3 on a mismatch, and `install.sh --wallet`,
  `scripts/preflight.sh` and `btcpay/scripts/configure.sh` all refuse on it.
  **configure.sh checks it before it opens a connection.** The check used to
  sit in step 3, so an operator who pasted the wrong xpub had already
  authenticated, minted an API key and created a store on the BTCPay host
  before a purely local check on an environment variable ran. `test_audit.py`
  [6c] runs the script for real against a listener that counts connections and
  requires zero of them on a refusal — with a positive control
  (`ALLOW_UNPINNED_WALLET=1`) so the assertion cannot be satisfied by a script
  that exits early for some other reason.
  The operator wallet chosen 2026-08-25 is
  `sha256:ac5863cea1b0c134fab8740a50247f1a8e3e6c03c049eaaf01d42377f4bcf484`
  (BIP84, bc1q…). Re-pin with `check-wallet.sh --pin <key>`; never paste the
  key into a file that git tracks. **No extended key belongs anywhere in this
  tree** — `test_audit.py` greps for one, and it has caught a real example key
  in a copy-pasteable runbook command once already.
- **Three mesh nodes only**, all outside Five/Nine/Fourteen Eyes:
  - `zur` = Zurich, Switzerland
  - `rey` = Reykjavik, Iceland
  - `buc` = Bucharest, Romania
  (Norway was rejected earlier — it's in Nine Eyes. Romania replaced it.)
  **These region codes must be identical everywhere** — CLI, GUI, Android,
  iOS app, API defaults, docs, landing-page terminal demo.
- **Currencies: BTC, XMR, ZEC, ETH** (LTC was dropped; ETH was dropped and
  then re-added). The codes live in `payments.CURRENCIES`, the BTCPay checkout
  config, and web/index.html's crypto tabs — keep them in step.
  **But what a deployment can actually take depends on its provider**, and
  `currencies_for()` is the authority: `watch` returns BTC alone, card
  providers return "USD (card)", everything else returns all four. The
  checkout replaces its tabs from `/api/v1/payment/{id}/methods`, and the
  static copy is written for the FLOOR — what `currencies_for("watch")` can
  take, i.e. Bitcoin — because that is the state a fresh install launches in.
  A page may upgrade itself from `/api/v1/config`; index.html does. Never
  write a coin into copy that the default provider cannot issue an address
  for: `test_site.py` fails on it, and it once shipped a MONERO ACCEPTED
  ticker over a deployment that could only take BTC.
- **The `watch` provider takes BTC, ZEC and XMR, and the three do NOT work
  the same way.** BTC and ZEC derive a fresh address per invoice from the
  operator's extended PUBLIC key (`chainwatch.py`) and ask a public explorer
  whether it was paid — Esplora for BTC (`NODE_RPC_BTC`), Blockchair or
  Esplora for ZEC (`NODE_RPC_ZEC`), the reader chosen from the URL. **Zcash
  means TRANSPARENT t1 addresses only**; shielded ones cannot be derived from
  a public key or seen by an explorer, and are never offered.
  **Monero has neither.** The chain publishes no recipient and no amount, so
  no explorer can answer for it — detection needs the private view key and a
  block scan. `monerowatch.py` talks JSON-RPC to a view-only
  `monero-wallet-rpc` (`MONERO_WALLET_RPC`) pointed at a public remote node:
  no chain on disk, no spending authority, a subaddress per invoice allocated
  by the wallet. Never write a Monero scanner here.
- **Atomic units are per coin: 1e8 for BTC and ZEC, 1e12 for XMR**
  (`payments.COIN_UNITS`). The poller hardcoded 1e8, which made a dust
  payment settle a whole XMR invoice. Never compare amounts as floats.
- **Confirmation depth is enforced, per coin, and it is not the same as
  "in a block".** `ZTV_BTC_CONFIRMATIONS` (1), `ZTV_ZEC_CONFIRMATIONS` (5) and
  `XMR_CONFIRMATIONS` (10) decide when an invoice credits. Only Monero honoured
  its setting; BTC and ZEC read an explorer's `chain_stats`, which counts a
  transaction from the moment it is mined, so Zcash credited one block deep
  while the dashboard label said five. Depth costs extra explorer calls
  (`/blocks/tip/height`, the address summary and the address's txs for
  Esplora; `utxo[].block_id` against `context.state` for Blockchair) and is
  taken only when the operator asked for more than one.
  **Both depth readers now refuse a truncated answer rather than guess.**
  Esplora returns 25 confirmed transactions per page and Blockchair 100
  unspent outputs, neither says it truncated, and an invoice address is
  published to whoever is paying — while BIP84 derivation is sequential, so
  one past customer can predict the next addresses and dust them. The two
  readers failed in OPPOSITE directions, which is why both needed a guard:
  Esplora summed one page and silently under-credited (the customer pays, the
  invoice never settles, nothing logs why), while Blockchair's
  `received - unspent` term — there so a swept address does not read as
  unpaid — counted every output missing from a truncated list as confirmed,
  crediting money whose depth was never seen. Esplora now compares the page
  against `chain_stats.funded_txo_sum` and Blockchair against its own page
  limit; either shortfall raises, which the poller treats as "ask again next
  minute" and which puts the address in a log line a human can act on. `/api/v1/config` publishes `confirmations` so no
  page restates the numbers — the site used to say "activates on the first
  confirmation", which was false for two of the three coins.
- **A `SETTING_SPECS` entry's `"default"` is a claim the dashboard renders.**
  An unset field showed as an empty box, which tells the operator nothing —
  a blank "ZEC confirmations before crediting" could mean 1 or 5, the number
  the confirmation-depth invariant exists to pin down. The spec carries the
  fallback and the dashboard shows it as the placeholder, so it is a statement
  about what the service does and needs a gate like any other.
  `test_admin.py`'s `[defaults]` block checks every declared default against
  the RUNNING system — `/api/v1/config`, a provider or watcher built with
  nothing configured, or a child process with the overrides stripped — and its
  last check fails if a spec declares a default no case there verifies.
  Declare one only where that is possible; a second written-down copy is the
  drift this project keeps finding.

- **The default provider is `watch`, defined once in
  `payments.DEFAULT_PROVIDER` and read through `payments.provider_name()`.**
  The literal `"btcpay"` was the fallback at six call sites and in
  `systemd/api.env.example`, so an operator who copied the example, or who
  lost the line, got a provider they had not configured — and
  `poll_invoices.py` returns immediately unless the provider is `watch`, so
  that deployment took real payments and credited none of them.
- **`currencies_for("watch")` asks the provider, and the provider asks the
  configuration.** A coin with no wallet behind it is not offered — otherwise
  the checkout sends a customer to an address that does not exist. Adding a
  coin means adding a wallet setting AND a way to be told it was paid.
- **USD conversion is its own dependency** (`ZTV_PRICE_API`, Kraken by
  default). It used to come from Esplora's `/v1/prices`, which only
  mempool.space serves — pointing `NODE_RPC_BTC` at another Esplora silently
  broke invoice creation while address lookups kept working.
- **No self-hosted blockchain node.** `ZTV_PAYMENT_PROVIDER` picks between
  `watch` (default: derive a receive address per invoice from the operator's
  own xpub and confirm via a public explorer — non-custodial, no account
  anywhere, no chain data; BTC and ZEC by explorer, XMR by view-only wallet,
  whichever have a wallet configured), `btcpay` (your own or somebody else's
  BTCPay instance — non-custodial, more coins, but something has to run
  BTCPay), `hosted` (a commercial gateway, no infrastructure at all, but
  custodial and usually KYC'd), and `stripe`/`square` (cards, which mean a
  real identity behind every payment). `api/payments.py` documents the
  trade-off; if the audit pack ever leans on the payment path, reconcile it
  with whichever provider is actually configured.
- **`watch` is the only provider that works on a fresh VPS**, which is why it
  is the installer default: paste `WALLET_BTC` and paid signup works. It has
  no webhook — settlement is `0trust-poll.timer` asking an Esplora explorer
  once a minute — because a webhook needs a public callback URL and a TLS
  certificate, and polling needs one outbound HTTPS request.
- **Never put a private key anywhere near this.** `api/chainwatch.py` takes an
  extended PUBLIC key and cannot sign. Its derivation is checked against the
  BIP84/BIP173 vectors in `test_chainwatch.py`, and against private derivation
  computed independently in the test — never against its own output. A bug
  here sends customers to addresses the operator cannot spend, silently, with
  every health check green.
- **One address per invoice.** The index comes from the `address_index`
  counter inside `db(write=True)`; two signups sharing an address makes two
  payments of the same amount impossible to attribute. A plain address in
  a wallet slot is refused. It used to be accepted and reused, and since an
  invoice settles when its address has received enough, every subscription
  after the first sale was free. `_fresh_address_index()` also skips an
  address that already holds money, because restoring a backup winds the
  counter back.
- **Free trial: one week, no identity.** A browser grinds a proof-of-work
  stamp, redeems it for an ordinary anonymous token, and the account expires in
  `ZTV_TRIAL_DAYS` days (default 7) with a lower device cap. Paying converts the
  same account and stacks the paid months on whatever the trial had left.
  **Nothing hardcodes the length in copy.** `GET /api/v1/config` publishes
  `trial.days` and a phrased `trial.label`; the landing page, trial page,
  /surf banner and desktop GUI all render from it, so an operator changing the
  setting in the dashboard never leaves a page advertising the old offer. The
  proxy keeps a word-for-word copy of the phrasing for when the control plane
  is unreachable, and a test asserts the two never disagree.
- **`/surf` is a funnel, not a product.** A page reader that covers one browser
  tab. Separate service, separate port, so it can be killed without touching
  the control plane — and the UI must keep saying plainly what it is not.
  Overstating it would be claim-vs-reality drift on our most visible page.
- **iOS:** the branded app was built on explicit go-ahead (2026-09-04). The
  source under `mobile/ios/` is complete — SwiftUI app plus a WireGuardKit
  packet-tunnel extension, `project.yml` generates the Xcode project. **It
  compiles, unsigned, for a device** (`apps.yml`, on a GitHub Mac, first green
  2026-12-25) and **nothing has ever run it**. WireGuardKit comes from
  `fetch-wireguard.sh`, which pins a commit and patches what Xcode refuses. `mobile/ios/build.sh` is the release path (archive,
  export, and a `--check` mode that runs the Mac-independent parts anywhere);
  it carries the same "nobody has run this" warning for the same reason.
  Shipping it still needs the Apple Developer Program, the
  `packet-tunnel-provider` entitlement (a request to Apple, weeks, can be
  refused) and App Review. Until then QR-export into the official WireGuard app
  remains the supported iOS path, and the download page must not promise an
  iOS app that cannot be installed.
  **There is no unsigned option on iOS**, which is the opposite of the Windows
  decision — the MSI ships unsigned on purpose, and an iOS build that is not
  signed by a paid team does not install at all. Never write a sideload
  fallback into iOS copy. The `.ipa` also stays out of `releases/` and
  SHA256SUMS: Apple re-signs what it distributes, so a published hash would
  match nothing a customer can download.
  **The five brand faces are committed under `0trust/Resources/`**, not left
  as an operator step. `Font.custom` takes a PostScript name and substitutes
  the system font when one does not resolve — no error, no log line — so a
  rename in `Theme.swift`, a face missing from `UIAppFonts`, or a file whose
  internal name is not its filename all ship an app that builds, connects and
  looks wrong. `fetch-fonts.sh` names each file after the name read out of the
  file itself and `--check` (wired into validate.sh as `ios-fonts`) proves the
  three lists agree. Note also that `xcodegen generate` WRITES the Info.plist
  at each target's `info.path`, so the tunnel's `NSExtension` block has to be
  in `project.yml` as well as in the committed plist — without it, generating
  the project destroys the declaration that makes the extension a packet
  tunnel, and the app sits at "connecting" with nothing naming the cause.
- **Design system:** warm-dark palette
  `--bg #0c0c0a  --ink #f4ede0  --amber #d4a574  --terra #c44536  --moss #7d8f5a  --line #2a2820`.
  Fonts: Instrument Serif (headings), JetBrains Mono (things compared
  character by character: tokens, addresses, commands — not labels),
  IBM Plex Sans (everything else). Weights 400 and 500. Dark-only product.
  One look across the website (`web/site.css`), the desktop window
  (`gui/assets/app.css`) and Android (`Theme.kt`, faces bundled in `res/font`):
  quiet neutral surfaces, one accent, and one rich element, the ROUTE CHART.
  A dashed line is a route only selected; solid amber is a tunnel that is up —
  never draw a solid line for a tunnel that is not. "You" sits in the Atlantic
  because no client knows where the customer is. `web/map.svg` and
  `gui/assets/map.svg` are one file twice (test_site.py compares them);
  `RouteChart.kt` carries the same geometry. `web/img/` holds screenshots of
  the shipped interfaces: retake them when the interfaces change.

## Architecture invariants (things that must stay true)

- **API wire contract is snake_case**, auth via `X-Account-Token` header (NOT
  Bearer/OAuth — the token IS the credential). `client/internal/api/api.go` is
  the canonical definition; any other client (Android, iOS) must match it
  field-for-field. See "Recurring bug classes" below — this has bitten us.
- **Mesh network is `10.64.0.0/10`** (`MESH_NETWORK` in the API). The node
  egress filter's `CLIENT_NET` and the masquerade rule must match this.
- **IPv6 mesh is `fd0e:5f7a:c21b::/48`** (`MESH_NETWORK6`), a ULA. A device's
  v6 address is its v4 address embedded in the low 32 bits — 10.64.0.5 becomes
  `fd0e:5f7a:c21b::a40:5` — so there is one allocator, not two racing ones.
  That derivation exists three times (`mesh_ip6()` in the API,
  `_derive_gateway6()` in meshd, `ztv_mesh_ip6()` in node-runtime.sh) and a
  test asserts all three agree; a mismatch hands a client an address its node
  does not answer on.
- **`::/0` is always claimed, a v6 address is not.** Clients get a v6 address
  only when the exit node reports working v6 egress (`mesh_nodes.ipv6`, set
  from the heartbeat). Dropping `::/0` to "fix" v6 is how v6 leaks around the
  tunnel on a dual-stack host — without an address it is blackholed, which is
  the safe failure. v6 leaves the exit masqueraded (NAT66), not on a
  per-customer prefix, which would be a tracking identifier.
- **Multi-hop requires entry ≠ exit.** Enforced by `_validate_regions()` in
  the API, shared by both register and rotate endpoints.
- **A multi-hop pair lasts as long as its device.** It lapsed after 24 hours
  and nothing shipped renewed it. Renewal in the client is no answer: a laptop
  asleep past the deadline wakes with a dead tunnel holding the default route,
  so the renewal request cannot get out either.
- **A node joins the mesh by registering itself, never by hand-written SQL.**
  `install.sh --mode node` on a fresh Ubuntu 24.04 VPS does the whole thing:
  RAM-only hardening, a keypair generated in tmpfs, `POST /api/v1/node/provision`
  with a token minted on the control plane, meshd, NAT, egress filter, resolver.
  `scripts/bootstrap-node.sh` remains the manual path for a node you want to
  name yourself, and it still prints an INSERT for the operator to run.
- **`launch.sh` runs on the operator's computer, never on a server.** Whoever
  runs it holds ssh access to every node, and that on the control plane would
  make one seizure four. It only calls install.sh, so there is one installer;
  it sends the code without history, and secrets travel on stdin, never argv.
  Its last word comes from `live-check.py`, which passes only when a page
  fetched through a real tunnel reports the exit node's address.
- **A reboot must be a rejoin, not an outage.** The node's disk is tmpfs, so a
  restart loses its WireGuard key, its node id and its PSK — and a one-shot
  provisioning token cannot bring it back. `provision_tokens.max_uses > 1`
  mints an enrolment token instead: pinned to the node's public IP on first
  use (`bind_ip`), re-registering the SAME node id thereafter rather than
  accumulating a row per boot, and revocable (`revoked_at`). It lives in
  `/etc/0trust-node.env`, the one 0trust file deliberately on persistent disk.
  `scripts/node-enroll.sh` runs on every boot, before meshd.
- **A node does not run the checkout, and `git pull` on one changes nothing.**
  `install_node_files()` in `install.sh` copies the node-side scripts into
  `/usr/local` and the units into `/etc/systemd/system`, because they run at
  boot and a node should not depend on a working tree being there. Correct,
  and for a long time there was no way to ship a node-side fix as a result.
  A live node was found on install-time copies while its checkout was twelve
  commits ahead: 24 masquerade rules (one pair per enrolment, exactly 12
  enrolments of the pre-fix script) and the resolver bind mode that dies at
  boot — both already fixed in the tree, both looking deployed because the
  operator had pulled. Every other node check in `audit-verify.sh` reads the
  INSTALLED files, so all of them reported faithfully on stale code.
  `install.sh --refresh-node-files` re-runs that one function, restarts the
  units and verifies the two observable symptoms; `node-code-current` is the
  gate. The file list lives in that function and nowhere else — a second copy
  in an update script is the whole bug again, and `test_install.py` [7d]
  checks it BY POSITION, because a pasted duplicate is byte-identical to the
  line it was copied from and a value comparison cannot see it.
- **NAT and the egress filter are kernel state that nothing replays.**
  `/etc/nftables.conf` does not include `/etc/nftables.d`, so an exit node came
  back from a reboot doing no masquerading — customer traffic entered the
  tunnel and died silently while meshd went on heartbeating over its own
  outbound HTTPS. `scripts/node-runtime-apply.sh` reapplies them at boot, via
  the enrolment unit on a RAM node and `0trust-node-runtime.service` on a
  manual one.
- **A node's registered endpoint carries the port it actually listens on.**
  `/api/v1/node/provision` used to write `:51820` regardless of `wg_port`, so
  a node on any other port was advertised at an address nothing answered on —
  and looked healthy the whole time, because the heartbeat is a separate
  outbound call.
- **RAM-only ephemeral nodes:** tmpfs paths, swap off, fresh WG keys on boot,
  journald volatile. A seized node reveals nothing operational beyond the
  customers it was itself routing — `/wg/peers` is scoped per node, so one
  node's PSK does not enumerate the customer base. See `device_nodes`.
- **No-logs claims must match reality.** The privacy policy (web/privacy.html),
  terms (web/terms.html), and audit pack (docs/AUDIT.md) all make the SAME
  claims. If you change what the system collects/retains, you MUST update all
  three, and `scripts/audit-verify.sh` must still pass. See discipline note below.
- **`/wg/peers` is scoped to the calling node.** A node gets only the devices
  routed through it, tracked in `device_nodes` and rewritten on every
  register/rotate. The node must identify itself — its own PSK, or `node_id`
  with the shared one. Returning the full roster to anything holding a node
  credential is what the seizure claim above rules out.
- **Device registration is idempotent on the pubkey.** Clients persist their
  keypair, so reconnects re-present the same key. Registering it again returns
  the existing device's config and keeps its mesh IP; it never creates a second
  device or errors. Deregistering is `DELETE /api/v1/devices/{pubkey}` — the
  8-device cap needs an exit or customers get permanently stuck.
- **The proxy never becomes a general-purpose relay.** `proxy/guards.py` is the
  entire security argument: GET/HEAD only, http/https only, ports 80/443 only,
  public unicast destinations re-checked on every redirect, size and time caps,
  content-type allowlist. Read it before touching anything under `proxy/`, and
  keep `test_proxy_guards` passing with nothing patched.
  **`_is_public` names the tunnelled forms explicitly** — IPv4-mapped, 6to4,
  Teredo and NAT64 — rather than resting on `ipaddress`'s own classification.
  `2002:a9fe:a9fe::` is the cloud metadata service in a 6to4 wrapper; all four
  were refused already, but by a standard-library judgement call that has been
  revised before and that nothing here pinned.
- **The CSP contains a proxied page's subresources; it does NOT contain its
  navigation.** `default-src 'self'` forces every image, stylesheet and font
  back through us, `form-action 'self'` covers forms and `frame-ancestors`
  covers framing — but no directive that ships restricts a top-level
  navigation, so `<meta http-equiv="refresh" content="0;url=…">` walked the
  visitor's browser straight to the origin, with their address, under our
  banner. `rewrite.py` rewrites the refresh target through the proxy rather
  than dropping the tag, since a page that redirects is usually doing
  something legitimate. Anything else a page can use to navigate itself
  belongs in that file, not in the CSP.
  **`target` and `rel` are dropped per-tag, never globally.** The rewriter
  claimed to make "every link open in the same tab so the banner stays put"
  and only added `rel`, so `target="_blank"` opened a bannerless tab; and it
  appended `rel` without removing the page's, so `rel="opener"` won on the
  browser's first-wins rule. Dropping both globally to fix that takes `rel`
  off `<link rel="stylesheet">` as well, and a `<link>` with no `rel` is
  ignored — every proxied page renders unstyled. `DROP_ATTRS_BY_TAG` is the
  distinction; `test_proxy.py` covers the fix and the regression.
- **`install.sh --mode test` puts the whole product on one VPS**, VPN included:
  three WireGuard interfaces (`wg0/wg1/wg2` = zur/rey/buc, udp 51820-51822),
  three meshd instances via `0trust-meshd@.service`, real keys in `mesh_nodes`,
  NAT + egress filter + resolver from `scripts/node-runtime.sh`. `--no-vpn`
  restores the old placeholder-rows behaviour. It is a test rig and says so:
  no TLS, one jurisdiction wearing three names, and multi-hop that routes
  correctly but hides nothing because entry and exit are the same host. Never
  soften that wording — it is the difference between a demo and a lie.
- **One nftables table per node, never a shared name.** meshd replaces its
  whole DNAT table on every poll (`ZTV_NFT_TABLE`, default `ztv_forward`), so
  several nodes on one host must each get their own or they erase each other
  every 30s. The test installer sets `ztv_fwd_<iface>`.
- **meshd installs a /32 route per peer.** `wg syncconf` sets AllowedIPs, which
  picks the peer once a packet is on the interface — it does not route anything
  there. One node gets away with it via the `/10` connected route; three
  interfaces in one `/10` do not, and replies go to the wrong interface. Routes
  carry `proto static` so the daemon never deletes the kernel's own.
- **Upstream DNS leaves a node over TLS, or not at all.** dnsmasq's only
  forwarder is a local stubby stub (`ZTV_DNS_STUB`, 127.0.0.1#5353) doing
  DNS-over-TLS to Quad9, authenticated by certificate name — not a pinned
  key, so nothing goes stale, and no resolver list to fetch at boot. It
  forwarded straight to 9.9.9.9 on UDP 53 before, which meant the tunnel
  encrypted the customer's half of the path and published the other half.
  If TLS cannot be established the lookup FAILS; there is deliberately no
  cleartext retry, because a silent downgrade is the same leak unnoticed.
  `ZTV_DNS_ENCRYPTED=0` reverts, loudly, in a comment in the config.
  privacy.html §4d, `docs/AUDIT.md`'s third-party table and
  `node-dns-encrypted-upstream` all state this and must move together.
- **The control channel can run over Tor, and that is about correlation, not
  obfuscation.** `ZTV_POLL_JITTER` hides the check-in's cadence; it does
  nothing about the destination, and every node connecting to the same
  control-plane address lets anyone watching two nodes' uplinks group them
  into one system. `ZTV_CONTROL_PROXY` sends meshd's control traffic through a
  local Tor SOCKS port (stdlib SOCKS5 in meshd — no new node dependency) to a
  SECOND onion from `tor/scripts/control-onion.sh`: unpublished, v3
  client-authorized, and an nginx allowlist of exactly four node endpoints, so
  `/api` still never joins the PUBLIC browsing onion. **There is deliberately
  no fallback to a direct connection** — a silent downgrade restores the
  signal precisely when someone is interfering with Tor, the same reason the
  node's DNS fails closed. Default is off (direct), unchanged.
- **Obfuscation is real, but OPT-IN on both ends — the default is still plain
  WireGuard, which DPI identifies.** Never let copy imply otherwise in either
  direction. A node runs the relay only with `install.sh --mode node
  --obfs-port <n>` (default 0 = off), and a customer uses it only with
  `0trust connect --obfuscate` or the GUI's DPI-protection switch (default
  off, sticky like the kill switch). `client/internal/obfs` is the Shadowsocks
  AEAD packet format, aes-256-gcm, pure stdlib, ONE implementation serving
  both ends — `0trust-obfs` on the node and the client relay in the same
  package. The PSK is used as the master key directly rather than through
  Shadowsocks' MD5 EVP_BytesToKey, so we claim no shadowsocks-libev interop
  and nothing should.
  **The node relay is not a Shadowsocks server and must never become one.**
  Every customer on a node holds the same relay key, so an unrestricted relay
  is an open proxy with a published password. `NewServer` refuses an empty or
  non-loopback allowlist, destinations are the node's own WireGuard ports
  only, and hostnames are rejected outright so it never resolves for anybody.
  **Its flow table is capped (`obfs.MaxFlows`), not merely reaped.** The
  reaper evicts what is idle, which bounds the steady state and not the peak —
  its own comment names running out of file descriptors as the failure mode,
  and a sender doing thousands of packets a second from distinct source ports
  reaches that inside one 30-second tick. The shared key makes "can produce a
  valid packet" a low bar, and the source address is never verified before a
  flow (a socket and a goroutine) is created, so a spoofed one costs the same.
  Above the cap NEW flows are refused and established ones keep working —
  evicting the oldest would let whoever is spraying push real customers off
  the node. The cap only helps if it binds before the fd limit does, so
  `0trust-obfs.service` sets `LimitNOFILE` explicitly and `test_obfs.py`
  checks the two numbers against each other; below the cap, `ListenUDP` fails
  first and the relay's per-packet error log becomes the denial of service.
  **The setting and the fact are different things everywhere.** `Obfuscate` is
  what the customer asked for; `RelayActive` is whether a relay is really
  carrying the traffic, and they differ whenever the node they landed on runs
  none. `transport.Describe`/`Short` read the live process, and a node without
  a relay produces a direct tunnel that SAYS SO rather than connecting as
  though the request had been honoured.
  **The decision lives in `client/internal/transport`, once.** Three callers
  need it — connect, rotate and the GUI's connect handler — and rotate is the
  reason it is shared: rotating moves the ENTRY node, which is the node the
  relay dials, so a relay left running forwards to a box no longer in the
  route. A second copy of this decision is a second chance to forget half of
  it, which is exactly how rotate once shipped configs without the kill switch.
  **MTU is published per transport (`WG_MTU` / `WG_MTU_OBFUSCATED`), never
  computed in a client.** The relay adds 55 bytes (`obfs.Overhead`); a
  handshake is 148 bytes and fits either way, so getting it wrong brings the
  tunnel up healthy and then silently drops full-size packets — which reaches
  the customer as "some sites hang" and is unattributable.
  Also still true and still not obfuscation: port-level camouflage
  (`--wg-port 443`, blends with QUIC in netflow — and it cannot share a port
  with the relay; both ends refuse the collision), WireGuard's own silence to
  unauthenticated packets, a jittered meshd check-in (`ZTV_POLL_JITTER`), and
  keepalive chatter. What obfuscation does NOT give: authentication (shared
  key), traffic-analysis resistance (sizes and timing unchanged), or a way
  through a UDP block (it is UDP in, UDP out). `docs/DEPLOY.md` states all
  four limits and `test_node.py` fails if any one of them goes missing.
- **Clients are handed `DNS = 10.64.0.1` (plus the v6 gateway where v6 is
  carried), so something must answer there.**
  `dnsmasq` on the mesh gateway, **`bind-dynamic`** (an open resolver on the
  public IP is a DNS-amplification abuse report waiting to happen; both bind
  modes bind only what `listen-address` names, so this keeps that property),
  forwarding to `ZTV_DNS_UPSTREAM` (Quad9 by default).
  **It was `bind-interfaces`, and that bound nothing at all.** That mode binds
  the listed addresses once, at startup — and the gateway lives on `wg0`,
  which meshd creates AFTER enrolment has configured and restarted dnsmasq.
  So the address never existed yet, dnsmasq exited with "failed to create
  listening socket for 10.64.0.1: Cannot assign requested address", and
  nothing restarted it. The customer's tunnel came up, reported connected,
  and could not resolve a single name. `node-runtime-apply.sh` even logged
  "dnsmasq will bind 10.64.0.1 once wg0 is up" on that failure, which nothing
  in the tree implemented — the recovery was a sentence, not code. Found on a
  real handset against a real node. The gate for it is
  `audit-verify.sh`'s `node-dns-listening`, which reads the SOCKET TABLE on a
  live node rather than the config: no grep of a config file can see a dead
  daemon, and the config was never the part that looked wrong.
  **The regression check in `test_install.py` first passed with the broken
  directive in place**, because the explanatory comment sits inside the
  heredoc and ships into the rendered config, so `"bind-dynamic" in dns`
  matched the paragraph explaining why `bind-interfaces` is wrong. Both
  resolver checks are anchored to a line start now. That is bug class #17
  exactly, met while writing the guard against the bug the comment
  describes — read directives, never prose.
  **Query logging must stay off** —
  privacy.html §4d and `audit-verify.sh`'s `node-dns-no-query-log` both say so.
- **The per-device pre-shared key is the post-quantum hedge, and it is
  all-or-nothing.** WireGuard mixes a 32-byte PSK into the handshake on top
  of Curve25519, so breaking the curve is not on its own enough to read
  recorded traffic — which is the harvest-now-decrypt-later threat the whole
  product is built against. `devices.psk` holds it, generated by
  `_device_psk()` from `secrets.token_bytes(32)`, and the SAME value goes to
  the client (`preshared_key` in the peer dict) and to the exit node
  (`/wg/peers`). **WireGuard refuses the handshake when one side has a PSK
  and the other does not** — there is no graceful degradation, which makes
  this unlike every other optional feature here. So it is opt-in FROM THE
  CLIENT: `supports_psk` on register and rotate, default false, and the
  stored key exists if and only if the last registration declared support.
  That makes a downgrade self-healing — reinstall an older client and the key
  is cleared rather than left for the node to demand. All three clients set
  the flag inside their API layer, not at call sites: rotate rewrites the
  whole config, and a call site that forgot it is how rotate once shipped
  configs without the kill switch. meshd skips a peer with a malformed PSK
  ENTIRELY rather than configuring it without one, because a peer written
  without a key the control plane published is a tunnel that comes up and
  passes nothing. It is NOT real post-quantum security: the PSK crosses
  classical TLS, so it raises one break to two rather than removing the
  problem. docs/AUDIT.md §5.6 states that plainly and `test_routing.py` [7b]
  checks that both ends always agree.
- **One peer per config, never a list.** WireGuard's AllowedIPs is a routing
  table: a second peer claiming `0.0.0.0/0` takes that prefix off the first.
  Handing the client three "for failover" left one working peer, two inert
  ones, an API naming a node it was not using, and the customer's key in three
  nodes' manifests. `_pick_node` returns exactly one — live before stale,
  roomiest first (`capacity` minus assigned devices, not the declared number),
  requested region preferred between two live nodes. Failover is the client
  reconnecting after its handshake check fails.
- **`0trust connect` proves the tunnel works before saying so.** `wg-quick up`
  never contacts the node, so its exit code means nothing. The client waits for
  a handshake and, if none arrives, says the tunnel is NOT carrying traffic and
  exits non-zero — leaving the interface up, because it still holds the default
  route and dropping traffic beats leaking it.
- **Kill switch is opt-in, sticky, and Linux-only.** `--kill-switch` writes
  wg-quick `PostUp`/`PreDown` iptables rules; `PreDown` must always end in
  `|| true` or a failed teardown strands the user offline. Windows needs
  nothing (WireGuard for Windows does it natively when AllowedIPs covers both
  families); macOS is unsupported and the client says so rather than pretending.
- **`scripts/install.sh` GENERATES the nginx config; `nginx/0trustvpn.com.conf`
  is a reference file it has never installed.** Anything added to the
  reference and not to `render_zones`/`render_common_locations`/the server
  blocks does not exist on a deployed box. That gap held the worst
  claim-vs-reality defect in the product: no `log_format`, no `access_log`,
  no anonymizing map and no logrotate meant a real deployment fell through to
  nginx's stock `combined`, keeping full client IPs, User-Agents and Referers
  for fourteen rotations while privacy.html said the IP was truncated to a
  /24 before it was written. The CSP header and the `/canary.txt` no-store
  block were missing the same way — a cached canary cannot stop appearing,
  which is the only thing a canary does. `test_install.py` [3b] now asserts
  the privacy properties of the RENDERED bytes, and audit-verify reads
  `sites-enabled/0trust` and `conf.d/0trust-zones.conf`, the names the
  installer actually writes.
- **A device or node public key is validated as a real key at ingest, not
  just by length.** A WireGuard pubkey becomes a `PublicKey =` line that
  `wg syncconf` parses AS ROOT on the exit node (`build_wg_config` in
  `wireguard/0trust-meshd.py`), and `wg syncconf` is atomic under
  `check=True` — so one device whose "key" is 44 characters containing a
  newline and a directive fragment breaks peer sync for EVERY customer on the
  node. `_validate_wg_key` in `api/main.py` decodes it and requires 32 bytes;
  `_validate_public_ip` requires a literal IP, because a node's `public_ip`
  is interpolated into an `nft -f` DNAT rule. Both run on
  `WGRegisterRequest`, `WGRotateRequest`, `NodeProvisionRequest` **and the
  admin dashboard's `NodeRequest`** — that fourth one was the ingest path
  nobody had counted, and it had only `min_length=44, max_length=44`, which
  is the exact guard this invariant exists because it was not enough.
  `min_length=44` alone was the old guard and it let all of the above
  through. A test that proves this has to use a key of EXACTLY 44 characters
  with the newline inside them; a longer injection is refused by
  `max_length` and says nothing about whether the key is validated. meshd also skips a malformed peer rather than failing the whole
  sync, as defence in depth — but ingest is the real fix. When a test's `wg`
  stub emits a fake key, it must emit a base64-of-32-bytes shape (the stub in
  `tests/emulation/bin/wg` did not, and every stubbed enrolment was refused
  until it did).
- **The request path is a secret on two routes, so nothing logs it.**
  `DELETE /api/v1/devices/{pubkey}` carries a customer's WireGuard key and
  `GET /api/v1/payment/{invoice_id}/status` carries a bearer capability, so
  both uvicorn (`--no-access-log` in `0trust-api.service`) and nginx (the
  `$uri_anon` map, not `$uri`) have to drop the secret segment. It leaked in
  both places at once for months while privacy.html said device keys never
  appear in our logs and AUDIT.md claimed the access lines were "filtered out
  at the log-format level" — nothing did any filtering. `api-no-access-log`
  and `nginx-log-no-secret-paths` are the gates; `api-log-no-pubkeys` now
  matches a key in either encoding, having previously matched only the JSON
  shape, which is the one place a key is never logged.
- **An `async def` handler must not block.** FastAPI runs a plain `def` in
  the threadpool and an `async def` on the event loop, so a blocking call in
  the second one stalls every other request on that worker. `/surf` was
  `async def` around a urllib fetch with a 12s-per-hop timeout — an
  unauthenticated GET froze the whole service. `payment_webhook` has to stay
  async to read the raw body for its signature, so its blocking half goes
  through `run_in_threadpool`. Grep for `async def` before adding one.
- **Anything read from a third party is read with a cap.** The watch
  provider's whole design is that we run no chain, so settlement is a request
  to a public explorer — and the invoice address is published to whoever is
  paying, so dust-spamming it inflates that address's history for free.
  `payments.MAX_RESPONSE_BYTES` and the matching cap in `monerowatch` turn
  that into a `PaymentError` and a retry next minute. The Go client bounds
  its side too (`api.maxResponseBytes`).
- **An in-memory table keyed by anything an attacker picks has to be
  bounded.** `admin._login_attempts` is keyed by source address and attempted
  username and pruned only the key it was asked about, so an address seen
  once stayed forever — and one IPv6 /64 is 2^64 addresses. It sweeps above
  `_ATTEMPTS_SOFT_CAP` now, dropping aged-out counters first.
- **fail2ban covers sshd and nothing else, and that is a decision, not a
  gap.** `config/fail2ban/0trust.local` is ours, installed by
  `install_fail2ban_jail()` on the control plane AND every node — the package
  used to be added to the control plane with no configuration at all (so the
  distro default was the whole protection) and nodes got neither, while
  `ufw allow 22/tcp` opens that port on every one of them. `harden_sshd()` was
  production-only for the same reason and now runs on nodes too.
  **There is deliberately no nginx jail.** The access log records
  `$remote_addr_anon`, the client address truncated to a /24 before it is
  written, so a jail fed by it cannot ban an attacker — only their /24, and up
  to 254 uninvolved people with them. The privacy property and the IP-banner
  are incompatible and we keep the first; the web tier is defended by nginx
  `limit_req_zone` and `admin._login_attempts`, both of which use the full
  address in memory without recording it. The reasoning lives at the top of
  the jail file, where the next person to notice the "missing" jail will look,
  and `test_install.py` [3c] checks both the decision and its premise.
- **`ops_events` never holds customer data.** Node ids, provider names, counts
  and infrastructure detail only. It is the single table that keeps a running
  narrative of the system's state over time, so an account id in it turns it
  into the activity log privacy.html denies keeping. Alerts fire on
  *transitions*, not states, or the operator gets an hourly stream and silence
  stops meaning anything.
- **The GUI is browser-based, not native.** `0trust gui` runs a localhost web
  server; it's the same code on all 3 desktop OSes. No system tray (v0.2 —
  systray libs were blocked in the original build env). A second `0trust gui`
  finding the port taken hands the user the running instance instead of an
  error — the Start Menu shortcut, desktop icon and autostart entry all run
  the same command.
- **The Android app declares no VpnService of its own.** wireguard-android's
  `GoBackend` brings up its own, and Android resolves an app's always-on VPN
  service by requiring exactly *one* match on the `android.net.VpnService`
  intent filter — a second declaration silently makes Always-on VPN
  impossible to enable. `ZeroTrustVpnService` is a plain foreground service
  that owns the notification.
- **A URL with an already-encoded segment is JOINED, never re-appended.**
  `DELETE /api/v1/devices/{pubkey}` carries a base64 key: it routinely holds
  `/` and `+`, and every one of them ends in `=`, so the segment is
  percent-encoded before it goes in the path. Whatever joins it to the base
  must not encode it again. The iOS client used
  `base.appendingPathComponent(path)`, which escapes the component it is
  handed — a `%3D` comes back out as `%253D`, the server matches no device,
  and the one call an account at its device cap needs returns 404. Nothing has
  ever compiled that app, so it would have surfaced as a stuck customer.
  Android concatenates and says why; iOS now does the same
  (`URL(string: joinBase + path)`, with the trailing slash trimmed off the
  base). `test_ios.py` asserts both clients build it the same way, reading the
  sources with comments STRIPPED — the first version of that check read the
  paragraph explaining why `appendingPathComponent` is not used and passed.

- **The mobile device keypair is generated once and persisted — both apps.**
  iOS keeps it in the keychain (`DeviceIdentity.loadOrCreate`), Android in
  encrypted preferences. Registration
  is idempotent on the pubkey, so a stored key means a reconnect reuses the
  same device and mesh IP. Generating one per connect — which it did — burns
  the account's device cap in a handful of connects and then locks the
  customer out. The app also has a device list and a delete for the same
  reason the CLI does.
- **User-facing product name is `0trustvpn`; the CLI binary is `0trust`.**
  Launcher label, Start Menu entry and ARP display name all say 0trustvpn;
  the executable, package files and release artifacts are named 0trust.

- **The installer ASKS for what it was not given, and never on a non-TTY.**
  `scripts/install.sh` with no flags walks the operator through mode, then
  only the questions that follow from it; every question is still a flag so a
  second deployment is silent. A prompted answer runs through the SAME
  validators as a flag — one definition of a valid value. **It must never
  prompt without a terminal**: cloud-init, CI and `curl | bash` have none, and
  a `read` there takes an empty answer or blocks the boot forever, so those
  get the flag-path error plus a line saying why nothing was asked.
  `ZTV_INTERACTIVE=always` is the seam the emulation suite drives it through;
  `--non-interactive` forces the flag path. Two bugs came out of writing that
  test and both are the kind to watch for again: the `INTERACTIVE` assignment
  sat below the flag loop so `--non-interactive` was inert, and `read` at EOF
  re-asked a required question forever — **an installer that hangs**. EOF is
  not an empty answer; any read loop needs that distinction.
- **Backups are asked for at install time, and OFF is said out loud.** The
  database is the only record of what each customer paid for — a token cannot
  rebuild an expiry — and the timer used to ship installed-and-disabled with
  nothing ever asking for a key. `--backup-key age1…` (or the question) writes
  `/etc/0trust/backup-recipients.txt` and enables the timer; no key leaves it
  off and SAYS SO. Only the PUBLIC half ever reaches the server, and pasting
  an `AGE-SECRET-KEY-…` is refused with the reason: whoever seizes the box
  must not be able to read the backups it made. Never enable the timer
  without a recipient — a unit that fails every night looks like backups
  exist, which is worse than none.
- **A refund is an operation, not just a clause.** terms.html §4 promises a
  30-day refund window and nothing implemented one: the operator sent the
  coins back by hand — correctly, the control plane holds no spending
  authority — and the system knew nothing about it, so the account kept every
  day the payment had bought. Pay, use it for twenty-nine days, ask for the
  money back, keep the service. Nobody chose that; it is what a contractual
  promise with no code behind it does.
  `POST /api/v1/admin/invoices/{id}/refund` marks the invoice `REFUNDED` and
  takes back exactly `months * 30` days — the same arithmetic settling it
  added — so refunding one month of three leaves the other two, and refunding
  the only month expires the account and stops it routing. Guarded on stored
  state, not on being called once (bug class #7): a retried POST must not
  revoke twice. **It moves no money and says so in the response**; that stays
  manual and always will, because we hold no keys.
  The clause also said refunds went "through our payment processor's dispute
  flow". The default provider is `watch` — an address derived from the
  operator's own xpub, watched on an explorer. There is no processor and no
  dispute flow, so a binding document described a mechanism that does not
  exist. `test_site.py`'s `[refunds]` block ties the clause, the state, the
  endpoint, the day-revocation and the dashboard control together, matching
  against whitespace-collapsed prose because these pages are hard wrapped and
  a plain substring check misses anything spanning a line break.

- **Renewal exists on every surface that shows the warning.** `sweep.py` told
  every expiring customer to run `0trust topup`; the command did not exist,
  and a test asserted the notice CONTAINED the string, so it watched the words
  and not whether they meant anything. The CLI has `topup` and the GUI has
  an Extend subscription panel. `--status` is a separate path in both:
  checking on a payment must never open a second invoice. Prices come from
  `/api/v1/config`'s `pricing` (from `PRICING`) — a price written into a
  client is bug class #11 with money attached, and `topup` reads the offered
  TERMS from there too rather than carrying its own copy. **An expired account
  can still top up** (`require_account`, not `require_active_account`) or the
  customer is locked out of the one action that fixes their account; routing
  stays refused until payment actually settles.
  **The notice then said "or at 0trustvpn.com", which was true of the domain
  and false of every page on it** — the site's Begin flow opens a NEW account.
  A phone has no command line, so a mobile-only customer was warned, told to
  pay, and given nowhere to do it. `web/renew.html` is that page: token in,
  account confirmed, term picked from `/api/v1/config`, invoice out. The token
  is held in a closure — no `localStorage`, no query string, `X-Account-Token`
  only, because the request path is logged. `test_site.py`'s `[renewal]` block
  reads the URLs and commands back out of sweep.py's notice and requires each
  to resolve: a page in `web/`, a route `install.sh` really renders, a
  subcommand the CLI dispatcher really has.
  **Both phone apps put a link under a notice that names a page**, reading the
  URL out of the notice body so the destination lives in sweep.py and not in
  two more places. A notice is operator-supplied text, so the pattern is
  narrow — our own host, unreserved path characters, no `@` — or a banner
  that opens whatever a message asks it to is a phishing surface handed to
  whoever can post one. `test_ios.py` lifts the pattern out of both sources,
  requires them identical, and runs six hostile bodies through it.

- **Behind a CDN, `$remote_addr` is the edge and four things read it.** The
  seven `limit_req` zones, `X-Real-IP` (which feeds `admin._login_attempts` and
  the admin audit log), and the `$remote_addr_anon` log map. Without the
  realip config every visitor behind one Cloudflare edge shares a rate-limit
  bucket, eight failed logins from anywhere lock the operator out, and the
  anonymised log truncates an edge address to a /24. `install.sh --cloudflare`
  runs `scripts/cloudflare-ips.sh`, which **fetches Cloudflare's ranges and
  refuses to write a list it could not verify** — same fail-closed reasoning
  as the node's resolver and the Tor control channel. It also refuses
  `0.0.0.0/0`, a list shorter than Cloudflare publishes, and anything that is
  not a CIDR: permissive there turns `CF-Connecting-IP` into "pick your own
  address", which voids every rate limit and lets the audit log record a
  fiction. A weekly timer refreshes it. `--cloudflare-lock-origin` firewalls
  80/443 to those ranges and deliberately leaves 22 open, because Cloudflare
  does not proxy ssh.
  **Cloudflare terminates TLS, so it reads everything it fronts** — including
  `X-Account-Token` if `/api/v1/` is on a proxied hostname. privacy.html §5a
  and AUDIT.md §9 say so; `cdn-disclosed` fires BOTH ways (behind a CDN with
  no disclosure, and disclosing one that is not there) and
  `cdn-realip-not-wildcard` refuses a forgeable trust list. docs/DEPLOY.md
  carries the DNS records, the cache rules and the proxy-the-API decision.

- **ufw drops forwarded packets, so every node opens forwarding in ufw too.**
  An accept in our own nftables table does not help: every table on the hook
  votes and one drop wins. `ztv_ufw_open_forwarding` edits ufw's
  before.rules; without it a node handshakes, answers DNS, looks healthy and
  carries nothing.

- **The obfuscation relay's packets must not enter the tunnel they carry.** On
  Linux the relay sets `wg.RelayMark` and the config sets the same FwMark; on
  macOS and Windows the node's address is left out of AllowedIPs. Only
  `transport.Config` writes a client config, and only `wg.Apply` puts one in
  force: `wg-quick up` does nothing when the interface already exists.

- **`Down()` also cleans up after a tunnel that died on its own.**
  `wg-quick down` refuses to run without the interface, which left the kill
  switch blocking a customer who had been told "not connected".

- **The client opens a new connection for every API request** (`api.Transport`).
  A kept-alive one stays on the route it was opened on and hangs once the
  tunnel changes.

- **meshd polls every 5s and heartbeats every 30s.** A new device waits for
  the poll, so it has to stay well under the client's 30s handshake wait.
  Polling has its own nginx zone (`mesh`).

- **A refresh keeps a node's key, a reboot does not.** `node-enroll.sh` keeps a
  key it finds on tmpfs, and the control plane keeps the node's customers when
  the key is unchanged.

- **Backups are hourly and nothing older than five weeks is kept**, on the box
  or off it. privacy.html §8 and AUDIT.md §8 promise that.

- **Every box patches itself, and nothing reboots itself.**
  `install_auto_updates` configures unattended-upgrades on the control plane
  and every node. A RAM-only node is built so nobody logs in, and "nobody logs
  in" and "nobody patches it" are the same sentence otherwise. Security
  origins ONLY — a box that upgrades everything on its own is one where
  WireGuard or nftables behaviour changes overnight, and correctness rests on
  both. `Automatic-Reboot "false"` on both roles for opposite reasons: on the
  control plane a surprise reboot is an outage; on a node a reboot is cheap by
  design but still drops every tunnel it was carrying. Unused kernels are
  removed or /boot fills and apt fails silently for everything else.

- **A provisioning token does not have to go in argv.**
  `--provision-token-file` and `ZTV_PROVISION_TOKEN` exist because a flag
  leaves the credential in the shell history and in `ps` for any local user
  during the install. It is IP-pinned on first use and revocable, so the
  exposure is bounded — not a reason to put it in argv anyway.

- **The SEO generators own more than the JSON-LD now.** A title lives in
  `<title>`, `og:title` and `twitter:title`, and a description in three more;
  hand-maintained they drift, and og:title is what share cards and several
  crawlers read. `gen-seo.py` mirrors them from the canonical pair and
  `--check` catches it. `gen-sitemap.py` owns the route table AND `llms.txt`,
  generated from each page's own description so it cannot describe a page
  that moved.
  **`faq_entries(fn)` works on any page with `.q` blocks**, and the FAQPage
  check in `test_site.py` is PER PAGE — it used to take the first FAQPage
  found anywhere and compare it against help.html's question count, so it
  silently stopped measuring the page it was named after the moment a second
  one existed.

- **The search landing pages are `/proxy`, `/crypto-vpn`, `/multi-hop-vpn` and
  `/linux-vpn`, and the currency gate covers them by a structural rule.** `/surf` is noindex and Disallow'd
  because it renders other people's pages under our origin, so `/proxy` is the
  indexable page ABOUT it and the nav points there — pointing the nav at
  `/surf` made every page carry a crawler dead end. A page naming a coin the
  floor (`currencies_for("watch")`, i.e. BTC) cannot issue must render the
  accepted set live from `/api/v1/config` AND say availability depends on the
  deployment; a word ban would make `/crypto-vpn` impossible to write, and no
  rule at all is a hole you drive a page through. **Ranking for "free vpn" is
  not the goal and should not be** — this is a paid product, that SERP belongs
  to affiliate farms, and the bounce would cost more than the traffic is
  worth. The winnable queries are the ones the product genuinely answers.

- **Search upkeep is automatic only where it can be honest.**
  `scripts/indexnow.py` (daily, `0trust-indexnow.timer`, production on
  0trustvpn.com only) tells IndexNow engines which public pages CHANGED. It
  submits nothing unchanged and nothing before its key file is live. Google
  takes no such notices: the operator adds the sitemap to Search Console once.
  Do not automate page writing. Mass-produced pages are what Google's
  scaled-content policy penalises, and every claim here has to be checked by
  somebody. A new landing page needs a route in install.sh and nginx/, a row in
  gen-sitemap.py and gen-seo.py, and a link from the home page footer.

- **Invite codes give a free month to both sides, and forget who invited
  whom** (operator decision, 2026-12-25). `api/referrals.py` is all of it. The
  friend's month lands with their first payment and `record_refund` takes it
  back; the inviter's lands 35 days later, from `sweep.py`, which then deletes
  the link. All THREE settle paths (webhook, `poll_invoices.credit`,
  `manual_settle`) must call `referrals.on_settled`. Never add a list of who
  used a code. The code sits after the `#` in a link so it reaches no log.
  Self-invites cannot be told apart from real ones; `ZTV_REFERRALS_ENABLED`
  turns the scheme off. privacy.html, terms.html, audit.html, AUDIT.md and
  `db-no-stale-invite-links` state the retention and move together.

- **The CDN disclosure is rendered per deployment, not shipped as-is.**
  privacy.html §5a and llms.txt each carry two fenced versions
  (`<!-- CDN:BEGIN behind -->` / `<!-- CDN:BEGIN direct -->`), and
  `scripts/render-cdn-disclosure.py` keeps the one true of the box, run by
  `install.sh` right after it copies `web/`. Before this the installer copied
  "this website is served through Cloudflare" onto every server, behind
  Cloudflare or not — a binding document naming a third party that was not
  in the path. `cdn-disclosed` now also fails on llms.txt disagreeing and on
  an unrendered tree, and `test_audit.py` [9] runs the gate's own body
  against both renders. A new statement that depends on `--cloudflare` goes
  inside a fence, never outside one.

- **Translations are one landing page per language, generated.** `/es`, `/de`,
  `/fr` come from `scripts/gen-i18n.py` (one template, a string table per
  language; prices from `PRICING`, the trial and device numbers as live
  spans with the API's defaults as fallback). The trial, checkout, renewal
  and legal pages are English only on purpose — a translated policy or terms
  is a second binding text and needs the lawyer — and each translated page
  says so and that the English text binds. Run `gen-i18n.py` then
  `gen-seo.py`; `test_site.py` [i18n] holds the served pages to the API and
  requires the hreflang set to be reciprocal. The translations have not had
  a native-speaker review.

- **Downloads come from git, signed off the build host.** `release.sh` with
  `RELEASE_UNSIGNED=1` builds and hashes without the key; the result lives on
  the `claude/app-builds` branch under `releases/<v>/` (never on the code
  branches — binaries would bloat every clone forever); `sign-release.sh`
  signs it on the operator's machine (and turns `0trust-<v>-unsigned.apk`
  into the linked `0trust-<v>.apk` with their keystore); `publish-releases.sh`
  copies it into the web root after checking every file against SHA256SUMS.
  A debug-signed APK is never published: it is debuggable. `test_release.py`
  [10] runs the whole chain against a scratch origin, tampering included.

## Build & validation commands

```bash
./scripts/validate.sh          # everything below, in one command
./scripts/validate.sh go api   # only checks whose id contains these
./scripts/validate.sh -l       # list the check ids
```

Treat green across the whole battery as the bar before considering anything
done. Exit code is the number of failed checks. In Claude Code on the web,
`.claude/hooks/session-start.sh` provisions the venv and Go module cache the
script needs; elsewhere, build a venv from `api/requirements-dev.txt`.

CI runs the same script on every push to `main` and every PR against it
(`.github/workflows/validate.yml`), so there is one definition of green rather
than a local one and a CI one that drift apart. A new invariant worth enforcing
belongs in validate.sh, where all three pick it up.

The individual checks, for reference — this is what the script runs:

```bash
# --- Go client: vet + cross-compile all 6 targets ---
cd client
export CGO_ENABLED=0
go vet ./...
for p in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${p%/*}; arch=${p#*/}; ext=""; [ "$os" = "windows" ] && ext=".exe"
  GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w" -o dist/0trust-$os-$arch$ext ./cmd/0trust
done
cd ..

# --- Python API: parse + live endpoint smoke test ---
python3 -c "import ast; ast.parse(open('api/main.py').read())"
python3 api/smoke_test.py   # seeds a tmp DB, drives the API via TestClient

# --- Bash: syntax-check every script ---
for f in $(find . -name '*.sh'); do bash -n "$f" || echo "FAIL: $f"; done

# --- HTML: parse every page ---
python3 -c "import html.parser,glob
class P(html.parser.HTMLParser): pass
[P().feed(open(f).read()) for f in glob.glob('web/*.html')]"

# --- Markup validity (full Android build needs Android Studio + NDK) ---
python3 -c "import xml.etree.ElementTree as ET,glob
[ET.parse(f) for f in glob.glob('mobile/android/**/*.xml',recursive=True)
                    + glob.glob('installer/**/*.wxs',recursive=True)]"

# --- Linux packages (needs dpkg-dev; produces real .debs) ---
make -C client linux 2>/dev/null || (cd client && for a in amd64 arm64; do \
  GOOS=linux GOARCH=$a go build -o dist/0trust-linux-$a ./cmd/0trust; done; cd ..)
./installer/linux/deb/build.sh
```

**The APK builds headless on Linux — this was tried and it works**, which
contradicts the older assumption recorded here that Google's Maven is
unreachable from such an environment. It is reachable, and so are
dl.google.com's SDK repository, services.gradle.org and Maven Central. What
is needed is the SDK, not Android Studio: unpack the Linux command-line
tools, `sdkmanager --licenses`, then
`sdkmanager "platform-tools" "platforms;android-34" "build-tools;34.0.0"`,
set `ANDROID_HOME`, and `./gradlew assembleDebug`. JDK 17+ (21 works).
The one obstacle is rate limiting rather than reachability: a shared egress
gets HTTP 429 from Maven Central partway through dependency resolution.
Gradle caches what it got, so retries converge, and pointing an init script
at Google's GCS mirror of Maven Central
(`https://maven-central.storage-download.googleapis.com/maven2`) finishes it
in one pass. That is a build-environment workaround and belongs in no
committed Gradle file.
Android Studio Hedgehog+ with SDK 34 is still the comfortable path — no NDK
either way: `com.wireguard.android:tunnel` ships the Go data plane
prebuilt. The Windows MSI needs a Windows host with **WiX v4
or v5, NOT v6+** — starting at v6 the toolset carries the Open Source
Maintenance Fee, which revenue-generating use has to pay, and v7 refuses to
run until the EULA is accepted (WIX7015). `dotnet tool install -g wix`
installs the newest, so it has to be pinned: `--version 5.*`. build.ps1
stops with both options spelled out rather than running `wix eula accept`
for you, because that is a commercial decision about this product's revenue.
Extensions are requested as `<id>/<toolset version>`; unversioned they
resolve to a build the toolset may not be able to load, and the failure
surfaces much later as WIX0144 "extension could not be found". The MSI
needs a Windows host with WiX
(`installer/windows/build.ps1`). Neither can be built in a headless Linux-only
environment, and Google's Maven repo is usually unreachable from one too, so:

- `mobile/android/syntax-check.sh` parses every Kotlin source with the real
  compiler front-end (downloaded from Maven Central), which catches anything
  malformed without the SDK. It must stay green.
- The `apps` emulation module checks what a compiler would not anyway: the
  Kotlin `@SerialName` keys against real JSON from a live control plane, the
  manifest invariants, and the MSI's referenced files and uninstall behaviour.

## Recurring bug classes — check these first when something's off

These have each bitten the project more than once. When you touch related
code, actively check for them:

1. **Stale region codes.** Old codes `ams/fra/lon/sto/nyc/sjc/sgp/tyo` from
   an earlier design leak into defaults, help text, and demos. The ONLY valid
   codes are `zur/rey/buc`. Grep for the old ones after any change:
   `grep -rnE '"(ams|fra|lon|sto|nyc)"' api client mobile`
2. **camelCase vs snake_case wire mismatch.** The API is snake_case. Any new
   API client field must map correctly (Kotlin uses @SerialName; Go uses json
   tags). The Android client was fully broken by this once.
3. **Auth header.** It's `X-Account-Token`, never `Authorization: Bearer`.
4. **Claim-vs-reality drift.** The biggest risk for a privacy product. The
   audit pack once claimed "no backups" while backups existed (and the claim
   was also operationally broken — the token alone can't rebuild subscription
   expiry). If you change data handling, reconcile privacy.html + terms.html +
   AUDIT.md + audit-verify.sh together. Be honest over reassuring.
5. **Empty-slice panics.** `resp.Peers[0]` panics if the peer list is empty.
   Guard with `len(...) > 0` before indexing API responses. The API no longer
   hands back an empty peer list — `_single_hop_peers()` raises 503 instead —
   but the client guard stays as defence in depth.
6. **Read-then-write races.** Allocating a mesh IP, an entry port or a node id
   is a read of what's free followed by an insert. Under more than one uvicorn
   worker two requests read the same free slot and one dies on a UNIQUE
   constraint — a 500 for the customer. Any handler that allocates must take
   `db(write=True)`, which opens BEGIN IMMEDIATE.
7. **Replayable side effects.** The payment webhook is the sharp one: BTCPay
   retries deliveries and the HMAC on a captured delivery never expires, so
   crediting has to be guarded on stored state (`invoices.status`), not on the
   signature being valid.
8. **Foreign keys in scheduled jobs — and in any other bulk delete.**
   `hop_pairs` references `mesh_nodes`. The sweeper deletes dead nodes, and a
   24h pair routinely outlives the node it names, so the delete has to clear
   dependent pairs first — otherwise it raises and takes the rest of the
   sweep (account expiry, device release) down with it. The account purge had
   the same hole for `trial_grants`, the one dependent whose FK is
   `ON DELETE SET NULL` rather than CASCADE — so the block's own comment
   ("even though every one of these FKs carries ON DELETE CASCADE") did not
   describe it. On the current schema SQLite covers for the omission; on a
   database created before the clause was added the FK defaults to NO ACTION
   and the DELETE raises. `test_lifecycle.py` now scans `api/main.py` for
   every `REFERENCES accounts(id)` and requires each table to be named in
   sweep.py's section 6b **with comments stripped first** — with them left in,
   the check passed by reading back the paragraph explaining why the table
   had to be handled (bug class #17, met while writing the guard against it).
   `admin.delete_account` and `admin.admin_delete_device` do the dependents
   explicitly for the same reason, and the audit row now carries the counts
   rather than asserting a cascade it never verified.
9. **Platform-specific Go.** `wg_unix.go` / `wg_windows.go` are build-tagged.
   `checkRoot()` returns nil on Windows (UAC handles elevation), requires
   euid 0 on Unix. Always cross-compile all 6 targets after touching wg or gui.
10. **Asserting on a clock-derived value across two reads.** `days_remaining`
   is computed from `now` on every request, so it ticks down on its own. A test
   that samples it, does some work, samples again and asserts equality passes
   only when both reads land in the same second — green locally, red on a
   loaded runner. It took CI red twice before anyone looked. Assert on
   `expires_at`, which is the absolute stored timestamp and cannot tick.
   `days_remaining` **rounds up**, so an active account never displays 0 days
   while it still has time left.
11. **Per-plan values hardcoded in a client.** The device cap is 8 paid, 2 on
   trial, and `/api/v1/account/status` publishes it as `max_devices`. Printing
   a constant told trial customers they had six slots spare until the next
   register returned 409. This shipped three times — the Android card,
   `0trust status`, `0trust devices` — so treat any literal `8` next to a
   device count as a bug. `/api/v1/devices` returns a bare list and carries no
   cap; it takes a second call.
12. **Prices and copy drifting from `PRICING`.** The landing page quotes
   $5/$13/$48 in `data-price` attributes and the API invoices from `PRICING` in
   `api/main.py`. `test_site.py` ties them together — terms offered, each
   price, and the hand-written "save $N" arithmetic, which is the figure most
   likely to go stale. Change one and the other must move.
13. **A test whose input is randomly generated tests a random subset.**
   `H.genkey()` returns a random base64 pubkey, and only about one in
   sixty-four begins with `+` — the one case where the admin search's
   space-restoration failed, because `.strip()` ate the leading space before
   anything could put it back. It passed twenty-three CI runs and failed the
   twenty-fourth, with nothing in the output explaining why. When a code path
   turns on a property of the input, construct an input that has it (and one
   that doesn't) instead of hoping the draw covers it. Same family as #10:
   green locally, red on a runner, for a reason the test never states.
14b. **A verifier that fails on the normal case is one people stop running.**
   `verify-release.sh` ran `sha256sum -c SHA256SUMS`, which checks every file
   the manifest names — and a customer downloads ONE binary, for their own
   platform. So the documented default reported "one or more files don't match
   SHA256SUMS" on an ordinary, untampered download, the absent platforms being
   the only cause; that message reads as tampering. download.html walked the
   reader through exactly that one-binary session and then showed
   "[✓] all files match SHA256SUMS", output the session could never produce.
   Absent and altered are separate findings now and are worded so. The same
   script printed "VERIFIED. Safe to run." and exited 0 while `EXPECTED_KEY`
   was still the DEADBEEF placeholder — check 3 of the three it advertises
   could not run, and it reported a pass; it exits 2 now and says what was and
   was not established. It also requires a full 40-character fingerprint:
   comparing a suffix of whatever length happened to be pinned made the
   strength of the check a matter of typing. `test_release.py` [4b]–[4e] runs
   all of it, including tying the page's quoted output to strings the script
   can actually print — the tests previously asserted `rc == 0` and
   "all N files match", which was encoding the bug.

14. **Ops tooling nothing has ever executed.** Everything under `scripts/`,
   `canary/` and `btcpay/` runs once, on the day it matters, on a box the
   operator is standing at. Rehearsing the launch path end to end found
   `generate-keys.sh` dying on an unbound variable; rehearsing the weekly
   canary on a day that was not a Monday found the period computed for the
   *next* week, an alarm firing a week before the deadline it guarded, and a
   systemd unit whose `ExecStart` no deploy step ever created. A green
   `systemctl enable` is not evidence: the timer reports active whether or not
   the service it triggers can exec anything. `test_canary.py`,
   `test_backup.py`, `test_install.py` and `test_release.py` exist to run
   these for real — extend them rather than trusting a script that parses.

15. **Assuming the host has IPv6.** Three separate installer aborts, all this
   one assumption, all found by RUNNING install.sh on a v4-only Ubuntu 24.04
   box rather than reading it. `nginx -t` binds every listener, so a stray
   `listen [::]` fails with "Address family not supported by protocol"; and
   `sysctl -p` fails on a key the kernel does not have, at install time and on
   every boot after. Each aborted part-way through, after packages, the
   service user, secrets and the database. `ZTV_NGINX_IPV6` and
   `ZTV_HAS_IPV6` force either branch so both are testable anywhere. Note the
   shape: the emulation suite had *worked around* the nginx one (nginx_check
   wraps `nginx -t` precisely because CI has no IPv6), so a green test sat on
   top of a broken install. A workaround in a test is a bug report about the
   product.
16. **An installer that reports success it did not verify.** `install.sh`
   printed a green "The VPN works" unconditionally. `systemctl enable --now`
   returning 0 says nothing about whether meshd created an interface, and on
   a kernel without WireGuard — ordinary on LXC and OpenVZ VPSes — it creates
   none. It now probes `ip link show` for each interface and the summary
   reports what it found. This is the standard `0trust connect` already holds
   itself to: wg-quick's exit code means nothing, so the client waits for a
   handshake before claiming a tunnel. Hold the deploy path to it too.
17. **A gate that cannot see the thing it is named after, or a SKIP standing
   in for a pass.** `api-log-no-pubkeys`
   grepped for `"pubkey": "<44 chars>"` — the JSON body shape — and passed
   green for months on a host writing device keys to journald in the URL,
   percent-encoded, where neither the prefix nor the `=` it matched on
   existed. `nginx_check` wrapping `nginx -t` (#15) is the same shape, and so
   was `audit-verify.sh` aging the canary by mtime. When you add or trust a
   check, break the thing on purpose and confirm the check goes red. A check
   nobody has watched fail is a check nobody has tested — and every fix in
   this file has a mutation behind it for that reason. Watch for the check
   matching its own explanatory comment, too: `grep -- '--no-access-log'`
   found the comment above the flag and passed with the flag deleted.
   And watch the SKIP path hardest of all — `audit-verify.sh`'s nginx checks
   read a filename the installer does not create, so `[[ -f … ]] || exit 77`
   fired on every real host and an auditor got a clean run against a
   deployment logging full client IPs. A SKIP is only honest when the thing
   genuinely does not apply; when the component is present and OUR config is
   the part that is missing, that is the finding.

18. **Dependency pins age into vulnerabilities on their own.** Nothing in the
   build goes red when a pin that was current becomes a CVE. `fastapi==0.115.0`
   resolved `starlette 0.38.6`, which by the time anyone looked carried nine
   advisories — two of them Host/path confusions that make `request.url`
   disagree with the path actually routed. `pip-audit -r api/requirements.txt`
   is the check; run it when touching the pins and periodically regardless.
   Upgrading FastAPI is also when `@app.on_event` finally disappears, which
   fails as "no such table" on the first request rather than as anything
   naming the framework — the app uses `lifespan=` for that reason.

## Discipline for a privacy product

This is a product whose entire value is trustworthiness. Two rules that
overrode convenience throughout:

- **Never make a claim the system doesn't back up.** If marketing/legal/audit
  text says X, the code must do X and audit-verify.sh must prove it.
- **Prefer the honest, specific, falsifiable statement** over the vague
  reassuring one — in docs, legal pages, and the warrant canary alike.

## Current state & what's left

**Done and validated:** control plane, 6-platform CLI, browser GUI, Windows
MSI source, Linux .deb + AppImage (deb build tested), complete Android app,
BTCPay integration, warrant canary, RAM-only node bootstrap with egress
hardening, no-logs audit pack + machine-checkable verifier, Tor onion mirror,
encrypted DB backup + DR runbook, abuse/DMCA runbook, legal pages
(privacy/terms), full landing site with app showcase.

**Remaining — operator action, not engineering:**
1. Provision 5 VPSes (control plane, BTCPay, 3 mesh nodes), run the bootstraps
   (docs/LAUNCH.md is the day-by-day playbook).
2. Generate keys on your own machine: `./scripts/generate-keys.sh`. Then
   publish them with `./scripts/set-fingerprints.sh --release … --canary …
   --support …`, which puts each key where it belongs and refuses a malformed
   fingerprint, the DEADBEEF placeholder, or any key the machine does not
   hold. **The three are not interchangeable**: security-policy.html publishes
   the SUPPORT key, the one people encrypt vulnerability reports to — a
   signing key there has no encryption subkey and reporters cannot use it.
   `./scripts/set-fingerprints.sh --check` reports what is still outstanding.
3. Compile signed installers on real toolchains: MSI (Windows host —
   `installer/windows/build.ps1 -Version X -SignWith "<cert>"`), APK
   (Android Studio), .deb/AppImage (Linux host — scripts ready).
4. Legal review of privacy.html + terms.html **and
   `canary/templates/canary.txt`** — the canary swears to specific
   instruments (BÜPF/VÜPF, NDG, NSL, FISA) and is the one document
   written to be relied on when it stops appearing. The entity name is
   set (`0trust GmbH`); it must match the Handelsregister entry.
   Two items in `docs/REQUESTS.md` need the same lawyer and are NOT
   engineering: whether a Swiss company selling to EU residents needs an
   art. 27 EU representative, and **VAT** — a Swiss GmbH selling a digital
   service to EU consumers owes VAT in the customer's country, and this
   product deliberately does not know which country that is. Whether pricing
   is VAT-inclusive is a decision to take with an accountant BEFORE the first
   sale, not after.
5. Commission a third-party audit (Cure53 / Assured AB) — the audit pack is
   built to be their starting point.

**Explicit v0.2 backlog:** system tray icon, native desktop window, APT repo
for auto-updates, a macOS kill switch (pf, not iptables), and an obfuscation
mode that survives a total UDP block (the same frames over TCP — the current
relay is UDP in, UDP out). Obfuscation itself moved out of the backlog: see
the invariant above. The iOS app moved out too, into `mobile/ios/`; what
remains for it is a Mac, a Developer account and Apple's entitlement
approval, not engineering.

**Obfuscation: CLI, GUI and Android have the switch. iOS does not.**
WireGuardKit owns the packet path in the iOS extension and leaves nowhere to
put a local UDP relay; the app ignores the `obfuscation` block and connects
directly, which is the safe direction, and its copy must not mention DPI
protection until that is untrue.

**The Android transport is a SECOND implementation of the wire format, and
that is the risk to manage.** `ObfsCrypto.kt` / `ObfsRelay.kt` cannot call the
Go binary — wireguard-android brings the tunnel up inside the app process, so
the relay has to live there too. Two implementations can disagree, and a
disagreement is a tunnel that silently will not come up in the one country
where the customer needed it. The mitigation, and it is not optional:
**those files and `AllowedIps.kt` carry no `android.*` reference**, so
`test_obfs.py` [9] compiles them on a plain JVM and pushes real packets
through the real `0trust-obfs` binary. Adding an Android import there deletes
the only test that ever executes the app's copy of the transport. A mutation
changing the HKDF info string to `ss-subkeyX` turns that check red, which is
what makes it worth having.

**On Android the routing loop is the thing to get right.** The tunnel's
Endpoint becomes `127.0.0.1:<relay>`, so the relay's own upstream socket would
be captured by the VPN's `0.0.0.0/0` route, encrypted, and sent back to the
relay. `AllowedIps.excludingV4()` claims every prefix except the node's /32
(32 blocks), which is what wg-quick does for a peer endpoint on desktop. The
two failure directions are NOT symmetric: too little excluded loops the tunnel
loudly, too much routes a slice of the internet outside the VPN silently. It
is tested exhaustively — no overlaps, 2^32-1 addresses, target in none — and
the first version was wrong in the dangerous direction while passing for
`0.0.0.0`, because zero is the one input where setting a bit and flipping it
are the same thing (bug class #13, again).

**Android's `Obfuscate` (preference) and `obfuscationActive` (fact) are
separate, as everywhere else.** `UiState.obfuscationActive` comes from
`WgConfig.obfs != null` — a relay that really started — never from
`boot.obfuscate()`. `ObfsRelayHolder` is the one relay per process; the
service stops it in `disconnect()`'s `finally` and on a failed connect, and
`MainActivity` stops it when rendering the config throws, because by then it
is already running.

**The PLAIN path has now run on a device; the OBFUSCATED path still has not.**
Built with `./gradlew assembleDebug`, installed on an Android 9 handset
(2026-11-02), signed in against a live control plane and a live `zur` node,
and it connects, resolves and browses. So the APK builds, the wire contract
matches, `GoBackend` brings the tunnel up, and the device keypair persists —
on real hardware, not in CI.

That says nothing about obfuscation, and the distinction is not academic. A
node runs the relay only with `--obfs-port <n>` and the default is 0, so even
with the DPI-protection switch on, `RelayActive` is false and the client
produces a direct tunnel that says so. The three things that only exist on
the obfuscated path — the endpoint rewrite to `127.0.0.1:<relay>` reaching
GoBackend, `AllowedIps.excludingV4()` actually keeping the relay's upstream
socket out of the tun, and `WG_MTU_OBFUSCATED` — have STILL never run
anywhere but the JVM. Exercising them needs a node started with an obfs port
AND the switch on, and the routing exclusion is still the thing to expect
trouble from: too little excluded loops the tunnel loudly, too much routes a
slice of the internet outside the VPN silently.

The first on-device run is also what found the resolver bug above — a defect
no parse, compile or emulation check could reach, because it was a systemd
ordering interacting with a dnsmasq bind mode. Treat the handset as part of
the gate, not a formality after it.

## Conventions

- Keep changes minimal and targeted; this codebase is deliberately lean.
- After any change, run the full validation battery above before declaring done.
- Prose in docs and legal pages avoids over-formatting; match the existing
  voice (direct, specific, honest about limitations).
- When adding a mesh region, it flows from the live `mesh_nodes` table — the
  API's /regions endpoint and REGION_NAMES dict derive from it. Add the display
  name to REGION_NAMES in api/main.py.
