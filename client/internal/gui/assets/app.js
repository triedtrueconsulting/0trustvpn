// ============================================================================
// 0trust GUI client
// ============================================================================

const $ = (id) => document.getElementById(id);

// True when the kill-switch setting has changed under a tunnel that is
// already up, so the running tunnel does not yet reflect it.
let ksPending = false;
let obPending = false;

let state = null;
let pollHandle = null;
let routeTouched = false;    // a region menu was changed since the last connect
let busy = false;            // a connect, disconnect or rotate is in flight
let regionNames = {};        // code -> "Zurich, CH", from the control plane

// tunnel_up means the network interface exists. tunnel_live means a node has
// answered recently, so traffic is really getting through. Only the second may
// be called connected. An older client does not send it.
function isLive() {
  if (!state || !state.tunnel_up) return false;
  return state.tunnel_live === undefined ? true : !!state.tunnel_live;
}

// ---------------------------------------------------------------------------
// API helpers
// ---------------------------------------------------------------------------

async function api(path, opts = {}) {
  const r = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    ...opts,
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

function render() {
  if (!state) return;
  const loggedIn = state.logged_in;
  $('view-login').classList.toggle('hidden', loggedIn);
  $('view-main').classList.toggle('hidden', !loggedIn);
  if (!loggedIn) return;

  // Kill switch. Rendered from state every poll so it can never drift from
  // what the client will actually write on the next connect. ksPending
  // carries the one thing state cannot tell us — that the running tunnel was
  // built before the setting changed, so the change is not in force yet.
  // The toggle shows the SETTING; the hint shows what is actually running.
  // They disagree when the server this tunnel landed on has no relay.
  const ob = $('ob-toggle'), obLabel = $('ob-label'), obHint = $('ob-hint');
  if (ob) {
    ob.checked = !!state.obfuscate;
    obLabel.textContent = state.obfuscate ? 'on' : 'off';
    if (state.relay_active) {
      obHint.textContent =
        (state.max_stealth
          ? 'On, at maximum — this looks like a visit to a website. '
          : state.path === 'https'
          ? 'On — UDP does not get through this network well, so the tunnel is ' +
            'using HTTPS, which is slower. '
          : 'On — a network filter cannot tell this is WireGuard. ') +
        'It does not hide which server you are connected to, or how much you send.';
    } else if (state.obfuscate && state.tunnel_up) {
      obHint.textContent =
        (state.kill_switch && state.kill_switch_or_stealth
          ? 'On, but your kill switch is too, and on Windows the two do not ' +
            'work together. The kill switch won: '
          : 'On, but this server does not offer it: ') +
        'the tunnel is connected directly and IS identifiable as WireGuard.';
    } else if (state.obfuscate) {
      obHint.textContent =
        'Disguises the connection and gets it through networks that block VPNs.';
    } else {
      obHint.textContent =
        'Off — your network can tell this is a VPN, and may block it.';
    }
    const mx = $('mx-toggle');
    mx.checked = !!state.max_stealth;
    $('mx-label').textContent = state.max_stealth ? 'on' : 'off';
    $('mx-row').classList.toggle('hidden', !state.obfuscate);
    $('mx-hint').classList.toggle('hidden', !state.obfuscate);
    if (obPending) {
      obHint.textContent =
        'Saved — applies on the next connect. The running tunnel still uses ' +
        'the transport it was built with.';
    }
  }

  const ks = $('ks-toggle'), ksLabel = $('ks-label'), ksHint = $('ks-hint');
  if (ks) {
    ks.checked = !!state.kill_switch;
    ks.disabled = !state.kill_switch_supported;
    ksLabel.textContent = state.kill_switch ? 'on' : 'off';
    if (!state.kill_switch_supported) {
      ksHint.textContent =
        'Not available on this platform — wg-quick here drives pf, not iptables.';
    } else if (state.kill_switch) {
      ksHint.textContent =
        'Traffic outside the tunnel is blocked, including your local network.' +
        (state.kill_switch_or_stealth ? ' Stealth is not used while this is on.' : '');
    } else {
      ksHint.textContent =
        'If the tunnel drops, traffic falls back to your normal connection.';
    }
    if (ksPending) {
      // The rules go in as wg-quick PostUp/PreDown, so they land when the
      // interface next comes up. Someone who ticked the box and saw nothing
      // else would reasonably assume they were already covered.
      ksHint.textContent += ' Not in force yet — applies the next time you connect.';
    }
  }

  // Status block
  const light = $('status-light');
  const text = $('status-text');
  const sub = $('status-sub');
  light.classList.toggle('busy', busy);
  light.classList.toggle('connected', isLive() && !busy);
  light.classList.toggle('blocked', !!state.tunnel_up && !isLive() && !busy);
  if (busy) {
    // The words belong to whoever called setBusy until it finishes.
  } else if (state.tunnel_up && !isLive()) {
    text.textContent = 'Nothing is getting through';
    sub.textContent = 'The server is not answering, so your traffic is blocked '
      + 'rather than sent in the clear. Pick another route, or disconnect.';
    $('toggle-btn').textContent = 'Disconnect';
    $('toggle-btn').classList.add('connected');
  } else if (state.tunnel_up) {
    text.textContent = 'Connected';
    sub.textContent = state.multihop
      ? `Multi-hop, ${place(state.entry_region)} to ${place(state.exit_region)}`
      : `Single-hop through ${place(state.entry_region) || 'an unknown region'}`;
    $('toggle-btn').textContent = 'Disconnect';
    $('toggle-btn').classList.add('connected');
  } else {
    text.textContent = 'Disconnected';
    sub.textContent = 'No tunnel';
    $('toggle-btn').textContent = 'Connect';
    $('toggle-btn').classList.remove('connected');
  }

  // Restore the region pickers from the last route, unless the customer has
  // changed one since. This compared each menu against a dataset value that
  // was only ever written inside the comparison, so it never matched and a
  // multi-hop customer's window reopened showing single-hop.
  if (!routeTouched && state.entry_region) {
    $('entry-select').value = state.entry_region;
    $('exit-select').value = state.exit_region || '';
  }
  updateRouteHint();
  updateSwitch();
  drawRoute();

  // Multi-hop details card
  if (state.multihop && state.tunnel_up) {
    $('hop-details').classList.remove('hidden');
  } else {
    $('hop-details').classList.add('hidden');
  }

  // Account card
  $('kv-token').textContent = state.token || '—';
  // Say "active (trial)" rather than just "active": the difference is a
  // hard expiry and a smaller device cap, and the user should see it here
  // rather than discover it when a third device is refused.
  $('kv-sub').textContent = state.status
    ? sentence(state.status) + (state.plan === 'trial' ? ' (trial)' : '')
    : '—';
  $('kv-exp').textContent = state.expires_at
    ? new Date(state.expires_at * 1000).toISOString().slice(0, 10)
    : '—';
  // No `|| 8`. The cap is 8 paid and 2 on trial, and printing the paid
  // number when the API did not send one told trial customers they had six
  // slots spare until the next register returned 409 — CLAUDE.md's recurring
  // bug class #11, which has shipped three times. If max_devices is absent,
  // say so rather than guessing.
  $('kv-dev').textContent =
    state.device_count == null ? '—'
      : state.max_devices ? `${state.device_count} / ${state.max_devices}`
      : `${state.device_count}`;
}

// Names, not codes: "zur" is the wire's word for it, "Zurich, CH" is ours.
function place(code) { return regionNames[code] || (code || '').toUpperCase(); }

// 'pending_payment' -> 'Pending payment'
function sentence(v) {
  const t = v.replace(/_/g, ' ');
  return t.charAt(0).toUpperCase() + t.slice(1);
}

// ---------------------------------------------------------------------------
// The route, on the chart
// ---------------------------------------------------------------------------
//
// Coordinates are positions in map.svg's viewBox, recorded in that file's
// header. The line starts at a fixed point in the Atlantic: the client does
// not know where the customer is and drawing a guess would imply it does.
// A region with no coordinates here is simply not drawn.

const CITY = { zur: [534.9, 481.4], rey: [253.2, 93], buc: [788.6, 501.8] };
const YOU = [172, 392];

function arc(a, b) {
  // Bow the line up and away from the chord, the way a great circle reads.
  const dx = b[0] - a[0], dy = b[1] - a[1];
  const side = dx >= 0 ? 1 : -1;
  const cx = (a[0] + b[0]) / 2 + dy * 0.2 * side;
  const cy = (a[1] + b[1]) / 2 - dx * 0.2 * side;
  return ` Q${cx.toFixed(1)} ${cy.toFixed(1)} ${b[0]} ${b[1]}`;
}

// Where each name goes: clear of the country's outline and of every line that
// can end there.
const LABEL = { zur: [534.9, 534], rey: [290, 36], buc: [770, 548] };

function mark(at, label, name, role, cls) {
  const NS = 'http://www.w3.org/2000/svg';
  const make = (tag, attrs, parent) => {
    const el = document.createElementNS(NS, tag);
    for (const k in attrs) el.setAttribute(k, attrs[k]);
    parent.appendChild(el);
    return el;
  };
  const g = document.createElementNS(NS, 'g');
  g.setAttribute('class', 'mark ' + cls);
  make('circle', { cx: at[0], cy: at[1], r: 5 }, g);
  const t = make('text', { x: label[0], y: label[1], 'text-anchor': 'middle' }, g);
  t.textContent = name;
  if (role) make('tspan', { class: 'role', dx: 8 }, t).textContent = role;
  return g;
}

let drawn = '';

function drawRoute() {
  const live = isLive();
  // A live tunnel shows where traffic is going, not what the menus say.
  const entry = live ? state.entry_region : $('entry-select').value;
  const exit = (live ? state.exit_region : $('exit-select').value) || '';
  // The state poll repaints every 3s; redrawing an unchanged route would
  // replay the line's entrance each time.
  const key = [live, entry, exit, Object.keys(regionNames).length].join();
  if (key === drawn) return;
  drawn = key;

  const line = $('route-line'), marks = $('route-marks');
  marks.textContent = '';
  let d = '';
  if (CITY[entry]) {
    d = `M${YOU[0]} ${YOU[1]}` + arc(YOU, CITY[entry]);
    if (CITY[exit] && exit !== entry) d += arc(CITY[entry], CITY[exit]);
    marks.appendChild(mark(YOU, [YOU[0], YOU[1] + 32], 'You', '', live ? 'on' : ''));
  }
  line.setAttribute('d', d);
  line.classList.toggle('live', live);

  const two = exit && exit !== entry;
  for (const code of Object.keys(CITY)) {
    const role = code === entry ? (two ? 'Entry' : 'Entry and exit')
      : code === exit ? 'Exit' : '';
    const cls = (role && live ? 'on ' : '') +
      (live && code === (two ? exit : entry) ? 'exit' : '');
    marks.appendChild(mark(CITY[code], LABEL[code], place(code).split(',')[0], role, cls));
  }
}

// With a tunnel up, a different choice in the menus is an offer to move to it,
// not something that has already happened.
function updateSwitch() {
  const differs = !!(state && state.tunnel_up) &&
    ($('entry-select').value !== (state.entry_region || '') ||
     $('exit-select').value !== (state.exit_region || ''));
  $('switch-row').classList.toggle('hidden', !differs);
}

function updateRouteHint() {
  const exit = $('exit-select').value;
  const el = $('route-hint');
  if (!exit) {
    el.textContent =
      'Single-hop: one node terminates your tunnel and routes to the internet.';
    el.classList.remove('warn');
    return;
  }
  // On a single-VPS test deployment the control plane resolves entry and exit
  // to the same machine. The routing is real and worth testing; the privacy
  // property is not, and repeating the usual claim there would be a plain
  // lie. The CLI and both mobile apps already said so — the window did not.
  if (state && state.same_host) {
    el.textContent =
      'Entry and exit are the SAME machine on this deployment. The routing ' +
      'is real; nothing is hidden. Multi-hop proves nothing here.';
    el.classList.add('warn');
    return;
  }
  el.textContent =
    'Multi-hop: entry decrypts nothing; exit never sees your IP.';
  el.classList.remove('warn');
}

// ---------------------------------------------------------------------------
// Toast
// ---------------------------------------------------------------------------

let toastTimer = null;
function toast(msg, kind = 'info') {
  const el = $('toast');
  el.textContent = msg;
  el.className = 'toast' + (kind === 'error' ? ' error' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'),
    kind === 'error' ? 10000 : 3500);   // an error is a sentence to read
}

// ---------------------------------------------------------------------------
// Polling
// ---------------------------------------------------------------------------

async function refresh() {
  if (state && state.logged_in && !Object.keys(regionNames).length) {
    loadRegions().then(render, () => {});
  }
  try {
    const was = state && state.logged_in;
    state = await api('/api/state');
    render();
    // The signed-out -> signed-in transition, detected in ONE place rather
    // than bolted onto each button that can cause it. There are two today
    // (sign in, claim a trial) and adding a third should not be a chance to
    // forget this. Notices are on a 120-second timer, so without it a
    // customer who signs in, reads their expiry and closes the window inside
    // two minutes never saw the renewal warning sweep.py posted — and that
    // banner is the only way one reaches anyone.
    if (!was && state.logged_in) refreshNotices();
  } catch (e) {
    console.warn('state poll failed:', e);
  }
}

function startPolling() {
  if (pollHandle) clearInterval(pollHandle);
  pollHandle = setInterval(refresh, 3000);
  refreshNotices();
  // Far slower than the state poll: a notice is posted by an hourly sweeper,
  // so checking every three seconds would be pure noise on the control plane.
  if (noticeHandle) clearInterval(noticeHandle);
  noticeHandle = setInterval(refreshNotices, 120000);
}

// ---------------------------------------------------------------------------
// Notices
//
// The service has no email address for this account — that is the product —
// so this banner is the only way a renewal warning reaches anyone. If it is
// not rendered here, it is not delivered at all.
// ---------------------------------------------------------------------------

let noticeHandle = null;

async function refreshNotices() {
  const box = $('notices');
  if (!box) return;
  // Signed out, there is nothing to ask for and nowhere to show it. This used
  // to fire on every cold start before anyone had logged in, which 401'd and
  // put a red line in the console on every single session — noise that hides
  // the errors worth seeing.
  if (!state || !state.logged_in) {
    box.classList.add('hidden');
    box.innerHTML = '';
    return;
  }
  let list;
  try {
    list = await api('/api/notices');
  } catch (e) {
    return;   // the control plane is unreachable; try again on the next poll
  }
  if (!Array.isArray(list) || list.length === 0) {
    box.classList.add('hidden');
    box.innerHTML = '';
    return;
  }
  box.innerHTML = '';
  for (const n of list) {
    const el = document.createElement('div');
    el.className = 'notice ' + (n.severity || 'info');
    const h = document.createElement('h3');
    h.textContent = n.subject || '';
    const btn = document.createElement('button');
    btn.className = 'dismiss';
    btn.textContent = 'Dismiss';
    btn.addEventListener('click', async () => {
      try {
        await api('/api/notices/read', {
          method: 'POST',
          body: JSON.stringify({ id: n.id }),
        });
      } catch (e) { /* it comes back on the next poll if this failed */ }
      refreshNotices();
    });
    const p = document.createElement('p');
    p.textContent = n.body || '';
    el.append(h, btn, p);
    box.appendChild(el);
  }
  box.classList.remove('hidden');
}

// ---------------------------------------------------------------------------
// Region picker
// ---------------------------------------------------------------------------

async function loadRegions() {
  const regions = await api('/api/regions');
  const entrySel = $('entry-select');
  const exitSel = $('exit-select');
  entrySel.innerHTML = '';
  exitSel.length = 1;   // keep the single-hop option; this can run twice
  for (const r of regions) {
    regionNames[r.code] = r.name;
    const o1 = document.createElement('option');
    o1.value = r.code; o1.textContent = r.name;
    entrySel.appendChild(o1);
    const o2 = document.createElement('option');
    o2.value = r.code; o2.textContent = r.name;
    exitSel.appendChild(o2);
  }
}

// ---------------------------------------------------------------------------
// Token input — auto-format and uppercase
// ---------------------------------------------------------------------------

$('token-input').addEventListener('input', (e) => {
  let v = e.target.value.toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (v.length > 16) v = v.slice(0, 16);
  const parts = [];
  for (let i = 0; i < v.length; i += 4) parts.push(v.slice(i, i + 4));
  e.target.value = parts.join('-');
});

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

$('login-btn').addEventListener('click', async () => {
  const token = $('token-input').value.trim();
  $('login-err').classList.add('hidden');
  try {
    await api('/api/login', { method: 'POST', body: JSON.stringify({ token }) });
    toast('Signed in');
    await refresh();   // picks up notices on the transition
  } catch (e) {
    $('login-err').textContent = e.message;
    $('login-err').classList.remove('hidden');
  }
});

$('logout-btn').addEventListener('click', async () => {
  if (!await ask('Sign out?',
    'Your account token is the only way back in. Make sure it is saved somewhere.',
    'Sign out')) return;
  try {
    await api('/api/logout', { method: 'POST' });
    toast('Signed out');
    state = { logged_in: false };
    render();
    refreshNotices();   // clears the banner; the next account's are not these
  } catch (e) {
    toast(e.message, 'error');
  }
});

$('toggle-btn').addEventListener('click', async () => {
  if (busy) return;
  if (!state.tunnel_up) return connect('Connecting…');
  setBusy('Disconnecting…');
  try {
    await api('/api/disconnect', { method: 'POST' });
    toast('Disconnected');
  } catch (e) {
    toast(e.message, 'error');
  } finally {
    setBusy('');
    await refresh();
  }
});

$('switch-btn').addEventListener('click', () => connect('Switching…'));

// Also how a running tunnel moves to another route.
async function connect(label) {
  if (busy) return;
  // The request returns once a node has answered, which is usually seconds
  // and can be half a minute. Say what the wait is for.
  setBusy(label, 'Waiting for the server to answer. This can take up to 30 seconds.');
  try {
    const r = await api('/api/connect', { method: 'POST', body: JSON.stringify({
      region: $('entry-select').value,
      exit_region: $('exit-select').value,
    }) });
    routeTouched = false;
    ksPending = false;   // this tunnel was built with the current setting
    obPending = false;
    toast(r.multihop ? `Connected, ${r.entry_node} to ${r.exit_node}` : 'Connected');
  } catch (e) {
    toast(e.message, 'error');
  } finally {
    setBusy('');
    await refresh();
  }
}

$('rotate-btn').addEventListener('click', async () => {
  if (busy) return;
  setBusy('Rotating…');
  try {
    const r = await api('/api/rotate', { method: 'POST' });
    if (r.skipped) {
      toast('Single-hop has no pair to rotate');
    } else {
      toast(`Rotated to ${r.entry_node} and ${r.exit_node}`);
    }
  } catch (e) {
    toast(e.message, 'error');
  } finally {
    setBusy('');
    await refresh();
  }
});

$('entry-select').addEventListener('change', () => {
  routeTouched = true;
  updateSwitch();
  drawRoute();
});
$('exit-select').addEventListener('change', () => {
  routeTouched = true;
  updateRouteHint();
  updateSwitch();
  drawRoute();
});

// Label the button with what is happening and hold it, so a second click
// cannot start a second connect while the first is still waiting on a
// handshake.
function setBusy(label, detail) {
  busy = !!label;
  const btn = $('toggle-btn');
  btn.disabled = $('rotate-btn').disabled = $('switch-btn').disabled = busy;
  $('entry-select').disabled = $('exit-select').disabled = busy;
  if (busy) {
    btn.textContent = label;
    $('status-text').textContent = label.replace('…', '');
    $('status-sub').textContent = detail || '';
  }
  $('status-light').classList.toggle('busy', busy);
}

// ---------------------------------------------------------------------------
// Dialogs
// ---------------------------------------------------------------------------

function ask(title, body, action) {
  const box = $('confirm-modal'), ok = $('confirm-ok'), no = $('confirm-cancel');
  $('confirm-title').textContent = title;
  $('confirm-body').textContent = body;
  ok.textContent = action;
  const from = document.activeElement;
  box.classList.remove('hidden');
  no.focus();   // the safe answer, so a stray Enter changes nothing
  return new Promise((resolve) => {
    const done = (v) => {
      box.classList.add('hidden');
      ok.onclick = no.onclick = box.onclick = null;
      if (from && from.isConnected) from.focus();
      resolve(v);
    };
    ok.onclick = () => done(true);
    no.onclick = () => done(false);
    box.onclick = (e) => { if (e.target === box) done(false); };
  });
}

// Escape closes the topmost dialog through its own close control, so each
// one's cleanup runs (the top-up panel has a poll to stop). Tab stays inside.
document.addEventListener('keydown', (e) => {
  const open = ['confirm-modal', 'topup-panel', 'devices-modal', 'export-modal']
    .map($).find(m => !m.classList.contains('hidden'));
  if (!open) return;
  if (e.key === 'Escape') {
    open.querySelector('.x-btn, #confirm-cancel').click();
  } else if (e.key === 'Tab') {
    const f = [...open.querySelectorAll('button, input, a[href]')]
      .filter(x => !x.disabled && x.offsetParent);
    const edge = e.shiftKey ? f[0] : f[f.length - 1];
    if (document.activeElement === edge || !open.contains(document.activeElement)) {
      e.preventDefault();
      (e.shiftKey ? f[f.length - 1] : f[0]).focus();
    }
  }
});

// ---------------------------------------------------------------------------
// Export modal
// ---------------------------------------------------------------------------

let lastExportConfig = '';

function openExportModal() {
  $('export-modal').classList.remove('hidden');
  $('export-step1').classList.remove('hidden');
  $('export-step2').classList.add('hidden');
  $('export-name').focus();
}
function closeExportModal() {
  $('export-modal').classList.add('hidden');
}

$('export-btn').addEventListener('click', openExportModal);
$('export-close').addEventListener('click', closeExportModal);
$('export-modal').addEventListener('click', (e) => {
  if (e.target.id === 'export-modal') closeExportModal();
});

$('export-go').addEventListener('click', async () => {
  const btn = $('export-go');
  btn.disabled = true;
  btn.textContent = 'Creating…';
  try {
    const body = {
      region: $('entry-select').value,
      exit_region: $('exit-select').value,
      name: $('export-name').value || 'phone',
    };
    const r = await api('/api/export', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    lastExportConfig = r.config;
    $('export-qr').src = r.qr_data_url;
    $('export-mode').textContent = r.multihop
      ? `Multi-hop, ${r.entry_node} to ${r.exit_node}`
      : 'Single-hop';
    $('export-step1').classList.add('hidden');
    $('export-step2').classList.remove('hidden');
  } catch (e) {
    toast(e.message, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Create QR code';
  }
});

$('export-copy').addEventListener('click', () => {
  navigator.clipboard.writeText(lastExportConfig).then(() => {
    toast('Config copied');
  });
});

// ---------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------

function fmtSeen(ts) {
  if (!ts) return 'never';
  const d = new Date(ts * 1000);
  return d.toLocaleDateString() + ' ' + d.toLocaleTimeString([], {
    hour: '2-digit', minute: '2-digit',
  });
}

// Keys are base64 and long; show enough to tell two apart without wrapping.
function shortKey(k) {
  return k.length > 20 ? k.slice(0, 10) + '…' + k.slice(-6) : k;
}

async function loadDevices() {
  const list = $('devices-list');
  const err = $('devices-err');
  err.classList.add('hidden');
  list.textContent = 'Loading…';
  let devices;
  try {
    devices = await api('/api/devices');
  } catch (e) {
    list.textContent = '';
    err.textContent = e.message;
    err.classList.remove('hidden');
    return;
  }

  // Same reason as kv-dev above: never substitute the paid cap for a cap the
  // control plane did not send.
  const cap = state && state.max_devices;
  $('devices-count').textContent =
    (cap ? `${devices.length} of ${cap} slots used`
         : `${devices.length} registered`) +
    (state && state.plan === 'trial' ? ' (trial)' : '');

  list.textContent = '';
  if (!devices.length) {
    list.textContent = 'No devices registered yet.';
    return;
  }
  for (const d of devices) {
    const row = document.createElement('div');
    row.className = 'kv-row device-row';

    const meta = document.createElement('div');
    const name = document.createElement('div');
    name.textContent = (d.device_name || 'unnamed') + (d.this ? '  · this device' : '');
    // Its own class, not the .k label style — that uppercases, and a device
    // the user named "MacBook" should not come back as "MACBOOK".
    name.className = 'device-name' + (d.this ? ' is-this' : '');
    const sub = document.createElement('div');
    sub.className = 'hint mono';
    sub.textContent = `${d.mesh_ip}  ${shortKey(d.pubkey)}` +
      (d.multihop ? `  ${d.entry_node} → ${d.exit_node}` : '  single-hop') +
      `\nSeen ${fmtSeen(d.last_seen)}`;
    meta.appendChild(name);
    meta.appendChild(sub);

    const btn = document.createElement('button');
    btn.className = 'btn-ghost danger';
    btn.textContent = 'Remove';
    btn.addEventListener('click', async () => {
      const warning = d.this
        ? 'The tunnel will drop, and a new key is generated on the next connect.'
        : 'It stops being routed at the next sync. It can register again at any time.';
      const title = d.this ? 'Remove this device?'
        : `Remove ${d.device_name || 'this unnamed device'}?`;
      if (!await ask(title, warning, 'Remove')) return;
      btn.disabled = true;
      btn.textContent = 'Removing…';
      try {
        const r = await api('/api/devices/remove', {
          method: 'POST', body: JSON.stringify({ pubkey: d.pubkey }),
        });
        toast(r.removed_self ? 'Device removed — tunnel down' : 'Device removed');
        await loadDevices();
        await refresh();
      } catch (e) {
        err.textContent = e.message;
        err.classList.remove('hidden');
        btn.disabled = false;
        btn.textContent = 'Remove';
      }
    });

    row.appendChild(meta);
    row.appendChild(btn);
    list.appendChild(row);
  }
}

$('devices-btn').addEventListener('click', async () => {
  $('devices-modal').classList.remove('hidden');
  $('devices-close').focus();
  await loadDevices();
});
$('devices-close').addEventListener('click', () => {
  $('devices-modal').classList.add('hidden');
});

// ---------------------------------------------------------------------------
// Extend subscription
// ---------------------------------------------------------------------------
//
// The renewal warning reaches the customer here — this window is the only
// place a notice is shown on desktop — and until now there was nothing to do
// about it from here. The terms and prices are read from /api/config, never
// written into this file: the same constant copied into four clients is how
// the device cap came to be wrong in three of them.

let topupPoll = null;

function stopTopupPoll() {
  if (topupPoll) { clearInterval(topupPoll); topupPoll = null; }
}

$('topup-btn').addEventListener('click', async () => {
  const panel = $('topup-panel'), terms = $('topup-terms');
  $('topup-err').classList.add('hidden');
  $('topup-detail').classList.add('hidden');
  terms.textContent = '';
  panel.classList.remove('hidden');
  $('topup-close').focus();

  let pricing = [];
  try {
    const cfg = await (await fetch('/api/config')).json();
    pricing = (cfg && cfg.pricing) || [];
  } catch (e) { /* handled below */ }

  if (!pricing.length) {
    // No invented fallback. A wrong price here is a customer sending the
    // wrong amount, and the invoice is what decides it anyway.
    $('topup-err').textContent =
      'Could not reach the control plane for current prices. Try again, ' +
      'or renew on the website with the same account token.';
    $('topup-err').classList.remove('hidden');
    return;
  }
  for (const t of pricing) {
    const b = document.createElement('button');
    b.className = 'btn-ghost';
    const price = document.createElement('span');
    price.className = 'price';
    price.textContent = `$${t.usd}`;
    b.append(`${t.months} month${t.months === 1 ? '' : 's'}`, price);
    b.addEventListener('click', () => openInvoice(t.months, b));
    terms.appendChild(b);
  }
});

async function openInvoice(months, btn) {
  const err = $('topup-err'), detail = $('topup-detail');
  err.classList.add('hidden');
  // Disable every term while one is in flight. Two clicks here is two
  // invoices, and the customer pays whichever they happen to send to.
  const all = [...$('topup-terms').querySelectorAll('button')];
  all.forEach(b => b.disabled = true);
  // Remember the real label. The finally below used to rebuild it as
  // `${months} months`, dropping the "— $13" the button was created with, so
  // clicking a term once left it permanently cheaper-looking than its
  // neighbours and the customer could no longer see what it cost.
  const label = [...btn.childNodes];
  btn.textContent = 'Opening…';
  all.forEach(b => b.classList.toggle('sel', b === btn));
  try {
    const r = await api('/api/topup', {
      method: 'POST', body: JSON.stringify({ months }),
    });
    const m = (r.methods && r.methods[0]) || null;
    $('topup-amount').textContent = m && m.amount
      ? `Send ${m.amount} ${m.currency}  ($${r.amount_usd} for ${months} month${months === 1 ? '' : 's'})`
      : `$${r.amount_usd} for ${months} month${months === 1 ? '' : 's'}`;
    if (m && m.address) {
      $('topup-address').value = m.address;
      $('topup-address').classList.remove('hidden');
    } else if (r.checkout_url) {
      $('topup-address').value = r.checkout_url;
    } else {
      throw new Error('this deployment returned no way to pay');
    }
    detail.classList.remove('hidden');
    $('topup-status').textContent = 'Waiting for payment…';
    stopTopupPoll();
    topupPoll = setInterval(() => pollInvoice(r.invoice_id), 20000);
    pollInvoice(r.invoice_id);
  } catch (e) {
    err.textContent = e.message;
    err.classList.remove('hidden');
  } finally {
    all.forEach(b => b.disabled = false);
    btn.replaceChildren(...label);
  }
}

async function pollInvoice(id) {
  try {
    const s = await (await fetch(
      '/api/topup/status?invoice=' + encodeURIComponent(id))).json();
    const settled = /settled|paid|complete/i.test(s.status || '');
    $('topup-status').textContent = settled
      ? 'Paid — your account has been extended.'
      : (s.required
          ? `Payment ${s.status} — ${s.confirmations} of ${s.required} `
            + `confirmations so far.`
          : `Payment ${s.status || 'not seen yet'} — still watching.`);
    if (settled) { stopTopupPoll(); await refresh(); }
  } catch (e) { /* transient; the next tick tries again */ }
}

$('topup-close').addEventListener('click', () => {
  // Stopping the poll does NOT cancel the invoice, and the panel says so.
  stopTopupPoll();
  $('topup-panel').classList.add('hidden');
});

// ---------------------------------------------------------------------------
// Stealth
// ---------------------------------------------------------------------------

async function setStealth(e, enabled, max, said) {
  const want = e.target.checked;
  const hint = $('ob-hint');
  e.target.disabled = true;
  try {
    await api('/api/obfuscate', {
      method: 'POST', body: JSON.stringify({ enabled, max }),
    });
    // Same reasoning as the kill switch: the transport is chosen when the
    // tunnel is built, so flipping it under a live one would mean dropping
    // the connection of someone who clicked a checkbox.
    obPending = !!(state && state.tunnel_up);
    toast(said + (want ? ' on' : ' off'));
  } catch (err) {
    e.target.checked = !want;
    obPending = false;
    hint.textContent = err.message;
  } finally {
    e.target.disabled = false;
    await refresh();
  }
}

$('ob-toggle').addEventListener('change', (e) =>
  setStealth(e, e.target.checked, false, 'Stealth'));
$('mx-toggle').addEventListener('change', (e) =>
  setStealth(e, true, e.target.checked, 'Maximum stealth'));

// ---------------------------------------------------------------------------
// Kill switch
// ---------------------------------------------------------------------------

$('ks-toggle').addEventListener('change', async (e) => {
  const want = e.target.checked;
  const hint = $('ks-hint');
  e.target.disabled = true;
  try {
    await api('/api/killswitch', {
      method: 'POST', body: JSON.stringify({ enabled: want }),
    });
    // Tearing a live tunnel down under someone who ticked a box is not a
    // thing to do quietly, so the change waits for the next connect — and
    // the page has to keep saying so, not just once before the next poll
    // repaints over it.
    ksPending = !!(state && state.tunnel_up);
    toast(want ? 'Kill switch enabled' : 'Kill switch disabled');
  } catch (err) {
    e.target.checked = !want;
    ksPending = false;
    hint.textContent = err.message;
  } finally {
    e.target.disabled = false;
    await refresh();
  }
});

// ---------------------------------------------------------------------------
// Free trial
// ---------------------------------------------------------------------------

$('trial-btn').addEventListener('click', async () => {
  const btn = $('trial-btn');
  const status = $('trial-status');
  const err = $('trial-err');
  err.classList.add('hidden');
  status.classList.remove('hidden');
  // The proof-of-work runs in the Go process, not here, so the page stays
  // responsive and the puzzle finishes in a fraction of the time.
  status.textContent = 'Solving the anti-abuse puzzle…';
  btn.disabled = true;

  try {
    const r = await api('/api/trial', { method: 'POST', body: '{}' });
    status.textContent =
      `Signed in on a ${r.days}-day trial · ${r.max_devices} devices`;
    toast(`Trial activated — ${r.days} days`);
    await refresh();
  } catch (e) {
    status.classList.add('hidden');
    err.textContent = e.message;
    err.classList.remove('hidden');
    btn.disabled = false;
  }
});

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------

// The trial length is an operator setting, so the sign-in copy asks the
// control plane rather than stating a number this file was compiled with.
// A failure here is not worth surfacing: the served wording still stands.
async function loadOffer() {
  try {
    const cfg = await api('/api/config');
    const t = cfg.trial || {};
    if (!t.days) return;
    const unit = (t.label || '').replace(/^(one|two|three|four|five|six)\s+/, '');
    document.querySelectorAll('[data-trial="label"]')
      .forEach(e => e.textContent = t.label);
    document.querySelectorAll('[data-trial="unit"]')
      .forEach(e => e.textContent = unit);
    document.querySelectorAll('[data-trial="days"]')
      .forEach(e => e.textContent = t.days);
    if (t.enabled === false) $('trial-card').classList.add('hidden');
  } catch (e) { /* keep the served copy */ }
}

(async function init() {
  // State first: which view to show is the only thing worth waiting for, and
  // it is answered locally. Regions and the offer come from the control
  // plane; when that was awaited first, an unreachable one threw here and the
  // window never got as far as asking whether a tunnel was up.
  await refresh();
  if (!state) $('view-login').classList.remove('hidden');
  startPolling();
  loadOffer();
  try { await loadRegions(); } catch (e) { /* retried by the poll below */ }
  render();
})();
