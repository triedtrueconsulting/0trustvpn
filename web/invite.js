// Invite links, for the pages that start an account.
//
// The code travels in the part of the link after the #, which a browser never
// sends to a server. So who was invited by whom is not in any access log, and
// we learn it only if the code is submitted with a signup.
//
// Everything marked data-invite stays hidden until the control plane says the
// scheme is on: a page must not offer a month this deployment will not give.
(async () => {
  const code = (new URLSearchParams(location.hash.slice(1)).get('invite') || '')
    .toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 16);
  try {
    const cfg = await (await fetch('/api/v1/config', { cache: 'no-store' })).json();
    if (!cfg.invites || !cfg.invites.enabled) return;
  } catch (e) { return; }
  document.querySelectorAll('[data-invite="field"]').forEach(e => e.classList.remove('hide'));
  if (!code) return;
  document.querySelectorAll('[data-invite="note"]').forEach(e => e.classList.remove('hide'));
  document.querySelectorAll('[data-invite="input"]').forEach(e => { e.value = code; });
  document.querySelectorAll('a[href="/trial"]').forEach(
    a => { a.href = '/trial#invite=' + encodeURIComponent(code); });
})();
