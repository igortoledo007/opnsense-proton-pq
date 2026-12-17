// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Igor Toledo
//
// Requests Proton VPN client certificates with the "PostQuantum" experiment for the keys of existing manual
// WireGuard configurations. Paste it in the browser console (F12 > Console) of a tab signed in at
// https://account.protonvpn.com. It uses the session of that tab: it reads no password, sends nothing outside
// Proton, and leaves the session UID and token out of the result.
// Result: proton-pq-certs.json (API answers; the certificate is the "Certificate" field of each response).
// Use it only with your own account and your own keys.
(async () => {
  if (location.hostname !== 'account.protonvpn.com') { console.error('Run this at https://account.protonvpn.com.'); return; }
  // Ed25519 public keys of your manual WireGuard configurations: output of
  //   pqproton -wg-key <file.conf> -print-pubkey=raw
  // They are public values. Replace the placeholders.
  const KEYS = [
    { label: 'tunnel 1', pub: 'REPLACE_WITH_BASE64_ED25519_PUBLIC_KEY' },
  ];
  for (const k of KEYS) if (!/^[A-Za-z0-9+/]{43}=$/.test(k.pub)) { console.error('Not a base64 Ed25519 public key: ' + k.label); return; }
  const LIST = 'vpn/v1/certificate/all?Mode=persistent&Limit=100';
  const seen = {};
  const note = (k, v) => { k = String(k).toLowerCase(); if ((k === 'x-pm-uid' || k === 'x-pm-appversion') && v) seen[k] = String(v); };
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  // 1. Watch the two headers the page itself sends (session UID and app version).
  const origFetch = window.fetch;
  window.fetch = function (input, options) {
    try {
      const h = (options && options.headers) || (input && input.headers);
      if (h) (h.forEach ? h.forEach((v, k) => note(k, v)) : Object.entries(h).forEach(([k, v]) => note(k, v)));
    } catch (e) {}
    return origFetch.apply(this, arguments);
  };
  const origSet = XMLHttpRequest.prototype.setRequestHeader;
  XMLHttpRequest.prototype.setRequestHeader = function (k, v) { note(k, v); return origSet.apply(this, arguments); };
  const myFetch = window.fetch, mySet = XMLHttpRequest.prototype.setRequestHeader;
  const restore = () => {
    if (window.fetch === myFetch) window.fetch = origFetch;
    if (XMLHttpRequest.prototype.setRequestHeader === mySet) XMLHttpRequest.prototype.setRequestHeader = origSet;
  };

  let call, uid = null, version = null, list = null, ok = false;
  try {
  call = async (uid, version, method, path, body) => {
    const r = await origFetch.call(window, '/api/' + path, {
      method: method, credentials: 'include',
      headers: { 'x-pm-uid': uid, 'x-pm-appversion': version, Accept: 'application/vnd.protonmail.v1+json', 'Content-Type': 'application/json' },
      body: body ? JSON.stringify(body) : undefined,
    });
    let j = null; try { j = await r.json(); } catch (e) {}
    return { http: r.status, response: j };
  };

  // 2. Candidates that need no click: sessions kept by the site and the version it publishes.
  const uids = [];
  try {
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (/^ps-\d+$/.test(k)) { const o = JSON.parse(localStorage.getItem(k)); if (o && o.UID && !uids.includes(o.UID)) uids.push(o.UID); }
    }
  } catch (e) {}
  const versions = [];
  try {
    const v = await (await origFetch.call(window, '/assets/version.json', { cache: 'no-store' })).json();
    if (v && v.version) versions.push('web-vpn-settings@' + v.version, 'web-account@' + v.version);
  } catch (e) {}

  // 3. Find a (session, version) pair the API accepts, using the read-only listing as the probe.
  const attempt = async (us, vs) => {
    for (const u of us) for (const v of vs) {
      const r = await call(u, v, 'GET', LIST);
      if (r.http === 200) { uid = u; version = v; list = r; return true; }
      list = r;
    }
    return false;
  };
  ok = await attempt(uids, versions);
  if (!ok) {
    console.log('%cWaiting for the page to make a request: click any item of the side menu (for example "Downloads" or "WireGuard").', 'font-weight:bold');
    for (let i = 0; i < 180 && !(seen['x-pm-uid'] && seen['x-pm-appversion']); i++) await sleep(500);
    if (seen['x-pm-uid'] && seen['x-pm-appversion']) ok = await attempt([seen['x-pm-uid']], [seen['x-pm-appversion']]);
  }
  } finally { restore(); }
  if (!ok) {
    console.error('No session accepted by the API. Is this tab signed in at account.protonvpn.com? Last answer:', list && list.http, list && list.response && list.response.Error);
    return;
  }

  const out = { when: new Date().toISOString(), appversion: version, keys: [] };

  // 4. For each key: find the certificate the account page created for it (source of the device name and features)
  // and request a new persistent one with the experiment.
  const certs = (list.response && list.response.Certificates) || [];
  for (const k of KEYS) {
    const current = certs.find((c) => String(c.ClientKey || '').includes(k.pub));
    const item = { label: k.label, key: k.pub, current: current || null };
    if (!current) { item.failure = 'no persistent certificate of this account uses this key'; out.keys.push(item); continue; }
    const features = current.Features && Object.keys(current.Features).length ? current.Features : undefined;
    try {
      const r = await call(uid, version, 'POST', 'vpn/v1/certificate', { ClientPublicKey: k.pub, Mode: 'persistent', DeviceName: current.DeviceName, Features: features, Renew: true, Experiments: { PostQuantum: 1 } });
      item.http = r.http; item.response = r.response;
    } catch (e) { item.failure = String(e); }
    out.keys.push(item);
  }

  const text = JSON.stringify(out, null, 1);
  window.__pqResult = text;
  console.log(text);
  try {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
    a.download = 'proton-pq-certs.json'; document.body.appendChild(a); a.click(); a.remove();
    console.log('%cFile proton-pq-certs.json downloaded.', 'font-weight:bold');
  } catch (e) {}
  try { await navigator.clipboard.writeText(text); console.log('%cResult also copied to the clipboard.', 'font-weight:bold'); }
  catch (e) { console.log('%cTo copy it by hand, run:  copy(window.__pqResult)', 'font-weight:bold'); }
})();
