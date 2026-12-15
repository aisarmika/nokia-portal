/* Live Game Boy for Cloud Phone. Keys go to the Pi as down/up events, the Pi
   runs the game in real time and streams the screen back (see gblive.py). */
(function () {
  'use strict';

  var BUTTON = {
    ArrowUp: 'up', ArrowDown: 'down', ArrowLeft: 'left', ArrowRight: 'right',
    '2': 'up', '8': 'down', '4': 'left', '6': 'right',
    Enter: 'a', '5': 'a',
    '1': 'b', '*': 'b', Backspace: 'b', SoftRight: 'b', GoBack: 'b', BrowserBack: 'b',
    Escape: 'start', SoftLeft: 'start', '3': 'start', '#': 'start',
    '7': 'select', '9': 'select'
  };
  var CODES = { 8: 'Backspace', 13: 'Enter', 27: 'Escape', 37: 'ArrowLeft', 38: 'ArrowUp',
                39: 'ArrowRight', 40: 'ArrowDown', 106: '*' };
  var FALLBACK_RELEASE_MS = 350; // only until the phone has shown it sends keyup

  var pick = document.getElementById('pick');
  var game = document.getElementById('game');
  var bar = document.getElementById('bar');
  var nameEl = document.getElementById('name');
  var turboEl = document.getElementById('turbo');
  var canvas = document.getElementById('s');
  if (!pick || !game || !canvas) return;
  var ctx = canvas.getContext('2d');
  var off = document.createElement('canvas');
  var octx = off.getContext('2d');
  var items = Array.prototype.slice.call(document.querySelectorAll('#menu li'));
  var canInflate = typeof DecompressionStream === 'function';

  var mode = 'pick', sel = 0, rom = '';
  var ws = null, wsState = 'idle', connects = 0; // idle | open | lost | taken | error | login
  var paused = false, turbo = false;
  var held = {}, timers = {}, keyupSeen = false;
  var busy = false, pending = null, frames = 0;
  var wakeLock = null;

  function keyOf(e) {
    var k = e.key;
    if (!k || k === 'Unidentified') {
      var c = e.keyCode || e.which;
      k = (c >= 48 && c <= 57) ? String(c - 48) : (CODES[c] || null);
    }
    return k;
  }

  function status(text) { bar.textContent = text; }
  function showStatus() {
    if (wsState === 'lost') return status('Connection lost. Press OK to reconnect.');
    if (wsState === 'taken') return status('Opened on another screen. OK takes it back.');
    if (wsState === 'error') return status('The game stopped. Press OK to restart.');
    if (wsState === 'login') return status('Logged out. Press OK to log in.');
    if (wsState !== 'open') return status('Connecting…');
    if (paused) return status('Paused. Press any key.');
    if (turboEl) turboEl.hidden = !turbo;
    status(frames ? '' : 'Starting…');
  }

  // ---- game list ---------------------------------------------------------
  function drawPick() {
    items.forEach(function (li, i) { li.className = i === sel ? 'on' : ''; });
    if (items[sel] && items[sel].scrollIntoView) items[sel].scrollIntoView({ block: 'nearest' });
  }
  function start(name) {
    rom = name; mode = 'game';
    // "Pokemon - Red Version (USA, Europe) (SGB Enhanced).gb" -> "Pokemon - Red Version"
    if (nameEl) nameEl.textContent = name.replace(/\.[^.]+$/, '').replace(/\s*[([].*$/, '');
    pick.hidden = true; game.hidden = false;
    // Cloud Phone maps the right soft key to "back": keep it inside the game as B.
    try { history.pushState({ gb: 1 }, ''); } catch (err) { /* ignore */ }
    connect();
  }

  // ---- connection ----------------------------------------------------------
  function connect() {
    if (ws) { try { ws.close(); } catch (err) { /* ignore */ } }
    var attempt = ++connects;
    ws = null; wsState = 'idle'; paused = false; frames = 0; showStatus();
    // One-time pass from a normal page request (which carries the login and the
    // phone's IP); Cloud Phone opens WebSockets from its own servers without them.
    fetch('/cp/ticket', { credentials: 'same-origin', cache: 'no-store' }).then(function (r) {
      if (r.status === 404) throw new Error('login');
      if (!r.ok) throw new Error('http');
      return r.json();
    }).then(function (j) {
      if (attempt === connects) open(j.t);
    }).catch(function (err) {
      if (attempt !== connects) return;
      wsState = err && err.message === 'login' ? 'login' : 'lost';
      showStatus();
    });
  }
  function open(ticket) {
    var url = (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host +
      '/cp/ws?rom=' + encodeURIComponent(rom) + '&t=' + encodeURIComponent(ticket) + (canInflate ? '' : '&raw=1');
    var sock = new WebSocket(url);
    ws = sock;
    sock.binaryType = 'arraybuffer';
    sock.onopen = function () { if (ws === sock) { wsState = 'open'; showStatus(); lockScreen(true); } };
    sock.onmessage = function (ev) {
      if (ws !== sock) return;
      if (typeof ev.data === 'string') return onText(ev.data);
      pending = ev.data;
      if (!busy) drain();
    };
    sock.onclose = function () {
      if (ws !== sock) return;
      ws = null;
      if (wsState === 'open' || wsState === 'idle') wsState = 'lost';
      releaseAll(false); lockScreen(false); showStatus();
    };
  }
  function send(msg) { if (ws && ws.readyState === 1) ws.send(msg); }

  function onText(t) {
    if (t === 'P') { paused = true; releaseAll(false); lockScreen(false); }
    else if (t === 'G') { paused = false; lockScreen(true); }
    else if (t === 'T1') turbo = true;
    else if (t === 'T0') turbo = false;
    else if (t === 'X') wsState = 'taken';
    else if (t === 'E') wsState = 'error';
    showStatus();
  }

  function lockScreen(on) {
    try {
      if (on && !wakeLock && navigator.wakeLock) {
        navigator.wakeLock.request('screen').then(function (l) { wakeLock = l; }, function () {});
      } else if (!on && wakeLock) { wakeLock.release(); wakeLock = null; }
    } catch (err) { /* not supported: fine */ }
  }

  // ---- frames ----------------------------------------------------------------
  function inflate(bytes) {
    var stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate'));
    return new Response(stream).arrayBuffer().then(function (b) { return new Uint8Array(b); });
  }
  function decode(buf) {
    var u = new Uint8Array(buf);
    var n = u[1] + 1, w = (u[2] << 8) | u[3], h = (u[4] << 8) | u[5];
    var pal = u.subarray(6, 6 + 3 * n), body = u.subarray(6 + 3 * n);
    var got = u[0] === 0x46 ? inflate(body) : Promise.resolve(body);
    return got.then(function (idx) {
      var px = new Uint8ClampedArray(w * h * 4);
      for (var i = 0, j = 0; i < w * h; i++, j += 4) {
        var c = idx[i] * 3;
        px[j] = pal[c]; px[j + 1] = pal[c + 1]; px[j + 2] = pal[c + 2]; px[j + 3] = 255;
      }
      return { w: w, h: h, px: px };
    });
  }
  function paint(f) {
    if (off.width !== f.w || off.height !== f.h) { off.width = f.w; off.height = f.h; }
    octx.putImageData(new ImageData(f.px, f.w, f.h), 0, 0);
    ctx.imageSmoothingEnabled = false;
    ctx.drawImage(off, 0, 0, canvas.width, canvas.height);
    if (!frames++) showStatus();
  }
  function drain() {
    var buf = pending;
    pending = null;
    if (!buf) { busy = false; return; }
    busy = true;
    decode(buf).then(paint).catch(function () { /* skip a bad frame */ }).then(drain);
  }

  // ---- buttons -----------------------------------------------------------------
  function down(key, button) {
    if (held[key]) return;
    held[key] = button;
    send('d' + button);
    if (!keyupSeen) timers[key] = setTimeout(function () { up(key); }, FALLBACK_RELEASE_MS);
  }
  function up(key) {
    var b = held[key];
    if (!b) return;
    delete held[key];
    clearTimeout(timers[key]);
    send('u' + b);
  }
  function releaseAll(tell) {
    Object.keys(held).forEach(function (k) { if (tell) up(k); else { clearTimeout(timers[k]); delete held[k]; } });
  }
  function tap(button) {
    send('d' + button);
    send('u' + button); // the Pi holds even a tap long enough for the game to see it
  }

  function playKey(k, e) {
    if (wsState !== 'open') {
      if (k === 'Enter' || k === '5') {
        if (wsState === 'login') location.href = '/cp/'; else if (wsState !== 'idle') connect();
      }
      return;
    }
    if (paused) { if (!e.repeat) send('R'); return; }
    if (k === '0') { if (!e.repeat) send('T'); return; }
    var b = BUTTON[k];
    if (!b) return;
    if (e.repeat) { // held key without keyup support: keep the fallback timer alive
      if (!keyupSeen && held[k]) {
        clearTimeout(timers[k]);
        timers[k] = setTimeout(function () { up(k); }, FALLBACK_RELEASE_MS);
      }
      return;
    }
    down(k, b);
  }

  document.addEventListener('keydown', function (e) {
    var k = keyOf(e);
    if (k === null) return;
    if (mode === 'pick') {
      if (k === 'ArrowUp' || k === '2') { sel = (sel + items.length - 1) % items.length; drawPick(); }
      else if (k === 'ArrowDown' || k === '8') { sel = (sel + 1) % items.length; drawPick(); }
      else if (k === 'Enter' || k === '5') {
        if (!items[sel]) return;
        var href = items[sel].getAttribute('data-href');
        if (href) location.href = href; else start(items[sel].getAttribute('data-rom'));
      }
      else return;
      e.preventDefault();
      return;
    }
    if (BUTTON[k] || k === '0') e.preventDefault();
    playKey(k, e);
  });
  document.addEventListener('keyup', function (e) {
    if (mode !== 'game') return;
    var k = keyOf(e);
    if (k === null) return;
    keyupSeen = true;
    if (BUTTON[k]) e.preventDefault();
    up(k);
  });
  // Right soft key: Cloud Phone's "back" event, else history.back() -> popstate.
  window.addEventListener('back', function (e) {
    if (mode !== 'game') return;
    e.preventDefault();
    if (paused) send('R'); else tap('b');
  });
  window.addEventListener('popstate', function () {
    if (mode !== 'game') return;
    if (paused) send('R'); else tap('b');
    try { history.pushState({ gb: 1 }, ''); } catch (err) { /* ignore */ }
  });

  if (items.length === 1) start(items[0].getAttribute('data-rom'));
  else drawPick();
})();
