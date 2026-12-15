// THROWAWAY spike (see routers/musictest.py). Plays music, reports what happens.
(function () {
  'use strict';
  var st = document.getElementById('st');
  var audio = new Audio();
  audio.preload = 'none';
  var mode = 'live', on = false, started = 0;

  function log(e) {
    var t = Math.round(audio.currentTime || 0);
    try {
      fetch('/cp/music-test/ev?e=' + encodeURIComponent(e) + '&t=' + t + '&v=' + document.visibilityState,
        { credentials: 'same-origin', cache: 'no-store' }).catch(function () {});
    } catch (err) { /* ignore */ }
  }
  function show(text) { st.textContent = text; }
  function clock() {
    var s = Math.floor(audio.currentTime || 0);
    return Math.floor(s / 60) + ':' + ('0' + (s % 60)).slice(-2);
  }

  function play(which) {
    mode = which || mode;
    on = true; started = Date.now();
    audio.src = mode === 'live' ? '/cp/music-test/live.mp3?r=' + started : '/cp/music-test/file.mp3';
    show('Loading ' + (mode === 'live' ? 'live stream' : 'music file') + '…');
    log('play ' + mode);
    var p = audio.play();
    if (p && p.catch) p.catch(function (err) { show('Could not play: ' + err.name); log('play refused ' + err.name); });
  }
  function stop() {
    on = false;
    audio.pause();
    audio.removeAttribute('src'); audio.load(); // drop the live connection
    show('Stopped. OK plays again.');
    log('stop');
  }

  ['playing', 'pause', 'waiting', 'stalled', 'ended'].forEach(function (name) {
    audio.addEventListener(name, function () { log(name); });
  });
  audio.addEventListener('error', function () {
    var c = audio.error ? audio.error.code : 0;
    if (on) show('Error ' + c + ' (' + mode + '). Try 1 or 2.');
    log('error ' + c);
  });
  document.addEventListener('visibilitychange', function () { log('visibility'); });
  window.addEventListener('pagehide', function () { log('pagehide'); });
  document.addEventListener('freeze', function () { log('freeze'); });
  document.addEventListener('resume', function () { log('resume'); });

  setInterval(function () {
    if (on && !audio.paused) show('Playing ' + (mode === 'live' ? 'live stream' : 'music file') + ' · ' + clock());
  }, 1000);
  setInterval(function () { if (on) log('still here paused=' + audio.paused); }, 15000);

  var vm = navigator.volumeManager;
  document.addEventListener('keydown', function (ev) {
    var k = ev.key;
    if (k === 'Enter' || k === '5') { if (on) stop(); else play(); }
    else if (k === '1') play('live');
    else if (k === '2') play('file');
    else if (k === 'ArrowUp' || k === 'ArrowDown') {
      if (vm) { if (k === 'ArrowUp') vm.requestUp(); else vm.requestDown(); }
      else show('No volume control here.');
      log('volume ' + (k === 'ArrowUp' ? 'up' : 'down') + (vm ? '' : ' (none)'));
    } else return;
    ev.preventDefault();
  });

  var opened = 'page open volume=' + (vm ? 'yes' : 'no') + ' audioplay=';
  var feat = navigator.hasFeature ? navigator.hasFeature('AudioPlay') : 'na';
  if (feat && feat.then) feat.then(function (x) { log(opened + x); }, function () { log(opened + 'err'); });
  else log(opened + feat);
})();
