/* iPhone 13 被控感測端：無任何觀看功能，所有喚醒串流與控制指令皆須通過 i17 ECDSA P-256 公鑰驗簽與防重放檢查 */
(() => {
  'use strict';

  const STORAGE_KEY = 'tainan_i13_sensor_v2';
  const ICE_SERVERS = [
    { urls: 'stun:stun.cloudflare.com:3478' },
    { urls: 'stun:stun.l.google.com:19302' }
  ];

  const {
    randomCode,
    pubKeyFingerprint,
    verifyMasterCommand,
    ReplayGuard,
    EncryptedBus
  } = window.TainanZeroTrust;

  const sensorId = 'i13-' + randomCode(8);
  const replayGuard = new ReplayGuard();
  const $ = (id) => document.getElementById(id);

  let cfg = {
    room: '',
    channelKey: '',
    masterPubKey: '',
    name: 'iPhone 13 (家裡)',
    facing: 'environment',
    standby: false, // 重新整理後要不要自己回到待命
    dark: false     // 重新整理前是不是全黑待命
  };
  let boundFp = '';

  let localStream = null;
  let sensorReady = false;
  let currentFacing = 'environment';
  let torchOn = false;
  let statusTimer = null;
  let wakeLock = null;
  let keepAliveVid = null;
  let audioCtx = null;
  let meterTimer = null;
  let currentDb = 0;

  // 目前受 i17 調用中的唯一連線
  let activePeer = null; // { sessionId, masterId, pc, dc, pendingIce }
  // WebRTC 打不通時的加密轉送
  let relay = null; // { sessionId, masterId, via, until, wantVideo, wantAudio, timer, busy }
  let pcmTap = null; // 收到的麥克風聲音要往哪裡送；沒有轉送時是 null

  // 配對資料同時留在網址的 # 後面：Safari 會清掉 7 天沒人碰的網站資料，
  // 有網址這一份，重新整理後還是認得 i17。裡面只有公鑰和這支手機自己的通道，沒有私鑰。
  function saveCfg() {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(cfg)); } catch {}
    if (!cfg.masterPubKey) return;
    const hash = new URLSearchParams({
      room: cfg.room,
      ckey: cfg.channelKey,
      mpub: cfg.masterPubKey,
      ...(cfg.standby ? { on: '1' } : {}),
      ...(cfg.dark ? { dark: '1' } : {}),
      ...(cfg.facing === 'user' ? { cam: 'user' } : {})
    }).toString();
    if (location.hash.slice(1) !== hash) history.replaceState(null, '', `${location.pathname}#${hash}`);
  }

  async function initCfg() {
    try {
      Object.assign(cfg, JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}'));
    } catch {}

    const hp = new URLSearchParams(location.hash.slice(1));
    if (hp.get('room') && hp.get('ckey') && hp.get('mpub')) {
      if (hp.get('mpub') !== cfg.masterPubKey || hp.get('room') !== cfg.room) {
        cfg.standby = false; // 換了主控，要有人在現場重新按啟動
        cfg.dark = false;
      }
      cfg.room = hp.get('room');
      cfg.channelKey = hp.get('ckey');
      cfg.masterPubKey = hp.get('mpub');
      if (hp.get('on') === '1') cfg.standby = true;
      if (hp.get('dark') === '1') cfg.dark = true;
      if (hp.get('cam') === 'user') cfg.facing = 'user';
    }
    delete cfg.hubUrl;
    saveCfg();

    $('inputSensorName').value = cfg.name;
    $('selectCamFacing').value = cfg.facing;
    if (cfg.masterPubKey) {
      boundFp = await pubKeyFingerprint(cfg.masterPubKey);
      $('boundKeyInfo').textContent = `已鎖定唯一主控 i17 公鑰指紋 [${boundFp}]`;
    } else {
      $('boundKeyInfo').textContent = '⚠️ 尚未綁定 i17 公鑰（請用相機掃描 i17 主控台上的 QR Code）';
    }
  }

  const bus = new EncryptedBus(sensorId, onBusMessage, onBusStatus);
  bus.onReady = () => {
    if (sensorReady) reportStatus();
  };

  function onBusStatus({ mqttConnected }) {
    const pc = $('pillCloudBackup');
    pc.textContent = mqttConnected ? '🟢 加密信令: 在線' : '🟡 加密信令: 連線中';
    pc.className = mqttConnected ? 'pill ok' : 'pill warn';
  }

  async function onBusMessage(msg, via) {
    if (!sensorReady || !cfg.masterPubKey) return;
    // 簽章不符、內容被改過或重放的指令，一律靜默丟棄
    const signed = (act, target, fields) => verifyMasterCommand(msg.auth, cfg.masterPubKey, act, target, replayGuard, fields);

    if (msg.type === 'master-discover') {
      if (await signed('discover', '*')) reportStatus();
      return;
    }
    if (msg.type === 'webrtc-ice' && msg.targetId === sensorId) {
      if (!activePeer || activePeer.sessionId !== msg.sessionId || msg.from !== activePeer.masterId) return;
      if (activePeer.pc.remoteDescription) {
        try { await activePeer.pc.addIceCandidate(new RTCIceCandidate(msg.candidate)); } catch {}
      } else {
        activePeer.pendingIce.push(msg.candidate);
      }
      return;
    }
    if (msg.targetSensorId !== sensorId) return;

    if (msg.type === 'master-summon') {
      if (await signed('summon', sensorId, [msg.sessionId, msg.wantVideo, msg.wantAudio])) await handleMasterSummon(msg);
    } else if (msg.type === 'webrtc-answer') {
      if (!msg.sdp || !(await signed('answer', sensorId, [msg.sessionId, msg.sdp.sdp]))) return;
      const peer = activePeer;
      if (!peer || peer.sessionId !== msg.sessionId || peer.pc.signalingState !== 'have-local-offer') return;
      await peer.pc.setRemoteDescription(new RTCSessionDescription(msg.sdp));
      while (peer.pendingIce.length) {
        const c = peer.pendingIce.shift();
        try { await peer.pc.addIceCandidate(new RTCIceCandidate(c)); } catch {}
      }
    } else if (msg.type === 'master-relay') {
      if (await signed('relay', sensorId, [msg.sessionId, msg.wantVideo, msg.wantAudio])) handleMasterRelay(msg, via);
    } else if (msg.type === 'master-hangup') {
      if (await signed('hangup', sensorId, [msg.sessionId])) closeActivePeerAndSleepTracks();
    } else if (msg.type === 'master-cmd') {
      if (await signed(`cmd:${msg.cmd}`, sensorId)) await executeHardwareCmd(msg.cmd);
    }
  }

  async function acquireMedia(facing) {
    const tries = [
      {
        video: { facingMode: { ideal: facing }, width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 24 } },
        audio: { echoCancellation: false, noiseSuppression: false, autoGainControl: true }
      },
      { video: { facingMode: facing }, audio: true },
      { video: true, audio: true },
      { video: true, audio: false }
    ];
    let err = null;
    for (const c of tries) {
      try { return await navigator.mediaDevices.getUserMedia(c); } catch (e) { err = e; }
    }
    throw err || new Error('無法取得相機或麥克風權限');
  }

  let starting = false;
  async function startSensor() {
    if (!cfg.masterPubKey || !cfg.room || !cfg.channelKey) {
      return alert('尚未綁定主控 i17 公鑰！請先在 i17 主控台產生配對 QR Code，用這支 iPhone 13 掃描開啟。');
    }
    if (starting) return;
    starting = true;
    try {
      cfg.name = $('inputSensorName').value.trim() || 'iPhone 13 (家裡)';
      cfg.facing = $('selectCamFacing').value || 'environment';
      currentFacing = cfg.facing;
      cfg.standby = true;
      saveCfg(); // 要在開相機之前存：開了之後再改網址，有些 iOS 版本會重問權限

      await openMedia();
      await acquireWakeLock();

      sensorReady = true;
      $('sensorStatePill').textContent = '🟢 受控待命中';
      $('sensorStatePill').className = 'pill ok';
      $('localCamBadge').textContent = `鎖定主控 [${boundFp}]`;
      $('btnStartSensor').classList.add('hidden');
      $('btnStopSensor').classList.remove('hidden');
      $('btnStealthMode').disabled = false;

      reportStatus();
      if (statusTimer) clearInterval(statusTimer);
      statusTimer = setInterval(reportStatus, 4500);
      return true;
    } catch (e) {
      $('sensorStatePill').textContent = '⚠️ 相機沒打開';
      $('sensorStatePill').className = 'pill warn';
      $('localPlaceholder').textContent = `啟動失敗：${e.message || e}。請允許相機和麥克風，再按一次「啟動受控待命」`;
      return false;
    } finally {
      starting = false;
    }
  }

  async function openMedia() {
    const stream = await acquireMedia(currentFacing);
    if (localStream) localStream.getTracks().forEach((t) => t.stop());
    localStream = stream;
    mutedSince = 0;
    $('localVideo').srcObject = localStream;
    $('localPlaceholder').classList.add('hidden');
    setStreamTracksActive(true, true); // 先讓使用者確認構圖；進入黑屏待命後才停畫面
    startMeter(localStream);
  }

  // 每 10 秒看一次：相機被系統收走（來電、別的 App 用相機）就自己重新打開
  let mutedSince = 0;
  setInterval(async () => {
    if (!sensorReady || starting || document.visibilityState !== 'visible') return;
    const tracks = localStream ? localStream.getTracks() : [];
    const dead = !tracks.length || tracks.some((t) => t.readyState === 'ended');
    if (!tracks.some((t) => t.muted)) mutedSince = 0;
    else if (!mutedSince) mutedSince = Date.now();
    if (!dead && !(mutedSince && Date.now() - mutedSince > 20000)) return;
    starting = true;
    try {
      closeActivePeerAndSleepTracks();
      await openMedia();
      if ($('stealthMask').classList.contains('active')) setStreamTracksActive(false, true);
    } catch {} finally { starting = false; }
  }, 10000);

  function stopSensor() {
    cfg.standby = false;
    cfg.dark = false;
    saveCfg();
    if (statusTimer) clearInterval(statusTimer);
    bus.send('sensor-offline', { sensorId });
    sensorReady = false;
    closeActivePeerAndSleepTracks();
    if (localStream) {
      localStream.getTracks().forEach((t) => t.stop());
      localStream = null;
    }
    $('localVideo').srcObject = null;
    $('localPlaceholder').classList.remove('hidden');
    stopMeter();
    releaseWakeLock();
    exitStealth();

    $('sensorStatePill').textContent = '未啟動';
    $('sensorStatePill').className = 'pill';
    $('btnStartSensor').classList.remove('hidden');
    $('btnStopSensor').classList.add('hidden');
    $('btnStealthMode').disabled = true;
  }

  function setStreamTracksActive(videoOn, audioOn) {
    if (!localStream) return;
    localStream.getVideoTracks().forEach((t) => { t.enabled = Boolean(videoOn); });
    localStream.getAudioTracks().forEach((t) => { t.enabled = Boolean(audioOn); });
  }

  function closeActivePeerAndSleepTracks() {
    if (activePeer) {
      const { pc } = activePeer;
      activePeer = null; // 先清掉再關，免得關閉事件又繞回來
      try { pc.close(); } catch {}
    }
    stopRelay();
    // 若處於黑屏待命且無主控連線，關閉視訊軌編碼降溫省電
    if ($('stealthMask').classList.contains('active')) {
      setStreamTracksActive(false, true);
      $('localVideo').pause();
    } else {
      setStreamTracksActive(true, true);
    }
    $('localStreamBadge').textContent = '目前推流: 休眠省電 (0 kbps)';
  }

  // ==================== 備援：兩支手機直接連不通時，加密後走信令通道送 ====================
  function stopRelay() {
    if (relay) clearInterval(relay.timer);
    relay = null;
    pcmTap = null;
  }

  // i17 每 8 秒重送一次同樣的簽章指令當續約；20 秒沒續約就自己停
  function handleMasterRelay(msg, via) {
    if (relay && relay.sessionId === msg.sessionId) {
      relay.until = Date.now() + 20000;
      relay.via = via;
      return;
    }
    closeActivePeerAndSleepTracks();
    const wantVideo = msg.wantVideo !== false;
    const wantAudio = msg.wantAudio !== false;
    setStreamTracksActive(wantVideo, wantAudio);
    const me = relay = { sessionId: msg.sessionId, masterId: msg.from, via, until: Date.now() + 20000, busy: false, timer: null };
    $('localStreamBadge').textContent = wantVideo ? '🟠 主控 i17 調用影音中（加密轉送）' : '🟠 主控 i17 調用收音中（加密轉送）';

    const v = $('localVideo');
    const cv = document.createElement('canvas');
    if (wantVideo) v.play().catch(() => {});
    if (wantAudio) {
      if (audioCtx) audioCtx.resume().catch(() => {});
      pcmTap = (b64) => bus.send('sensor-audio-chunk', { sessionId: me.sessionId, sr: 16000, pcm: b64 }, me.via, true);
    }
    me.timer = setInterval(async () => {
      if (relay !== me) return;
      if (Date.now() > me.until) return closeActivePeerAndSleepTracks();
      if (!wantVideo || me.busy || !v.videoWidth) return;
      me.busy = true;
      try {
        const long = 720 / Math.max(v.videoWidth, v.videoHeight);
        cv.width = Math.round(v.videoWidth * long);
        cv.height = Math.round(v.videoHeight * long);
        cv.getContext('2d').drawImage(v, 0, 0, cv.width, cv.height);
        const blob = await new Promise((r) => cv.toBlob(r, 'image/jpeg', 0.5));
        if (blob && relay === me) await bus.send('sensor-video-frame', { sessionId: me.sessionId, jpg: toB64(new Uint8Array(await blob.arrayBuffer())) }, me.via, true);
      } catch {} finally { me.busy = false; }
    }, 220);
  }

  function toB64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 8192) bin += String.fromCharCode(...bytes.subarray(i, i + 8192));
    return btoa(bin);
  }

  async function handleMasterSummon(msg) {
    closeActivePeerAndSleepTracks();
    const wantVideo = msg.wantVideo !== false;
    const wantAudio = msg.wantAudio !== false;
    setStreamTracksActive(wantVideo, wantAudio);

    // 嚴格設定 sendonly：iPhone 13 絕不接收來自 i17 的任何媒體軌
    const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
    const dc = pc.createDataChannel('ctrl');
    activePeer = {
      sessionId: msg.sessionId,
      masterId: msg.from,
      pc,
      dc,
      pendingIce: []
    };

    if (localStream) {
      if (wantVideo) {
        localStream.getVideoTracks().forEach((vt) => {
          pc.addTransceiver(vt, { direction: 'sendonly', streams: [localStream] });
        });
      }
      if (wantAudio) {
        localStream.getAudioTracks().forEach((at) => {
          pc.addTransceiver(at, { direction: 'sendonly', streams: [localStream] });
        });
      }
    }

    pc.onicecandidate = (ev) => {
      if (ev.candidate) {
        bus.send('webrtc-ice', {
          sessionId: msg.sessionId,
          targetId: msg.from,
          candidate: ev.candidate.toJSON()
        });
      }
    };

    pc.onconnectionstatechange = () => {
      const st = pc.connectionState;
      if (st === 'connected') {
        $('localStreamBadge').textContent = wantVideo ? '🟢 主控 i17 調用影音中' : '🎙️ 主控 i17 調用收音中';
      } else if (st === 'failed' || st === 'closed' || st === 'disconnected') {
        if (st !== 'disconnected' && activePeer && activePeer.pc === pc) closeActivePeerAndSleepTracks();
      }
    };

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await bus.send('webrtc-offer', {
      sessionId: msg.sessionId,
      sdp: pc.localDescription
    });
  }

  function reportStatus() {
    if (!sensorReady) return;
    bus.send('sensor-status', {
      sensorId,
      name: cfg.name,
      boundFp,
      audioLevel: currentDb,
      streaming: Boolean(activePeer || relay)
    });
  }

  async function executeHardwareCmd(cmd) {
    if (cmd === 'reload') return location.reload();
    if (!localStream) return;
    if (cmd === 'toggle-torch') {
      const vt = localStream.getVideoTracks()[0];
      if (!vt) return;
      torchOn = !torchOn;
      try { await vt.applyConstraints({ advanced: [{ torch: torchOn }] }); } catch { torchOn = false; }
    } else if (cmd === 'switch-camera') {
      const next = currentFacing === 'environment' ? 'user' : 'environment';
      try {
        const ns = await acquireMedia(next);
        const nvt = ns.getVideoTracks()[0];
        const ovt = localStream.getVideoTracks()[0];
        if (nvt) {
          if (activePeer) {
            const sender = activePeer.pc.getSenders().find((s) => s.track && s.track.kind === 'video');
            if (sender) await sender.replaceTrack(nvt);
          }
          if (ovt) { localStream.removeTrack(ovt); ovt.stop(); }
          localStream.addTrack(nvt);
          ns.getAudioTracks().forEach((t) => t.stop());
          $('localVideo').srcObject = localStream;
          currentFacing = next;
          cfg.facing = next;
          try { localStorage.setItem(STORAGE_KEY, JSON.stringify(cfg)); } catch {}
          $('selectCamFacing').value = next;
          torchOn = false;
        }
      } catch {}
    } else if (cmd === 'play-siren') {
      try {
        const AC = window.AudioContext || window.webkitAudioContext;
        const c = new AC();
        const o = c.createOscillator();
        const g = c.createGain();
        o.type = 'sawtooth';
        g.gain.value = 0.85;
        o.connect(g);
        g.connect(c.destination);
        const now = c.currentTime;
        for (let i = 0; i < 8; i++) {
          o.frequency.setValueAtTime(880, now + i * 0.45);
          o.frequency.linearRampToValueAtTime(1520, now + i * 0.45 + 0.22);
        }
        o.start(now);
        o.stop(now + 3.6);
        o.onended = () => c.close();
      } catch {}
    }
  }

  function startMeter(stream) {
    stopMeter();
    const at = stream.getAudioTracks()[0];
    if (!at) return;
    try {
      const AC = window.AudioContext || window.webkitAudioContext;
      audioCtx = new AC();
      const src = audioCtx.createMediaStreamSource(new MediaStream([at]));
      const an = audioCtx.createAnalyser();
      an.fftSize = 512;
      src.connect(an);
      const arr = new Uint8Array(an.fftSize);
      // 轉送用的聲音：降到 16 kHz 單聲道，每 0.2 秒一包
      const sp = audioCtx.createScriptProcessor(4096, 1, 1);
      const step = audioCtx.sampleRate / 16000;
      let out = [];
      let pos = 0;
      sp.onaudioprocess = (ev) => {
        if (!pcmTap) { out = []; pos = 0; return; }
        const inp = ev.inputBuffer.getChannelData(0);
        for (; pos + step <= inp.length; pos += step) {
          let sum = 0;
          let n = 0;
          for (let i = Math.floor(pos); i < Math.floor(pos + step); i++) { sum += inp[i]; n++; }
          out.push(Math.max(-1, Math.min(1, n ? sum / n : 0)) * 32767);
        }
        pos -= inp.length;
        if (pos < 0) pos = 0;
        if (out.length >= 3200) {
          pcmTap(toB64(new Uint8Array(Int16Array.from(out).buffer)));
          out = [];
        }
      };
      src.connect(sp);
      sp.connect(audioCtx.destination);
      if (audioCtx.state === 'suspended') audioCtx.resume().catch(() => {});
      meterTimer = setInterval(() => {
        an.getByteTimeDomainData(arr);
        let sum = 0;
        for (let i = 0; i < arr.length; i++) {
          const v = (arr[i] - 128) / 128;
          sum += v * v;
        }
        const pct = Math.min(100, Math.round(Math.sqrt(sum / arr.length) * 280));
        currentDb = pct;
        $('localAudioMeter').style.width = pct + '%';
        $('localAudioDb').textContent = pct + '%';
        if (activePeer && activePeer.dc && activePeer.dc.readyState === 'open') {
          try { activePeer.dc.send(JSON.stringify({ type: 'telemetry', audioLevel: pct })); } catch {}
        }
      }, 300);
    } catch {}
  }

  function stopMeter() {
    if (meterTimer) clearInterval(meterTimer);
    meterTimer = null;
    if (audioCtx) { try { audioCtx.close(); } catch {} audioCtx = null; }
  }

  async function acquireWakeLock() {
    if ('wakeLock' in navigator) {
      try { wakeLock = await navigator.wakeLock.request('screen'); } catch {}
    }
    if (!keepAliveVid) {
      try {
        const cv = document.createElement('canvas');
        cv.width = 2; cv.height = 2;
        cv.getContext('2d').fillRect(0, 0, 2, 2);
        const v = document.createElement('video');
        v.setAttribute('playsinline', '');
        v.muted = true; v.loop = true;
        if (cv.captureStream) {
          v.srcObject = cv.captureStream(1);
          v.play().catch(() => {});
          keepAliveVid = v;
        }
      } catch {}
    }
  }

  function releaseWakeLock() {
    if (wakeLock) { try { wakeLock.release(); } catch {} wakeLock = null; }
    if (keepAliveVid) { try { keepAliveVid.pause(); keepAliveVid.srcObject = null; } catch {} keepAliveVid = null; }
  }

  let hiddenAt = 0;
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') { hiddenAt = Date.now(); return; }
    if (hiddenAt && Date.now() - hiddenAt > 5000) bus.reconnect();
    hiddenAt = 0;
    if (!sensorReady) return;
    acquireWakeLock();
    if (audioCtx && audioCtx.state !== 'running') audioCtx.resume().catch(() => {});
    if (!$('stealthMask').classList.contains('active')) $('localVideo').play().catch(() => {});
  });
  window.addEventListener('online', () => bus.reconnect());

  let driftTimer = null;
  function enterStealth() {
    cfg.dark = true;
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(cfg)); } catch {}
    $('stealthMask').classList.add('active');
    if (!relay) $('localVideo').pause();
    if (!activePeer && !relay) setStreamTracksActive(false, true);
    if (driftTimer) clearInterval(driftTimer);
    driftDot();
    driftTimer = setInterval(driftDot, 20000);
  }

  function exitStealth() {
    if (cfg.dark) {
      cfg.dark = false;
      try { localStorage.setItem(STORAGE_KEY, JSON.stringify(cfg)); } catch {}
    }
    $('stealthMask').classList.remove('active');
    if (driftTimer) clearInterval(driftTimer);
    if (sensorReady) {
      setStreamTracksActive(true, true);
      $('localVideo').play().catch(() => {});
    }
  }

  function driftDot() {
    const d = $('stealthDot');
    d.style.top = (12 + Math.floor(Math.random() * 72)) + '%';
    d.style.left = (8 + Math.floor(Math.random() * 45)) + '%';
  }

  (async () => {
    await initCfg();
    $('btnStartSensor').onclick = startSensor;
    $('btnStopSensor').onclick = stopSensor;
    $('btnStealthMode').onclick = enterStealth;

    // 待命中兩分鐘沒人碰螢幕，就自己進全黑待命：省電、不烙印，重新整理後也會自己變黑
    let lastTouch = Date.now();
    for (const ev of ['pointerdown', 'keydown']) document.addEventListener(ev, () => { lastTouch = Date.now(); }, { passive: true });
    setInterval(() => {
      if (sensorReady && !$('stealthMask').classList.contains('active') && Date.now() - lastTouch > 120000) enterStealth();
    }, 5000);

    let lastTap = 0;
    $('stealthMask').addEventListener('click', () => {
      const now = Date.now();
      if (now - lastTap < 450) exitStealth();
      lastTap = now;
    });

    if (cfg.room && cfg.channelKey) {
      await bus.connect(cfg.room, cfg.channelKey, '');
    }
    // 之前就在待命：重新整理後自己回去，不用等人按。失敗（例如權限沒按）每 30 秒再試
    if (cfg.standby && cfg.masterPubKey) {
      const dark = cfg.dark;
      while (cfg.standby && !sensorReady) {
        if (document.visibilityState === 'visible' && await startSensor()) {
          if (dark) enterStealth();
          break;
        }
        await new Promise((r) => setTimeout(r, 30000));
      }
    }
  })();
})();
