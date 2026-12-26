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
    hubUrl: '',
    name: 'iPhone 13 (家裡)'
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

  async function initCfg() {
    try {
      Object.assign(cfg, JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}'));
    } catch {}

    if (location.hash && location.hash.length > 1) {
      const hp = new URLSearchParams(location.hash.slice(1));
      if (hp.get('room')) cfg.room = hp.get('room');
      if (hp.get('ckey')) cfg.channelKey = hp.get('ckey');
      if (hp.get('mpub')) cfg.masterPubKey = hp.get('mpub');
      if (hp.get('hub')) cfg.hubUrl = hp.get('hub');
      history.replaceState(null, '', location.pathname + location.search);
      localStorage.setItem(STORAGE_KEY, JSON.stringify(cfg));
    }

    $('inputSensorName').value = cfg.name;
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

  function onBusStatus({ hubConnected, hasHubUrl, mqttConnected }) {
    const ph = $('pillTailscaleHub');
    ph.textContent = !hasHubUrl ? 'P37 Hub: 未設定' : hubConnected ? '🟢 P37 Hub: 直連' : '🟡 P37 Hub: 待機';
    ph.className = hubConnected ? 'pill ok' : hasHubUrl ? 'pill warn' : 'pill';

    const pc = $('pillCloudBackup');
    pc.textContent = mqttConnected ? '🟢 加密信令: 在線' : '🟡 加密信令: 連線中';
    pc.className = mqttConnected ? 'pill ok' : 'pill warn';
  }

  async function onBusMessage(msg) {
    if (!sensorReady || !cfg.masterPubKey) return;

    if (msg.type === 'master-discover') {
      const ok = await verifyMasterCommand(msg.auth, cfg.masterPubKey, 'discover', '*', replayGuard);
      if (ok) reportStatus();
    } else if (msg.type === 'master-summon' && msg.targetSensorId === sensorId) {
      const ok = await verifyMasterCommand(msg.auth, cfg.masterPubKey, 'summon', sensorId, replayGuard);
      if (!ok) return; // 簽章不符或重放攻擊，直接靜默丟棄
      await handleMasterSummon(msg);
    } else if (msg.type === 'webrtc-answer' && msg.targetSensorId === sensorId) {
      const ok = await verifyMasterCommand(msg.auth, cfg.masterPubKey, 'answer', sensorId, replayGuard);
      if (!ok || !activePeer || activePeer.sessionId !== msg.sessionId) return;
      await activePeer.pc.setRemoteDescription(new RTCSessionDescription(msg.sdp));
      while (activePeer.pendingIce.length) {
        const c = activePeer.pendingIce.shift();
        try { await activePeer.pc.addIceCandidate(new RTCIceCandidate(c)); } catch {}
      }
    } else if (msg.type === 'webrtc-ice' && msg.targetId === sensorId) {
      if (activePeer && activePeer.sessionId === msg.sessionId) {
        if (activePeer.pc.remoteDescription) {
          try { await activePeer.pc.addIceCandidate(new RTCIceCandidate(msg.candidate)); } catch {}
        } else {
          activePeer.pendingIce.push(msg.candidate);
        }
      }
    } else if (msg.type === 'master-hangup' && msg.targetSensorId === sensorId) {
      const ok = await verifyMasterCommand(msg.auth, cfg.masterPubKey, 'hangup', sensorId, replayGuard);
      if (ok) closeActivePeerAndSleepTracks();
    } else if (msg.type === 'master-cmd' && msg.targetSensorId === sensorId) {
      const ok = await verifyMasterCommand(msg.auth, cfg.masterPubKey, `cmd:${msg.cmd}`, sensorId, replayGuard);
      if (ok) await executeHardwareCmd(msg.cmd);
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

  async function startSensor() {
    if (!cfg.masterPubKey || !cfg.room || !cfg.channelKey) {
      return alert('尚未綁定主控 i17 公鑰！請先在 i17 主控台產生配對 QR Code，用這支 iPhone 13 掃描開啟。');
    }
    try {
      cfg.name = $('inputSensorName').value.trim() || 'iPhone 13 (家裡)';
      currentFacing = $('selectCamFacing').value || 'environment';
      localStorage.setItem(STORAGE_KEY, JSON.stringify(cfg));

      const stream = await acquireMedia(currentFacing);
      if (localStream) localStream.getTracks().forEach((t) => t.stop());
      localStream = stream;
      $('localVideo').srcObject = localStream;
      $('localPlaceholder').classList.add('hidden');

      // 平時未受 i17 調用前，停用視訊軌輸出節省電力（保留權限常駐，受調用瞬間秒開）
      setStreamTracksActive(true, true); // 先讓使用者確認構圖 1 秒，進入黑屏或待機時僅按需推流
      startMeter(localStream);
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
    } catch (e) {
      alert('啟動失敗：' + (e.message || e));
    }
  }

  function stopSensor() {
    sensorReady = false;
    if (statusTimer) clearInterval(statusTimer);
    bus.send('sensor-offline', { sensorId });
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
      try { activePeer.pc.close(); } catch {}
      activePeer = null;
    }
    // 若處於黑屏待命且無主控連線，關閉視訊軌編碼降溫省電
    if ($('stealthMask').classList.contains('active')) {
      setStreamTracksActive(false, true);
    }
    $('localStreamBadge').textContent = '目前推流: 休眠省電 (0 kbps)';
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
        if (st === 'failed' || st === 'closed') closeActivePeerAndSleepTracks();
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
      streaming: Boolean(activePeer)
    });
  }

  async function executeHardwareCmd(cmd) {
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

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && sensorReady) acquireWakeLock();
  });

  let driftTimer = null;
  function enterStealth() {
    $('stealthMask').classList.add('active');
    $('localVideo').pause();
    if (!activePeer) setStreamTracksActive(false, true);
    driftDot();
    driftTimer = setInterval(driftDot, 20000);
  }

  function exitStealth() {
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

    let lastTap = 0;
    $('stealthMask').addEventListener('click', () => {
      const now = Date.now();
      if (now - lastTap < 450) exitStealth();
      lastTap = now;
    });

    if (cfg.room && cfg.channelKey) {
      await bus.connect(cfg.room, cfg.channelKey, cfg.hubUrl);
    }
  })();
})();
