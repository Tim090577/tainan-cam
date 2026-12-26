/* i17 單向安全主控台：物理上絕不呼叫 getUserMedia / geolocation / 檔案讀取，所有對外請求均以不可匯出私鑰簽章並採 recvonly */
(() => {
  'use strict';

  const STORAGE_KEY = 'tainan_i17_master_v2';
  const ICE_SERVERS = [
    { urls: 'stun:stun.cloudflare.com:3478' },
    { urls: 'stun:stun.l.google.com:19302' }
  ];

  const {
    randomCode,
    pubKeyFingerprint,
    getOrCreateMasterKeyPair,
    signMasterCommand,
    EncryptedBus
  } = window.TainanZeroTrust;

  const masterNodeId = 'i17-' + randomCode(8);
  const $ = (id) => document.getElementById(id);

  let masterKeys = null; // { privateKey (non-extractable), pubSpkiB64Url }
  let masterFp = '';
  let cfg = {
    room: '',
    channelKey: '',
    hubUrl: ''
  };

  const sensors = new Map(); // sensorId -> { sensorId, name, masterFp, audioLevel, streaming, via, lastSeen }
  let activeSession = null; // { sessionId, sensorId, sensorName, pc, pendingIce, statsTimer, lastBytes, lastTs }
  let remoteNight = false;

  let p37VideoOn = false;
  let p37AudioOn = false;
  let p37Night = false;
  let p37AudioWs = null;
  let p37AudioCtx = null;
  let p37NextTime = 0;

  function loadCfg() {
    try {
      Object.assign(cfg, JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}'));
    } catch {}

    if (location.hash && location.hash.length > 1) {
      const hp = new URLSearchParams(location.hash.slice(1));
      if (hp.get('hub')) cfg.hubUrl = hp.get('hub');
      if (hp.get('pin')) $('inputBindPin').value = hp.get('pin');
      history.replaceState(null, '', location.pathname + location.search);
    }

    if (!cfg.room) cfg.room = 'rm-' + randomCode(6);
    if (!cfg.channelKey) cfg.channelKey = randomCode(16);
    saveCfg();
    $('inputHubUrl').value = cfg.hubUrl;
    if (!cfg.hubUrl) {
      $('securitySetupDetails').open = true;
    }
  }

  function saveCfg() {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(cfg));
  }

  const bus = new EncryptedBus(masterNodeId, onBusMessage, onBusStatus);
  bus.onReady = () => pingSensors();

  function onBusStatus({ hubConnected, hasHubUrl, mqttConnected }) {
    const ph = $('pillTailscaleHub');
    if (!hasHubUrl) {
      ph.textContent = 'P37 Hub: 未設定';
      ph.className = 'pill';
    } else if (hubConnected) {
      ph.textContent = '🟢 P37 Hub: 直連';
      ph.className = 'pill ok';
    } else {
      ph.textContent = '🟡 P37 Hub: 待機';
      ph.className = 'pill warn';
    }

    const pc = $('pillCloudBackup');
    pc.textContent = mqttConnected ? '🟢 加密信令: 在線' : '🟡 加密信令: 連線中';
    pc.className = mqttConnected ? 'pill ok' : 'pill warn';
  }

  async function pingSensors() {
    if (!masterKeys) return;
    const auth = await signMasterCommand(masterKeys.privateKey, 'discover', '*');
    await bus.send('master-discover', { auth });
  }

  async function onBusMessage(msg, via) {
    // 主控端只接受來自感測端的狀態回報與 WebRTC Offer/ICE，絕不執行任何反向指令
    if (msg.type === 'sensor-status') {
      if (msg.boundFp !== masterFp) return; // 只顯示已綁定這支 i17 公鑰的感測器
      sensors.set(msg.sensorId, {
        sensorId: String(msg.sensorId).slice(0, 32),
        name: String(msg.name || 'iPhone 13').slice(0, 40),
        audioLevel: Math.max(0, Math.min(100, Number(msg.audioLevel) || 0)),
        streaming: Boolean(msg.streaming),
        via,
        lastSeen: Date.now()
      });
      renderSensors();
    } else if (msg.type === 'sensor-offline') {
      sensors.delete(msg.sensorId);
      renderSensors();
    } else if (msg.type === 'webrtc-offer') {
      if (activeSession && msg.sessionId === activeSession.sessionId && msg.from === activeSession.sensorId) {
        await onSensorOffer(msg);
      }
    } else if (msg.type === 'webrtc-ice') {
      if (activeSession && msg.sessionId === activeSession.sessionId && msg.targetId === masterNodeId) {
        if (activeSession.pc.remoteDescription) {
          try { await activeSession.pc.addIceCandidate(new RTCIceCandidate(msg.candidate)); } catch {}
        } else {
          activeSession.pendingIce.push(msg.candidate);
        }
      }
    }
  }

  function renderSensors() {
    const box = $('sensorList');
    const now = Date.now();
    for (const [id, s] of sensors.entries()) {
      if (now - s.lastSeen > 18000) sensors.delete(id);
    }

    box.textContent = '';
    if (!sensors.size) {
      const hint = document.createElement('div');
      hint.className = 'hint';
      hint.textContent = '尚未偵測到已綁定此 i17 公鑰的 iPhone 13（請展開上方設定產生 QR Code 供 iPhone 13 掃描啟動）。';
      box.appendChild(hint);
      return;
    }

    for (const s of sensors.values()) {
      const row = document.createElement('div');
      row.className = 'cam-item';

      const meta = document.createElement('div');
      meta.className = 'cam-meta';

      const title = document.createElement('div');
      title.className = 'cam-name';
      title.textContent = `🟢 ${s.name}`;

      const sub = document.createElement('div');
      sub.className = 'cam-sub';
      sub.textContent = `公鑰鎖定 [${masterFp}] · 通道: ${s.via === 'tailscale-hub' ? 'Tailscale' : '加密備援'} · 音量 ${s.audioLevel}%`;

      meta.appendChild(title);
      meta.appendChild(sub);

      const actions = document.createElement('div');
      actions.style.display = 'flex';
      actions.style.gap = '6px';
      actions.style.flexWrap = 'wrap';

      const btnFull = document.createElement('button');
      btnFull.type = 'button';
      btnFull.className = 'btn btn-ok btn-sm';
      btnFull.textContent = '🎥 調用影音';
      btnFull.onclick = () => summonSensor(s.sensorId, s.name, true, true);

      const btnMicOnly = document.createElement('button');
      btnMicOnly.type = 'button';
      btnMicOnly.className = 'btn btn-primary btn-sm';
      btnMicOnly.textContent = '🎙️ 僅麥克風';
      btnMicOnly.onclick = () => summonSensor(s.sensorId, s.name, false, true);

      actions.appendChild(btnFull);
      actions.appendChild(btnMicOnly);
      row.appendChild(meta);
      row.appendChild(actions);
      box.appendChild(row);
    }
  }

  setInterval(renderSensors, 5000);

  // ==================== 單向只收不發 (recvonly) WebRTC 調用 iPhone 13 ====================
  async function summonSensor(sensorId, sensorName, wantVideo, wantAudio) {
    await hangupSensor(false);

    const sessionId = 's-' + randomCode(12);
    const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });

    // 嚴格鎖死單向只收不發 (recvonly)：i17 絕不掛載任何本機音軌或視訊軌
    pc.addTransceiver('video', { direction: 'recvonly' });
    pc.addTransceiver('audio', { direction: 'recvonly' });

    activeSession = {
      sessionId,
      sensorId,
      sensorName,
      wantVideo,
      pc,
      dc: null,
      pendingIce: [],
      statsTimer: null,
      lastBytes: 0,
      lastTs: 0
    };

    $('webrtcConnBadge').textContent = `正在簽章調用 ${sensorName}…`;
    $('webrtcPlaceholder').textContent = '正在驗證 i17 私鑰簽章並建立單向 Tailscale 通道…';
    $('btnRemoteDisconnect').classList.remove('hidden');

    pc.ontrack = (ev) => {
      const stream = ev.streams && ev.streams[0] ? ev.streams[0] : new MediaStream([ev.track]);
      const rv = $('remoteVideo');
      if (rv.srcObject !== stream) rv.srcObject = stream;
      if (wantVideo) {
        $('webrtcPlaceholder').classList.add('hidden');
      } else {
        $('webrtcPlaceholder').classList.remove('hidden');
        $('webrtcPlaceholder').textContent = `🎙️ 純麥克風收音調用中（${sensorName} 不傳送畫面）`;
      }
      rv.muted = false;
      rv.play().then(() => {
        $('btnUnmuteRemote').classList.add('hidden');
      }).catch(() => {
        rv.muted = true;
        rv.play().catch(() => {});
        $('btnUnmuteRemote').classList.remove('hidden');
      });
    };

    pc.ondatachannel = (ev) => {
      activeSession.dc = ev.channel;
      ev.channel.onmessage = (m) => {
        try {
          const d = JSON.parse(m.data);
          if (d && d.type === 'telemetry') {
            const lv = Math.max(0, Math.min(100, Number(d.audioLevel) || 0));
            $('remoteAudioMeter').style.width = lv + '%';
            $('remoteAudioDb').textContent = lv + '%';
          }
        } catch {}
      };
    };

    pc.onicecandidate = (ev) => {
      if (ev.candidate) {
        bus.send('webrtc-ice', {
          sessionId,
          targetId: sensorId,
          candidate: ev.candidate.toJSON()
        });
      }
    };

    pc.onconnectionstatechange = () => {
      const st = pc.connectionState;
      if (st === 'connected') {
        $('webrtcConnBadge').textContent = `🟢 單向接收中 · ${sensorName}`;
        startWebrtcStats();
      } else if (st === 'failed' || st === 'disconnected') {
        $('webrtcConnBadge').textContent = '🔴 串流中斷';
      }
    };

    const auth = await signMasterCommand(masterKeys.privateKey, 'summon', sensorId);
    await bus.send('master-summon', {
      targetSensorId: sensorId,
      sessionId,
      wantVideo,
      wantAudio,
      auth
    });
  }

  async function onSensorOffer(msg) {
    if (!activeSession || activeSession.sessionId !== msg.sessionId) return;
    const { pc, pendingIce, sensorId, sessionId } = activeSession;

    await pc.setRemoteDescription(new RTCSessionDescription(msg.sdp));

    // 二次強制確保所有 transceiver 均不含外發 track (零資料外流保證)
    for (const sender of pc.getSenders()) {
      if (sender.track !== null) {
        await sender.replaceTrack(null);
      }
    }
    for (const tr of pc.getTransceivers()) {
      if (tr.direction === 'sendrecv' || tr.direction === 'sendonly') {
        tr.direction = 'recvonly';
      }
    }

    while (pendingIce.length) {
      const c = pendingIce.shift();
      try { await pc.addIceCandidate(new RTCIceCandidate(c)); } catch {}
    }

    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    const auth = await signMasterCommand(masterKeys.privateKey, 'answer', sensorId);
    await bus.send('webrtc-answer', {
      sessionId,
      targetSensorId: sensorId,
      sdp: pc.localDescription,
      auth
    });
  }

  function startWebrtcStats() {
    if (!activeSession) return;
    if (activeSession.statsTimer) clearInterval(activeSession.statsTimer);
    activeSession.statsTimer = setInterval(async () => {
      if (!activeSession) return;
      try {
        const stats = await activeSession.pc.getStats();
        let remoteIp = '';
        let activeRemoteId = null;
        let inBytes = 0;
        let outMediaBytes = 0;
        let fps = 0;

        stats.forEach((r) => {
          if (r.type === 'candidate-pair' && (r.nominated || r.state === 'succeeded')) {
            activeRemoteId = r.remoteCandidateId;
          }
          if (r.type === 'inbound-rtp' && (r.kind === 'video' || !activeSession.wantVideo)) {
            inBytes += r.bytesReceived || 0;
            if (r.kind === 'video') fps = Math.round(r.framesPerSecond || 0);
          }
          if (r.type === 'outbound-rtp') {
            outMediaBytes += r.bytesSent || 0;
          }
        });

        if (activeRemoteId && stats.has(activeRemoteId)) {
          const rc = stats.get(activeRemoteId);
          remoteIp = rc.address || rc.ip || '';
        }

        const route = /^100\./.test(remoteIp)
          ? `Tailscale 直連 (${remoteIp})`
          : /^(192\.168\.|10\.)/.test(remoteIp)
          ? `區網直連 (${remoteIp})`
          : 'P2P 單向直連';

        const now = Date.now();
        let kbps = 0;
        if (activeSession.lastTs && inBytes > activeSession.lastBytes) {
          kbps = Math.round(((inBytes - activeSession.lastBytes) * 8) / (now - activeSession.lastTs));
        }
        activeSession.lastBytes = inBytes;
        activeSession.lastTs = now;

        $('webrtcConnBadge').textContent = `🟢 ${route}`;
        $('webrtcStatsBadge').textContent = `${fps ? fps + 'fps · ' : ''}${kbps}kbps · i17外發媒體: ${outMediaBytes}B`;
      } catch {}
    }, 2000);
  }

  async function hangupSensor(notifyRemote = true) {
    if (activeSession) {
      const { sensorId, sessionId, statsTimer, pc } = activeSession;
      if (statsTimer) clearInterval(statsTimer);
      try { pc.close(); } catch {}
      activeSession = null;
      if (notifyRemote && masterKeys) {
        const auth = await signMasterCommand(masterKeys.privateKey, 'hangup', sensorId);
        await bus.send('master-hangup', { targetSensorId: sensorId, sessionId, auth });
      }
    }
    const rv = $('remoteVideo');
    rv.srcObject = null;
    $('webrtcPlaceholder').classList.remove('hidden');
    $('webrtcPlaceholder').textContent = '已停止調用（iPhone 13 回到零推流省電待命）';
    $('webrtcConnBadge').textContent = '待機（未調用）';
    $('webrtcStatsBadge').textContent = 'i17 上傳流量: 0 B (recvonly)';
    $('btnRemoteDisconnect').classList.add('hidden');
    $('btnUnmuteRemote').classList.add('hidden');
  }

  async function sendSignedSensorCmd(cmd) {
    if (!activeSession) return alert('請先點選調用 iPhone 13');
    const auth = await signMasterCommand(masterKeys.privateKey, `cmd:${cmd}`, activeSession.sensorId);
    await bus.send('master-cmd', {
      targetSensorId: activeSession.sensorId,
      cmd,
      auth
    });
  }

  // ==================== P37 公鑰綁定與簽章單向調用 ====================
  async function enrollP37() {
    const hub = $('inputHubUrl').value.trim().replace(/\/+$/, '');
    const pin = $('inputBindPin').value.trim();
    if (!hub) return alert('請輸入 P37 Tailscale HTTPS 網址');
    if (!pin) return alert('請輸入 P37 6 碼首次綁定碼');

    cfg.hubUrl = hub;
    saveCfg();
    await bus.connect(cfg.room, cfg.channelKey, cfg.hubUrl);

    try {
      const auth = await signMasterCommand(masterKeys.privateKey, 'enroll', 'p37');
      const res = await fetch(`${hub}/api/p37/enroll`, {
        method: 'POST',
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          bindPin: pin,
          masterPubKey: masterKeys.pubSpkiB64Url,
          auth
        })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      $('enrollStatus').textContent = `✅ P37 已永久鎖定此 i17 公鑰 [${masterFp}]！綁定碼已自動銷毀，其他裝置皆無法調用 P37。`;
      $('inputBindPin').value = '';
      await scanP37Devices();
    } catch (err) {
      $('enrollStatus').textContent = `❌ 綁定失敗：${err.message || err}`;
    }
  }

  async function scanP37Devices() {
    const statusEl = $('p37DeviceStatus');
    const hub = (cfg.hubUrl || '').replace(/\/+$/, '');
    if (!hub || !masterKeys) {
      statusEl.textContent = '請先展開上方設定填入 P37 Tailscale 網址並完成綁定。';
      return;
    }

    statusEl.textContent = '正在以 i17 私鑰簽章查詢 P37 硬體…';
    try {
      const auth = await signMasterCommand(masterKeys.privateKey, 'devices', 'p37');
      const res = await fetch(`${hub}/api/p37/devices?auth=${encodeURIComponent(auth)}`, {
        cache: 'no-store',
        credentials: 'omit',
        referrerPolicy: 'no-referrer'
      });
      const data = await res.json();
      if (res.status === 403) {
        statusEl.textContent = data.enrolled === false
          ? '🔒 P37 尚未綁定主控公鑰：請展開上方設定輸入 6 碼首次綁定碼完成鎖定。'
          : '⛔ P37 拒絕存取（非已綁定的主控私鑰）。';
        return;
      }
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

      const vSel = $('selectP37Video');
      const aSel = $('selectP37Audio');
      vSel.textContent = '';
      aSel.textContent = '';

      if (data.video && data.video.length) {
        for (const d of data.video) {
          const o = document.createElement('option');
          o.value = d.id;
          o.textContent = d.name;
          vSel.appendChild(o);
        }
      } else {
        const o = document.createElement('option');
        o.value = '';
        o.textContent = '（未偵測到 USB 視訊鏡頭）';
        vSel.appendChild(o);
      }

      if (data.audio && data.audio.length) {
        for (const d of data.audio) {
          const o = document.createElement('option');
          o.value = d.id;
          o.textContent = d.name;
          aSel.appendChild(o);
        }
      } else {
        const o = document.createElement('option');
        o.value = '';
        o.textContent = '（未偵測到麥克風）';
        aSel.appendChild(o);
      }

      const vc = (data.video || []).length;
      const ac = (data.audio || []).length;
      statusEl.textContent = vc > 0
        ? `🟢 P37 已驗證此 i17 簽章 · 可調用視訊鏡頭 ${vc} 台、麥克風 ${ac} 組`
        : `🟢 P37 已驗證此 i17 簽章 · 已就緒麥克風 ${ac} 組（USB 視訊鏡頭目前未插上，可先調用麥克風；插上後點掃描即可開鏡）`;
    } catch {
      statusEl.textContent = `🔴 無法連上 P37 (${hub})：請確認 i17 的 Tailscale 已開啟。`;
    }
  }

  async function toggleP37Video() {
    const hub = (cfg.hubUrl || '').replace(/\/+$/, '');
    if (!hub) return alert('請先設定 P37 Tailscale 網址');
    if (p37VideoOn) return stopP37Video();

    let dev = $('selectP37Video').value;
    if (!dev) {
      await scanP37Devices();
      dev = $('selectP37Video').value;
      if (!dev) return alert('P37 目前未偵測到 USB 視訊鏡頭，請插好鏡頭後點「簽章掃描 P37 硬體」。');
    }

    const auth = await signMasterCommand(masterKeys.privateKey, 'video', 'p37');
    const img = $('p37MjpegImg');
    p37VideoOn = true;
    $('p37Placeholder').classList.add('hidden');
    img.classList.remove('hidden');
    $('p37VideoBadge').textContent = '🟢 P37 鏡頭調用中';
    $('btnP37ToggleVideo').textContent = '⏹ 關閉 P37 攝像頭';
    $('btnP37ToggleVideo').className = 'btn btn-danger btn-sm';
    img.src = `${hub}/api/p37/video.mjpeg?device=${encodeURIComponent(dev)}&auth=${encodeURIComponent(auth)}&t=${Date.now()}`;
  }

  async function stopP37Video() {
    p37VideoOn = false;
    const img = $('p37MjpegImg');
    img.src = '';
    img.classList.add('hidden');
    if (!p37AudioOn) $('p37Placeholder').classList.remove('hidden');
    $('p37VideoBadge').textContent = '鏡頭已關閉';
    $('btnP37ToggleVideo').textContent = '🎥 調用 P37 攝像頭';
    $('btnP37ToggleVideo').className = 'btn btn-ok btn-sm';

    const hub = (cfg.hubUrl || '').replace(/\/+$/, '');
    if (hub && masterKeys) {
      const auth = await signMasterCommand(masterKeys.privateKey, 'stop-video', 'p37');
      fetch(`${hub}/api/p37/stop-video?auth=${encodeURIComponent(auth)}`, {
        method: 'POST',
        credentials: 'omit',
        referrerPolicy: 'no-referrer'
      }).catch(() => {});
    }
  }

  async function toggleP37Audio() {
    const hub = (cfg.hubUrl || '').replace(/\/+$/, '');
    if (!hub) return alert('請先設定 P37 Tailscale 網址');
    if (p37AudioOn) return stopP37Audio();

    let dev = $('selectP37Audio').value;
    if (!dev) {
      await scanP37Devices();
      dev = $('selectP37Audio').value;
      if (!dev) return alert('P37 未偵測到麥克風');
    }

    const auth = await signMasterCommand(masterKeys.privateKey, 'audio', 'p37');
    const AC = window.AudioContext || window.webkitAudioContext;
    p37AudioCtx = new AC({ sampleRate: 16000 });
    await p37AudioCtx.resume();
    p37NextTime = 0;

    const wsUrl = hub.replace(/^http/, 'ws') + `/ws/p37-audio?device=${encodeURIComponent(dev)}&auth=${encodeURIComponent(auth)}`;
    const ws = new WebSocket(wsUrl);
    ws.binaryType = 'arraybuffer';
    p37AudioWs = ws;
    p37AudioOn = true;
    $('p37AudioBadge').textContent = '🟡 簽章驗證收音中…';
    $('btnP37ToggleAudio').textContent = '⏹ 關閉 P37 麥克風';
    $('btnP37ToggleAudio').className = 'btn btn-danger btn-sm';

    ws.onopen = () => {
      $('p37AudioBadge').textContent = '🔊 P37 麥克風單向接收中';
    };
    ws.onmessage = (ev) => {
      if (!(ev.data instanceof ArrayBuffer) || !p37AudioCtx) return;
      const i16 = new Int16Array(ev.data);
      if (!i16.length) return;
      const f32 = new Float32Array(i16.length);
      let sum = 0;
      for (let i = 0; i < i16.length; i++) {
        const s = i16[i] / 32768;
        f32[i] = s;
        sum += s * s;
      }
      const pct = Math.min(100, Math.round(Math.sqrt(sum / i16.length) * 320));
      $('p37AudioMeter').style.width = pct + '%';
      $('p37AudioDb').textContent = pct + '%';

      const ab = p37AudioCtx.createBuffer(1, f32.length, 16000);
      ab.getChannelData(0).set(f32);
      const src = p37AudioCtx.createBufferSource();
      src.buffer = ab;
      src.connect(p37AudioCtx.destination);
      const now = p37AudioCtx.currentTime;
      if (p37NextTime < now || p37NextTime > now + 0.6) p37NextTime = now + 0.08;
      src.start(p37NextTime);
      p37NextTime += ab.duration;
    };
    ws.onclose = () => {
      if (p37AudioOn) stopP37Audio();
    };
  }

  function stopP37Audio() {
    p37AudioOn = false;
    if (p37AudioWs) {
      try { p37AudioWs.close(); } catch {}
      p37AudioWs = null;
    }
    if (p37AudioCtx) {
      try { p37AudioCtx.close(); } catch {}
      p37AudioCtx = null;
    }
    $('p37AudioMeter').style.width = '0%';
    $('p37AudioDb').textContent = '--';
    $('p37AudioBadge').textContent = '麥克風已關閉';
    $('btnP37ToggleAudio').textContent = '🎙️ 調用 P37 麥克風';
    $('btnP37ToggleAudio').className = 'btn btn-primary btn-sm';
    if (!p37VideoOn) $('p37Placeholder').classList.remove('hidden');
  }

  // ==================== 產生只含公鑰的 iPhone 13 被控端配對連結 / 離線 QR Code ====================
  function buildSensorPairUrl() {
    cfg.hubUrl = $('inputHubUrl').value.trim().replace(/\/+$/, '');
    saveCfg();
    const baseDir = location.origin + location.pathname.replace(/\/[^/]*$/, '/');
    const hash = new URLSearchParams({
      room: cfg.room,
      ckey: cfg.channelKey,
      mpub: masterKeys.pubSpkiB64Url,
      ...(cfg.hubUrl ? { hub: cfg.hubUrl } : {})
    }).toString();
    return `${baseDir}sensor.html#${hash}`;
  }

  function showSensorQr() {
    const url = buildSensorPairUrl();
    if (!window.qrcode) {
      prompt('請在 iPhone 13 開啟此配對連結：', url);
      return;
    }
    const qr = window.qrcode(0, 'M');
    qr.addData(url);
    qr.make();
    const wrap = $('qrSvgWrap');
    // qrcode.createSvgTag 僅輸出純幾何 <svg><path/></svg>，無外部輸入字串
    wrap.innerHTML = qr.createSvgTag({ cellSize: 4, margin: 2 });
    $('qrBox').classList.remove('hidden');
  }

  // ==================== 初始化 ====================
  (async () => {
    loadCfg();
    masterKeys = await getOrCreateMasterKeyPair();
    masterFp = await pubKeyFingerprint(masterKeys.pubSpkiB64Url);
    $('masterKeyBadge').textContent = `主控私鑰鎖定本機 · 公鑰指紋 [${masterFp}]`;

    $('btnEnrollP37').onclick = enrollP37;
    $('btnShowQr').onclick = showSensorQr;
    $('btnCopySensorLink').onclick = async () => {
      const url = buildSensorPairUrl();
      try {
        await navigator.clipboard.writeText(url);
        $('enrollStatus').textContent = '✅ 已複製只含公鑰的 iPhone 13 被控端連結！';
      } catch {
        prompt('請複製被控端連結：', url);
      }
    };

    $('btnPingSensors').onclick = pingSensors;
    $('btnUnmuteRemote').onclick = () => {
      const rv = $('remoteVideo');
      rv.muted = false;
      rv.play().catch(() => {});
      $('btnUnmuteRemote').classList.add('hidden');
    };
    $('btnRemoteNight').onclick = () => {
      remoteNight = !remoteNight;
      $('webrtcStage').classList.toggle('night-boost', remoteNight);
      $('btnRemoteNight').textContent = `🌙 夜視增亮: ${remoteNight ? '開' : '關'}`;
    };
    $('btnRemoteTorch').onclick = () => sendSignedSensorCmd('toggle-torch');
    $('btnRemoteFlip').onclick = () => sendSignedSensorCmd('switch-camera');
    $('btnRemoteMute').onclick = () => {
      const rv = $('remoteVideo');
      rv.muted = !rv.muted;
      $('btnRemoteMute').textContent = rv.muted ? '🔇 已靜音' : '🔊 收音中';
    };
    $('btnRemoteFullscreen').onclick = () => {
      const el = $('webrtcStage');
      if (el.requestFullscreen) el.requestFullscreen().catch(() => {});
      else if ($('remoteVideo').webkitEnterFullscreen) $('remoteVideo').webkitEnterFullscreen();
    };
    $('btnRemoteSiren').onclick = () => {
      if (confirm('確定要觸發家裡 iPhone 13 發出警報音嗎？')) sendSignedSensorCmd('play-siren');
    };
    $('btnRemoteDisconnect').onclick = () => hangupSensor(true);

    $('btnP37Scan').onclick = scanP37Devices;
    $('btnP37ToggleVideo').onclick = toggleP37Video;
    $('btnP37ToggleAudio').onclick = toggleP37Audio;
    $('btnP37Night').onclick = () => {
      p37Night = !p37Night;
      $('p37Stage').classList.toggle('night-boost', p37Night);
      $('btnP37Night').textContent = `🌙 夜視增亮: ${p37Night ? '開' : '關'}`;
    };
    $('btnP37Fullscreen').onclick = () => {
      const el = $('p37Stage');
      if (el.requestFullscreen) el.requestFullscreen().catch(() => {});
    };
    $('btnP37StopAll').onclick = () => {
      stopP37Video();
      stopP37Audio();
    };

    await bus.connect(cfg.room, cfg.channelKey, cfg.hubUrl);
    if (cfg.hubUrl) scanP37Devices();
  })();
})();
