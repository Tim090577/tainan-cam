/* i17 單向安全主控台：物理上絕不呼叫相機/麥克風/定位/檔案 API，支援 Tailscale 直連與 AES-256 端對端加密雙通道簽章調用 */
(() => {
  'use strict';

  const STORAGE_KEY = 'tainan_i17_master_v2';
  const ICE_SERVERS = [
    { urls: 'stun:stun.cloudflare.com:3478' },
    { urls: 'stun:stun.l.google.com:19302' }
  ];

  const {
    b64UrlToBuf,
    randomCode,
    pubKeyFingerprint,
    getOrCreateMasterKeyPair,
    signMasterCommand,
    ChannelCrypto,
    EncryptedBus
  } = window.TainanZeroTrust;

  const masterNodeId = 'i17-' + randomCode(8);
  const $ = (id) => document.getElementById(id);

  let masterKeys = null;
  let masterFp = '';
  let autoPinFromHash = '';
  let cfg = {
    room: '',
    channelKey: '',
    hubUrl: ''
  };

  const sensors = new Map();
  let activeSession = null;
  let remoteNight = false;

  let p37VideoOn = false;
  let p37AudioOn = false;
  let p37Night = false;
  let p37AudioWs = null;
  let p37AudioCtx = null;
  let p37NextTime = 0;
  let p37VideoKeepTimer = null;
  let p37AudioKeepTimer = null;

  function isSameOriginHub() {
    const hub = (cfg.hubUrl || '').replace(/\/+$/, '');
    return Boolean(hub && location.origin === hub);
  }

  function loadCfg() {
    try {
      Object.assign(cfg, JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}'));
    } catch {}

    if (location.hash && location.hash.length > 1) {
      const hp = new URLSearchParams(location.hash.slice(1));
      if (hp.get('hub')) cfg.hubUrl = hp.get('hub');
      if (hp.get('pin')) {
        autoPinFromHash = hp.get('pin').trim();
        $('inputBindPin').value = autoPinFromHash;
      }
      history.replaceState(null, '', location.pathname + location.search);
    }

    if (!cfg.room) cfg.room = 'rm-' + randomCode(6);
    if (!cfg.channelKey) cfg.channelKey = randomCode(16);
    saveCfg();
    $('inputHubUrl').value = cfg.hubUrl;
    if (!cfg.hubUrl || autoPinFromHash) {
      $('securitySetupDetails').open = true;
    }
  }

  function saveCfg() {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(cfg));
  }

  const bus = new EncryptedBus(masterNodeId, onBusMessage, onBusStatus);
  bus.onReady = async () => {
    await pingSensors();
    if (autoPinFromHash) {
      const pinToUse = autoPinFromHash;
      autoPinFromHash = '';
      $('inputBindPin').value = pinToUse;
      await enrollP37();
    } else {
      await scanP37Devices();
    }
  };

  function onBusStatus({ hubConnected, hasHubUrl, mqttConnected }) {
    const ph = $('pillTailscaleHub');
    if (!hasHubUrl) {
      ph.textContent = 'P37 Hub: 未設定';
      ph.className = 'pill';
    } else if (hubConnected) {
      ph.textContent = '🟢 P37 Hub: 直連';
      ph.className = 'pill ok';
    } else {
      ph.textContent = '🟡 P37 Hub: 加密橋接';
      ph.className = 'pill ok';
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
    if (msg.type === 'sensor-status') {
      if (msg.boundFp !== masterFp) return;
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
    } else if (msg.type === 'p37-devices') {
      applyP37DevicesData(msg);
    } else if (msg.type === 'p37-video-frame') {
      if (p37VideoOn && msg.jpg) {
        const img = $('p37MjpegImg');
        img.src = 'data:image/jpeg;base64,' + msg.jpg;
        $('p37VideoBadge').textContent = '🟢 P37 加密串流中';
      }
    } else if (msg.type === 'p37-audio-chunk') {
      if (p37AudioOn && msg.pcm && p37AudioCtx) {
        const bin = atob(msg.pcm);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        playPcmInt16Buffer(bytes.buffer, msg.sr || 16000);
        $('p37AudioBadge').textContent = '🔊 P37 加密收音中';
      }
    } else if (msg.type === 'p37-error') {
      $('p37DeviceStatus').textContent = `⚠️ P37 回報：${msg.error || '硬體無回應'}`;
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
      sub.textContent = `公鑰鎖定 [${masterFp}] · 音量 ${s.audioLevel}%`;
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
    for (const sender of pc.getSenders()) {
      if (sender.track !== null) await sender.replaceTrack(null);
    }
    for (const tr of pc.getTransceivers()) {
      if (tr.direction === 'sendrecv' || tr.direction === 'sendonly') tr.direction = 'recvonly';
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
          if (r.type === 'candidate-pair' && (r.nominated || r.state === 'succeeded')) activeRemoteId = r.remoteCandidateId;
          if (r.type === 'inbound-rtp' && (r.kind === 'video' || !activeSession.wantVideo)) {
            inBytes += r.bytesReceived || 0;
            if (r.kind === 'video') fps = Math.round(r.framesPerSecond || 0);
          }
          if (r.type === 'outbound-rtp') outMediaBytes += r.bytesSent || 0;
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
    $('remoteVideo').srcObject = null;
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
    await bus.send('master-cmd', { targetSensorId: activeSession.sensorId, cmd, auth });
  }

  // ==================== P37 公鑰綁定（支援直連 + 跨網加密橋接自動容錯） ====================
  async function enrollP37OverEncryptedMqtt(pin, auth) {
    if (!window.mqtt) throw new Error('MQTT 元件未載入');
    const enc = new ChannelCrypto();
    await enc.init('enroll-p37', 'pin-' + pin);
    const topic = `tcam/zt2/${enc.topicHash}`;

    return new Promise((resolve, reject) => {
      const client = window.mqtt.connect('wss://broker.emqx.io:8084/mqtt', {
        servers: [
          { protocol: 'wss', host: 'broker.emqx.io', port: 8084, path: '/mqtt' },
          { protocol: 'wss', host: 'broker.hivemq.com', port: 8884, path: '/mqtt' }
        ],
        connectTimeout: 7000,
        reconnectPeriod: 0,
        clean: true,
        clientId: 'enr_' + randomCode(10)
      });

      const timer = setTimeout(() => {
        try { client.end(true); } catch {}
        reject(new Error('逾時：請確認綁定碼正確且 P37 開機連網中'));
      }, 8500);

      client.on('connect', () => {
        client.subscribe(topic, { qos: 0 }, async () => {
          const pkt = await enc.encrypt({
            type: 'p37-enroll',
            bindPin: pin,
            masterPubKey: masterKeys.pubSpkiB64Url,
            room: cfg.room,
            channelKey: cfg.channelKey,
            auth
          });
          client.publish(topic, pkt, { qos: 0 });
        });
      });

      client.on('message', async (_t, payload) => {
        const msg = await enc.decrypt(new TextDecoder().decode(payload));
        if (msg && msg.type === 'p37-enroll-ack' && msg.ok) {
          clearTimeout(timer);
          try { client.end(true); } catch {}
          resolve(msg);
        }
      });

      client.on('error', () => {});
    });
  }

  async function enrollP37() {
    const hub = $('inputHubUrl').value.trim().replace(/\/+$/, '');
    const pin = $('inputBindPin').value.trim();
    if (!pin) return alert('請輸入 P37 6 碼首次綁定碼');

    if (hub) cfg.hubUrl = hub;
    saveCfg();
    $('enrollStatus').textContent = '⏳ 正在透過端對端加密通道將此 i17 公鑰鎖定至 P37…';

    const auth = await signMasterCommand(masterKeys.privateKey, 'enroll', 'p37');

    // 1. 若同網域或直連可通，優先嘗試 HTTP 直連 (2.5 秒逾時後自動無縫改走加密 WSS 橋接！)
    if (hub) {
      try {
        const ac = new AbortController();
        const tid = setTimeout(() => ac.abort(), 2500);
        const res = await fetch(`${hub}/api/p37/enroll`, {
          method: 'POST',
          credentials: 'omit',
          referrerPolicy: 'no-referrer',
          headers: { 'Content-Type': 'application/json' },
          signal: ac.signal,
          body: JSON.stringify({
            bindPin: pin,
            masterPubKey: masterKeys.pubSpkiB64Url,
            room: cfg.room,
            channelKey: cfg.channelKey,
            auth
          })
        });
        clearTimeout(tid);
        const data = await res.json();
        if (res.ok) {
          $('enrollStatus').textContent = `✅ P37 已透過 Tailscale 直連永久鎖定此 i17 公鑰 [${masterFp}]！`;
          $('inputBindPin').value = '';
          await scanP37Devices();
          return;
        }
        if (res.status === 403 && data.error) {
          $('enrollStatus').textContent = `❌ ${data.error}`;
          return;
        }
      } catch {
        // Safari 跨域阻擋 .ts.net (Load failed) -> 自動進入下方 AES-256 加密 WSS 綁定！
      }
    }

    // 2. 跨網 AES-256-GCM 端對端加密綁定（不受 Safari Private Relay 或跨域內網限制影響）
    try {
      const ack = await enrollP37OverEncryptedMqtt(pin, auth);
      $('enrollStatus').textContent = `✅ P37 已透過 AES-256 加密通道永久鎖定此 i17 公鑰 [${masterFp}]！綁定碼已銷毀。`;
      $('inputBindPin').value = '';
      if (ack && (ack.video || ack.audio)) {
        applyP37DevicesData(ack);
      } else {
        await scanP37Devices();
      }
    } catch (err) {
      $('enrollStatus').textContent = `❌ 綁定失敗：${err.message || err}`;
    }
  }

  function applyP37DevicesData(data) {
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
    $('p37DeviceStatus').textContent = vc > 0
      ? `🟢 P37 已驗證此 i17 簽章 · 可調用視訊鏡頭 ${vc} 台、麥克風 ${ac} 組`
      : `🟢 P37 已驗證此 i17 簽章 · 已就緒麥克風 ${ac} 組（USB 視訊鏡頭目前未插上，可先點下方調用麥克風收音）`;
  }

  async function scanP37Devices() {
    if (!masterKeys) return;
    $('p37DeviceStatus').textContent = '正在以 i17 私鑰簽章查詢 P37 硬體…';

    // 同源時走 HTTP，跨源時同時發送 AES-256 加密簽章查詢（完全避開 Safari 跨域阻擋）
    const authEnc = await signMasterCommand(masterKeys.privateKey, 'devices', 'p37');
    await bus.send('p37-cmd', { act: 'devices', auth: authEnc });

    if (isSameOriginHub()) {
      try {
        const authHttp = await signMasterCommand(masterKeys.privateKey, 'devices', 'p37');
        const res = await fetch(`${cfg.hubUrl}/api/p37/devices?auth=${encodeURIComponent(authHttp)}`, {
          cache: 'no-store',
          credentials: 'omit',
          referrerPolicy: 'no-referrer'
        });
        if (res.ok) applyP37DevicesData(await res.json());
      } catch {}
    }
  }

  async function toggleP37Video() {
    if (p37VideoOn) return stopP37Video();

    const dev = $('selectP37Video').value;
    if (!dev) {
      await scanP37Devices();
      return alert('P37 目前尚未偵測到 USB 視訊鏡頭（若剛插上鏡頭，請等上方狀態顯示「可調用視訊鏡頭 1 台」後再點一次）。');
    }

    const img = $('p37MjpegImg');
    p37VideoOn = true;
    $('p37Placeholder').classList.add('hidden');
    img.classList.remove('hidden');
    $('p37VideoBadge').textContent = '🟡 簽章喚醒 P37 鏡頭中…';
    $('btnP37ToggleVideo').textContent = '⏹ 關閉 P37 攝像頭';
    $('btnP37ToggleVideo').className = 'btn btn-danger btn-sm';

    if (isSameOriginHub()) {
      const auth = await signMasterCommand(masterKeys.privateKey, 'video', 'p37');
      img.src = `${cfg.hubUrl}/api/p37/video.mjpeg?device=${encodeURIComponent(dev)}&auth=${encodeURIComponent(auth)}&t=${Date.now()}`;
      $('p37VideoBadge').textContent = '🟢 P37 鏡頭直連中';
    } else {
      const auth = await signMasterCommand(masterKeys.privateKey, 'video', 'p37');
      await bus.send('p37-cmd', { act: 'video', device: dev, auth });
      if (p37VideoKeepTimer) clearInterval(p37VideoKeepTimer);
      p37VideoKeepTimer = setInterval(async () => {
        if (!p37VideoOn) return;
        const ka = await signMasterCommand(masterKeys.privateKey, 'video-keepalive', 'p37');
        await bus.send('p37-cmd', { act: 'video-keepalive', device: dev, auth: ka });
      }, 10000);
    }
  }

  async function stopP37Video() {
    p37VideoOn = false;
    if (p37VideoKeepTimer) {
      clearInterval(p37VideoKeepTimer);
      p37VideoKeepTimer = null;
    }
    const img = $('p37MjpegImg');
    img.src = '';
    img.classList.add('hidden');
    if (!p37AudioOn) $('p37Placeholder').classList.remove('hidden');
    $('p37VideoBadge').textContent = '鏡頭已關閉';
    $('btnP37ToggleVideo').textContent = '🎥 調用 P37 攝像頭';
    $('btnP37ToggleVideo').className = 'btn btn-ok btn-sm';

    if (masterKeys) {
      const auth = await signMasterCommand(masterKeys.privateKey, 'stop-video', 'p37');
      await bus.send('p37-cmd', { act: 'stop-video', auth });
      if (isSameOriginHub()) {
        const auth2 = await signMasterCommand(masterKeys.privateKey, 'stop-video', 'p37');
        fetch(`${cfg.hubUrl}/api/p37/stop-video?auth=${encodeURIComponent(auth2)}`, {
          method: 'POST',
          credentials: 'omit',
          referrerPolicy: 'no-referrer'
        }).catch(() => {});
      }
    }
  }

  function playPcmInt16Buffer(arrayBuf, sampleRate = 16000) {
    if (!p37AudioCtx) return;
    const i16 = new Int16Array(arrayBuf);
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

    const ab = p37AudioCtx.createBuffer(1, f32.length, sampleRate);
    ab.getChannelData(0).set(f32);
    const src = p37AudioCtx.createBufferSource();
    src.buffer = ab;
    src.connect(p37AudioCtx.destination);
    const now = p37AudioCtx.currentTime;
    if (p37NextTime < now || p37NextTime > now + 0.8) p37NextTime = now + 0.08;
    src.start(p37NextTime);
    p37NextTime += ab.duration;
  }

  async function toggleP37Audio() {
    if (p37AudioOn) return stopP37Audio();
    const dev = $('selectP37Audio').value || '';

    const AC = window.AudioContext || window.webkitAudioContext;
    p37AudioCtx = new AC({ sampleRate: 16000 });
    await p37AudioCtx.resume();
    p37NextTime = 0;
    p37AudioOn = true;

    $('p37AudioBadge').textContent = '🟡 簽章喚醒 P37 麥克風…';
    $('btnP37ToggleAudio').textContent = '⏹ 關閉 P37 麥克風';
    $('btnP37ToggleAudio').className = 'btn btn-danger btn-sm';

    if (isSameOriginHub()) {
      const auth = await signMasterCommand(masterKeys.privateKey, 'audio', 'p37');
      const ws = new WebSocket(cfg.hubUrl.replace(/^http/, 'ws') + `/ws/p37-audio?device=${encodeURIComponent(dev)}&auth=${encodeURIComponent(auth)}`);
      ws.binaryType = 'arraybuffer';
      p37AudioWs = ws;
      ws.onopen = () => { $('p37AudioBadge').textContent = '🔊 P37 麥克風直連中'; };
      ws.onmessage = (ev) => {
        if (ev.data instanceof ArrayBuffer) playPcmInt16Buffer(ev.data, 16000);
      };
      ws.onclose = () => { if (p37AudioOn) stopP37Audio(); };
    } else {
      const auth = await signMasterCommand(masterKeys.privateKey, 'audio', 'p37');
      await bus.send('p37-cmd', { act: 'audio', device: dev, auth });
      if (p37AudioKeepTimer) clearInterval(p37AudioKeepTimer);
      p37AudioKeepTimer = setInterval(async () => {
        if (!p37AudioOn) return;
        const ka = await signMasterCommand(masterKeys.privateKey, 'audio-keepalive', 'p37');
        await bus.send('p37-cmd', { act: 'audio-keepalive', device: dev, auth: ka });
      }, 10000);
    }
  }

  async function stopP37Audio() {
    const wasOn = p37AudioOn;
    p37AudioOn = false;
    if (p37AudioKeepTimer) {
      clearInterval(p37AudioKeepTimer);
      p37AudioKeepTimer = null;
    }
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

    if (wasOn && masterKeys) {
      const auth = await signMasterCommand(masterKeys.privateKey, 'stop-audio', 'p37');
      await bus.send('p37-cmd', { act: 'stop-audio', auth });
    }
  }

  // ==================== 產生只含公鑰的 iPhone 13 被控端配對 QR Code ====================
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
    $('qrSvgWrap').innerHTML = qr.createSvgTag({ cellSize: 4, margin: 2 });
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
  })();
})();
