(() => {
  'use strict';

  const STORAGE_KEY = 'tainan_cam_cfg_v1';
  const MQTT_BROKERS = [
    'wss://broker.emqx.io:8084/mqtt',
    'wss://broker.hivemq.com:8884/mqtt'
  ];
  const ICE_SERVERS = [
    { urls: 'stun:stun.cloudflare.com:3478' },
    { urls: 'stun:stun.l.google.com:19302' }
  ];

  const clientId = 'node-' + Math.random().toString(36).slice(2, 10);
  const $ = (id) => document.getElementById(id);

  // ==================== 工具函式 ====================
  function randomCode(len = 8) {
    const chars = 'abcdefghjkmnpqrstuvwxyz23456789';
    const arr = new Uint8Array(len);
    crypto.getRandomValues(arr);
    return Array.from(arr, (b) => chars[b % chars.length]).join('');
  }

  function bufToB64(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function b64ToBuf(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }

  function isPrivateOrTailnetOrigin() {
    const h = location.hostname;
    return (
      h.endsWith('.ts.net') ||
      h === 'localhost' ||
      h === '127.0.0.1' ||
      /^100\.\d+\.\d+\.\d+$/.test(h) ||
      /^192\.168\.\d+\.\d+$/.test(h)
    );
  }

  // ==================== WebCrypto AES-256-GCM 端對端加密 ====================
  class CryptoBox {
    constructor() {
      this.aesKey = null;
      this.topicHash = null;
    }

    async init(room, secret) {
      const enc = new TextEncoder();
      const topicSeed = enc.encode(`tainan-cam-topic-v1:${room}:${secret}`);
      const hashBuf = await crypto.subtle.digest('SHA-256', topicSeed);
      const hashHex = Array.from(new Uint8Array(hashBuf))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
      this.topicHash = hashHex.slice(0, 28);

      const keyMaterial = await crypto.subtle.importKey(
        'raw',
        enc.encode(secret || 'default-key'),
        'PBKDF2',
        false,
        ['deriveKey']
      );
      this.aesKey = await crypto.subtle.deriveKey(
        {
          name: 'PBKDF2',
          salt: enc.encode(`tainan-cam-salt-v1:${room}`),
          iterations: 25000,
          hash: 'SHA-256'
        },
        keyMaterial,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      );
    }

    async encrypt(obj) {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const data = new TextEncoder().encode(JSON.stringify(obj));
      const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, this.aesKey, data);
      return JSON.stringify({ t: this.topicHash.slice(0, 10), iv: bufToB64(iv), ct: bufToB64(ct) });
    }

    async decrypt(rawStr) {
      try {
        const pkt = JSON.parse(rawStr);
        if (!pkt || !pkt.iv || !pkt.ct) return null;
        if (pkt.t && pkt.t !== this.topicHash.slice(0, 10)) return null;
        const pt = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: new Uint8Array(b64ToBuf(pkt.iv)) },
          this.aesKey,
          b64ToBuf(pkt.ct)
        );
        return JSON.parse(new TextDecoder().decode(pt));
      } catch {
        return null;
      }
    }
  }

  // ==================== 雙通道加密信令匯流排 (Tailscale Hub + MQTT 備援) ====================
  class SignalingBus {
    constructor(onMessage, onStatus) {
      this.crypto = new CryptoBox();
      this.onMessage = onMessage;
      this.onStatus = onStatus;
      this.hubWs = null;
      this.hubTimer = null;
      this.mqttClient = null;
      this.seenIds = new Set();
      this.hubConnected = false;
      this.mqttConnected = false;
      this.closed = false;
      this.hubUrl = '';
    }

    async connect(room, secret, hubUrl) {
      this.disconnect();
      this.closed = false;
      this.hubUrl = (hubUrl || '').replace(/\/+$/, '');
      await this.crypto.init(room, secret);
      if (this.hubUrl) {
        this._connectHub();
      } else {
        this._emitStatus();
      }
      this._connectMqtt();
    }

    disconnect() {
      this.closed = true;
      if (this.hubTimer) clearTimeout(this.hubTimer);
      if (this.hubWs) {
        try { this.hubWs.close(); } catch {}
        this.hubWs = null;
      }
      if (this.mqttClient) {
        try { this.mqttClient.end(true); } catch {}
        this.mqttClient = null;
      }
      this.hubConnected = false;
      this.mqttConnected = false;
      this._emitStatus();
    }

    _emitStatus() {
      this.onStatus({
        hubConnected: this.hubConnected,
        hasHubUrl: Boolean(this.hubUrl),
        mqttConnected: this.mqttConnected
      });
    }

    _connectHub() {
      if (this.closed || !this.hubUrl) return;
      const wsUrl = this.hubUrl.replace(/^http/, 'ws') + '/ws';
      try {
        const ws = new WebSocket(wsUrl);
        this.hubWs = ws;
        ws.onopen = () => {
          this.hubConnected = true;
          this._emitStatus();
          this._onChannelReady();
        };
        ws.onmessage = async (ev) => {
          if (typeof ev.data === 'string') {
            await this._handleIncoming(ev.data, 'tailscale-hub');
          }
        };
        ws.onclose = () => {
          this.hubConnected = false;
          this._emitStatus();
          if (!this.closed) {
            this.hubTimer = setTimeout(() => this._connectHub(), 3500);
          }
        };
        ws.onerror = () => {};
      } catch {
        this.hubConnected = false;
        this._emitStatus();
      }
    }

    _connectMqtt() {
      if (this.closed || !window.mqtt) return;
      const topic = `tcam/v1/${this.crypto.topicHash}`;
      try {
        const client = window.mqtt.connect(MQTT_BROKERS[0], {
          servers: [
            { protocol: 'wss', host: 'broker.emqx.io', port: 8084, path: '/mqtt' },
            { protocol: 'wss', host: 'broker.hivemq.com', port: 8884, path: '/mqtt' }
          ],
          reconnectPeriod: 3500,
          connectTimeout: 8000,
          clean: true,
          clientId: 'tcam_' + Math.random().toString(36).slice(2, 11)
        });
        this.mqttClient = client;
        client.on('connect', () => {
          this.mqttConnected = true;
          this._emitStatus();
          client.subscribe(topic, { qos: 0 }, () => {
            this._onChannelReady();
          });
        });
        client.on('reconnect', () => {
          this.mqttConnected = false;
          this._emitStatus();
        });
        client.on('close', () => {
          this.mqttConnected = false;
          this._emitStatus();
        });
        client.on('message', async (_t, payload) => {
          const text = new TextDecoder().decode(payload);
          await this._handleIncoming(text, 'cloud-e2ee');
        });
      } catch {
        this.mqttConnected = false;
        this._emitStatus();
      }
    }

    _onChannelReady() {
      if (this.onReady) this.onReady();
    }

    async send(type, body = {}) {
      if (!this.crypto.aesKey) return;
      const envelope = {
        id: Math.random().toString(36).slice(2, 12) + Date.now().toString(36),
        from: clientId,
        ts: Date.now(),
        type,
        ...body
      };
      const encrypted = await this.crypto.encrypt(envelope);

      if (this.hubWs && this.hubWs.readyState === WebSocket.OPEN) {
        try { this.hubWs.send(encrypted); } catch {}
      }
      if (this.mqttClient && this.mqttConnected) {
        const topic = `tcam/v1/${this.crypto.topicHash}`;
        try { this.mqttClient.publish(topic, encrypted, { qos: 0 }); } catch {}
      }
    }

    async _handleIncoming(raw, via) {
      const msg = await this.crypto.decrypt(raw);
      if (!msg || !msg.id || msg.from === clientId) return;
      if (Math.abs(Date.now() - (msg.ts || 0)) > 120000) return;
      if (this.seenIds.has(msg.id)) return;
      this.seenIds.add(msg.id);
      if (this.seenIds.size > 600) {
        const first = this.seenIds.values().next().value;
        this.seenIds.delete(first);
      }
      this.onMessage(msg, via);
    }
  }

  // ==================== 應用程式狀態 ====================
  let cfg = {
    room: '',
    secret: '',
    hubUrl: '',
    camName: 'iPhone 13 (家裡)',
    role: 'viewer'
  };

  // 攝影機端狀態
  let localStream = null;
  let camActive = false;
  let currentFacing = 'environment';
  let torchEnabled = false;
  let camAnnounceTimer = null;
  let wakeLockSentinel = null;
  let keepAliveVideo = null;
  let localAudioCtx = null;
  let localAnalyserTimer = null;
  let currentLocalDb = 0;
  const cameraPeers = new Map(); // sessionId -> { pc, dc, viewerId, pendingIce }

  // 監看端 WebRTC 狀態
  const onlineCameras = new Map(); // cameraId -> info
  let activeViewerSession = null; // { sessionId, cameraId, pc, dc, pendingIce, statsTimer, lastBytes, lastTs }
  let remoteNightBoost = false;

  // P37 監看狀態
  let p37VideoActive = false;
  let p37AudioActive = false;
  let p37NightBoost = false;
  let p37AudioWs = null;
  let p37AudioCtx = null;
  let p37NextPlayTime = 0;

  // ==================== 設定載入與自動配對 ====================
  async function initConfig() {
    try {
      const saved = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}');
      Object.assign(cfg, saved);
    } catch {}

    // 若直接從 P37 Tailscale 網址開啟，向本機 /api/p37/bootstrap 取得自動配對參數
    if (isPrivateOrTailnetOrigin()) {
      if (!cfg.hubUrl) cfg.hubUrl = location.origin;
      try {
        const res = await fetch('/api/p37/bootstrap', { cache: 'no-store' });
        if (res.ok) {
          const boot = await res.json();
          if (!cfg.room && boot.room) cfg.room = boot.room;
          if (!cfg.secret && boot.secret) cfg.secret = boot.secret;
          if (boot.hubUrl) cfg.hubUrl = boot.hubUrl;
        }
      } catch {}
    }

    // 讀取網址 #hash 一鍵配對參數（不會傳送到伺服器）
    if (location.hash && location.hash.length > 1) {
      const params = new URLSearchParams(location.hash.slice(1));
      if (params.get('room')) cfg.room = params.get('room');
      if (params.get('key')) cfg.secret = params.get('key');
      if (params.get('hub')) cfg.hubUrl = params.get('hub');
      if (params.get('role')) cfg.role = params.get('role');
      history.replaceState(null, '', location.pathname + location.search);
    }

    const q = new URLSearchParams(location.search);
    if (q.get('role')) cfg.role = q.get('role');

    if (!cfg.room) cfg.room = 'home-' + randomCode(5);
    if (!cfg.secret) cfg.secret = randomCode(12);

    saveConfig();
    $('inputRoom').value = cfg.room;
    $('inputSecret').value = cfg.secret;
    $('inputHubUrl').value = cfg.hubUrl;
    $('inputCamName').value = cfg.camName;
    switchRole(cfg.role === 'camera' ? 'camera' : 'viewer');
  }

  function saveConfig() {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(cfg));
  }

  // ==================== 信令事件處理 ====================
  const bus = new SignalingBus(handleSignalMessage, updateSignalPills);
  bus.onReady = () => {
    if (camActive) broadcastCameraPresence();
    if (cfg.role === 'viewer') bus.send('viewer-discover');
  };

  function updateSignalPills({ hubConnected, hasHubUrl, mqttConnected }) {
    const pHub = $('pillTailscaleHub');
    if (!hasHubUrl) {
      pHub.textContent = 'P37 Hub: 未設定';
      pHub.className = 'pill';
    } else if (hubConnected) {
      pHub.textContent = '🟢 P37 Hub: 已直連';
      pHub.className = 'pill ok';
    } else {
      pHub.textContent = '🟡 P37 Hub: 待機/重連';
      pHub.className = 'pill warn';
    }

    const pCloud = $('pillCloudBackup');
    if (mqttConnected) {
      pCloud.textContent = '🟢 加密備援: 在線';
      pCloud.className = 'pill ok';
    } else {
      pCloud.textContent = '🟡 加密備援: 連線中';
      pCloud.className = 'pill warn';
    }
  }

  async function handleSignalMessage(msg, via) {
    switch (msg.type) {
      case 'viewer-discover':
        if (camActive) broadcastCameraPresence();
        break;

      case 'camera-announce':
        onlineCameras.set(msg.cameraId, {
          cameraId: msg.cameraId,
          cameraName: msg.cameraName || '遠端攝影機',
          facing: msg.facing,
          audioLevel: msg.audioLevel || 0,
          via,
          lastSeen: Date.now()
        });
        renderCameraList();
        break;

      case 'camera-offline':
        onlineCameras.delete(msg.cameraId);
        renderCameraList();
        break;

      case 'viewer-request-offer':
        if (camActive && msg.targetCameraId === clientId) {
          await handleViewerRequestOffer(msg);
        }
        break;

      case 'webrtc-offer':
        if (activeViewerSession && msg.sessionId === activeViewerSession.sessionId) {
          await handleCameraOffer(msg);
        }
        break;

      case 'webrtc-answer':
        if (camActive && cameraPeers.has(msg.sessionId)) {
          await handleViewerAnswer(msg);
        }
        break;

      case 'webrtc-ice':
        if (msg.targetId === clientId) {
          await handleRemoteIce(msg);
        }
        break;

      case 'remote-cmd':
        if (camActive && msg.targetCameraId === clientId) {
          await executeCameraCommand(msg.cmd);
        }
        break;
    }
  }

  // ==================== 角色切換 ====================
  function switchRole(role) {
    cfg.role = role;
    saveConfig();
    const isViewer = role === 'viewer';
    $('tabViewer').classList.toggle('active', isViewer);
    $('tabCamera').classList.toggle('active', !isViewer);
    $('panelViewer').classList.toggle('hidden', !isViewer);
    $('panelCamera').classList.toggle('hidden', isViewer);
    if (isViewer) {
      bus.send('viewer-discover');
      scanP37Devices();
    }
  }

  // ==================== 攝影機端 (iPhone 13) 邏輯 ====================
  async function acquireCameraStream(facing) {
    const constraintsList = [
      {
        video: {
          facingMode: { ideal: facing },
          width: { ideal: 1280 },
          height: { ideal: 720 },
          frameRate: { ideal: 24 }
        },
        audio: {
          echoCancellation: false,
          noiseSuppression: false,
          autoGainControl: true
        }
      },
      { video: { facingMode: facing }, audio: true },
      { video: true, audio: true },
      { video: true, audio: false }
    ];

    let lastErr = null;
    for (const c of constraintsList) {
      try {
        return await navigator.mediaDevices.getUserMedia(c);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error('無法取得鏡頭與麥克風權限');
  }

  async function startCameraMode() {
    try {
      cfg.camName = $('inputCamName').value.trim() || 'iPhone 13 (家裡)';
      currentFacing = $('selectCamFacing').value || 'environment';
      saveConfig();

      $('localCamBadge').textContent = '正在啟動鏡頭…';
      const stream = await acquireCameraStream(currentFacing);
      if (localStream) {
        localStream.getTracks().forEach((t) => t.stop());
      }
      localStream = stream;
      $('localVideo').srcObject = localStream;
      $('localPlaceholder').classList.add('hidden');
      camActive = true;

      startLocalAudioMeter(localStream);
      await enableWakeLock();

      $('camStatePill').textContent = '🟢 待命廣播中';
      $('camStatePill').className = 'pill ok';
      $('localCamBadge').textContent = `待命中 · ${cfg.camName}`;
      $('btnStartCamera').classList.add('hidden');
      $('btnStopCamera').classList.remove('hidden');
      $('btnStealthMode').disabled = false;
      $('btnLocalFlip').disabled = false;
      $('btnLocalTorch').disabled = false;

      broadcastCameraPresence();
      if (camAnnounceTimer) clearInterval(camAnnounceTimer);
      camAnnounceTimer = setInterval(broadcastCameraPresence, 4000);
    } catch (err) {
      alert('啟動攝影機失敗：' + (err.message || err) + '\n請確認已用 HTTPS 開啟並允許相機權限。');
      $('localCamBadge').textContent = '啟動失敗';
    }
  }

  function stopCameraMode() {
    camActive = false;
    if (camAnnounceTimer) clearInterval(camAnnounceTimer);
    bus.send('camera-offline', { cameraId: clientId });

    for (const peer of cameraPeers.values()) {
      try { peer.pc.close(); } catch {}
    }
    cameraPeers.clear();
    updateLocalViewerCount();

    if (localStream) {
      localStream.getTracks().forEach((t) => t.stop());
      localStream = null;
    }
    $('localVideo').srcObject = null;
    $('localPlaceholder').classList.remove('hidden');
    stopLocalAudioMeter();
    disableWakeLock();
    exitStealthMode();

    $('camStatePill').textContent = '未啟動';
    $('camStatePill').className = 'pill';
    $('localCamBadge').textContent = '已停止';
    $('btnStartCamera').classList.remove('hidden');
    $('btnStopCamera').classList.add('hidden');
    $('btnStealthMode').disabled = true;
    $('btnLocalFlip').disabled = true;
    $('btnLocalTorch').disabled = true;
  }

  function broadcastCameraPresence() {
    if (!camActive) return;
    bus.send('camera-announce', {
      cameraId: clientId,
      cameraName: cfg.camName,
      facing: currentFacing,
      audioLevel: currentLocalDb
    });
  }

  function startLocalAudioMeter(stream) {
    stopLocalAudioMeter();
    const audioTracks = stream.getAudioTracks();
    if (!audioTracks.length) return;
    try {
      const AC = window.AudioContext || window.webkitAudioContext;
      localAudioCtx = new AC();
      const src = localAudioCtx.createMediaStreamSource(new MediaStream([audioTracks[0]]));
      const analyser = localAudioCtx.createAnalyser();
      analyser.fftSize = 512;
      src.connect(analyser);
      const buf = new Uint8Array(analyser.fftSize);

      localAnalyserTimer = setInterval(() => {
        analyser.getByteTimeDomainData(buf);
        let sum = 0;
        for (let i = 0; i < buf.length; i++) {
          const v = (buf[i] - 128) / 128;
          sum += v * v;
        }
        const rms = Math.sqrt(sum / buf.length);
        const pct = Math.min(100, Math.round(rms * 280));
        currentLocalDb = pct;
        $('localAudioMeter').style.width = pct + '%';
        $('localAudioDb').textContent = pct + '%';

        // 同步傳給所有連線中的監看端 DataChannel
        const pkt = JSON.stringify({ type: 'telemetry', audioLevel: pct, torch: torchEnabled });
        for (const peer of cameraPeers.values()) {
          if (peer.dc && peer.dc.readyState === 'open') {
            try { peer.dc.send(pkt); } catch {}
          }
        }
      }, 250);
    } catch {}
  }

  function stopLocalAudioMeter() {
    if (localAnalyserTimer) clearInterval(localAnalyserTimer);
    localAnalyserTimer = null;
    if (localAudioCtx) {
      try { localAudioCtx.close(); } catch {}
      localAudioCtx = null;
    }
  }

  async function handleViewerRequestOffer(msg) {
    const { sessionId, from: viewerId } = msg;
    if (cameraPeers.has(sessionId)) {
      try { cameraPeers.get(sessionId).pc.close(); } catch {}
      cameraPeers.delete(sessionId);
    }

    const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
    const dc = pc.createDataChannel('ctrl');
    const entry = { pc, dc, viewerId, pendingIce: [] };
    cameraPeers.set(sessionId, entry);
    updateLocalViewerCount();

    if (localStream) {
      localStream.getTracks().forEach((track) => pc.addTrack(track, localStream));
    }

    dc.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data);
        if (data.cmd) executeCameraCommand(data.cmd);
      } catch {}
    };

    pc.onicecandidate = (ev) => {
      if (ev.candidate) {
        bus.send('webrtc-ice', {
          sessionId,
          targetId: viewerId,
          candidate: ev.candidate.toJSON()
        });
      }
    };

    pc.onconnectionstatechange = () => {
      if (['failed', 'closed', 'disconnected'].includes(pc.connectionState)) {
        if (pc.connectionState === 'failed' || pc.connectionState === 'closed') {
          cameraPeers.delete(sessionId);
        }
        updateLocalViewerCount();
      } else {
        updateLocalViewerCount();
      }
    };

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await bus.send('webrtc-offer', {
      sessionId,
      cameraId: clientId,
      targetViewerId: viewerId,
      sdp: pc.localDescription
    });
  }

  async function handleViewerAnswer(msg) {
    const entry = cameraPeers.get(msg.sessionId);
    if (!entry) return;
    await entry.pc.setRemoteDescription(new RTCSessionDescription(msg.sdp));
    while (entry.pendingIce.length) {
      const c = entry.pendingIce.shift();
      try { await entry.pc.addIceCandidate(new RTCIceCandidate(c)); } catch {}
    }
  }

  function updateLocalViewerCount() {
    let active = 0;
    for (const p of cameraPeers.values()) {
      if (['connected', 'connecting'].includes(p.pc.connectionState)) active++;
    }
    $('localViewersBadge').textContent = `觀看人數: ${active}`;
  }

  async function executeCameraCommand(cmd) {
    if (!localStream) return;
    if (cmd === 'toggle-torch') {
      const vt = localStream.getVideoTracks()[0];
      if (!vt) return;
      torchEnabled = !torchEnabled;
      try {
        await vt.applyConstraints({ advanced: [{ torch: torchEnabled }] });
      } catch {
        torchEnabled = false;
      }
    } else if (cmd === 'switch-camera') {
      await flipLocalCamera();
    } else if (cmd === 'play-siren') {
      playLocalSiren();
    }
  }

  async function flipLocalCamera() {
    if (!camActive) return;
    const nextFacing = currentFacing === 'environment' ? 'user' : 'environment';
    try {
      const newStream = await acquireCameraStream(nextFacing);
      const newVideoTrack = newStream.getVideoTracks()[0];
      const oldVideoTrack = localStream ? localStream.getVideoTracks()[0] : null;
      if (newVideoTrack) {
        for (const peer of cameraPeers.values()) {
          const sender = peer.pc.getSenders().find((s) => s.track && s.track.kind === 'video');
          if (sender) await sender.replaceTrack(newVideoTrack);
        }
        if (oldVideoTrack) {
          localStream.removeTrack(oldVideoTrack);
          oldVideoTrack.stop();
        }
        localStream.addTrack(newVideoTrack);
        newStream.getAudioTracks().forEach((t) => t.stop());
        $('localVideo').srcObject = localStream;
        currentFacing = nextFacing;
        $('selectCamFacing').value = currentFacing;
        torchEnabled = false;
      }
    } catch {}
  }

  function playLocalSiren() {
    try {
      const AC = window.AudioContext || window.webkitAudioContext;
      const ctx = new AC();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sawtooth';
      gain.gain.value = 0.85;
      osc.connect(gain);
      gain.connect(ctx.destination);
      const now = ctx.currentTime;
      for (let i = 0; i < 8; i++) {
        osc.frequency.setValueAtTime(880, now + i * 0.45);
        osc.frequency.linearRampToValueAtTime(1520, now + i * 0.45 + 0.22);
      }
      osc.start(now);
      osc.stop(now + 3.6);
      osc.onended = () => ctx.close();
    } catch {}
  }

  // 防休眠與 OLED 黑屏模式
  async function enableWakeLock() {
    if ('wakeLock' in navigator) {
      try {
        wakeLockSentinel = await navigator.wakeLock.request('screen');
      } catch {}
    }
    if (!keepAliveVideo) {
      try {
        const canvas = document.createElement('canvas');
        canvas.width = 2;
        canvas.height = 2;
        const ctx2d = canvas.getContext('2d');
        ctx2d.fillStyle = '#000';
        ctx2d.fillRect(0, 0, 2, 2);
        const v = document.createElement('video');
        v.setAttribute('playsinline', '');
        v.muted = true;
        v.loop = true;
        if (canvas.captureStream) {
          v.srcObject = canvas.captureStream(1);
          v.play().catch(() => {});
          keepAliveVideo = v;
        }
      } catch {}
    }
  }

  function disableWakeLock() {
    if (wakeLockSentinel) {
      try { wakeLockSentinel.release(); } catch {}
      wakeLockSentinel = null;
    }
    if (keepAliveVideo) {
      try { keepAliveVideo.pause(); keepAliveVideo.srcObject = null; } catch {}
      keepAliveVideo = null;
    }
  }

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && camActive) {
      enableWakeLock();
    }
  });

  let stealthDriftTimer = null;
  function enterStealthMode() {
    $('stealthMask').classList.add('active');
    $('localVideo').pause(); // 暫停本機預覽渲染降溫，不影響 MediaStream 推流
    moveStealthDot();
    stealthDriftTimer = setInterval(moveStealthDot, 20000);
  }

  function exitStealthMode() {
    $('stealthMask').classList.remove('active');
    if (stealthDriftTimer) clearInterval(stealthDriftTimer);
    if (camActive && $('localVideo').srcObject) {
      $('localVideo').play().catch(() => {});
    }
  }

  function moveStealthDot() {
    const dot = $('stealthDot');
    const top = 12 + Math.floor(Math.random() * 72);
    const left = 8 + Math.floor(Math.random() * 48);
    dot.style.top = top + '%';
    dot.style.left = left + '%';
  }

  // ==================== 台南監看端 (i17) WebRTC 邏輯 ====================
  function renderCameraList() {
    const box = $('cameraList');
    const now = Date.now();
    const valid = [];
    for (const [id, cam] of onlineCameras.entries()) {
      if (now - cam.lastSeen > 15000) {
        onlineCameras.delete(id);
      } else {
        valid.push(cam);
      }
    }

    if (!valid.length) {
      box.innerHTML = '<div class="hint">尚未收到攝影機端廣播（請確認家裡的 iPhone 13 已點「啟動攝影機待命」且房號密碼一致）。</div>';
      return;
    }

    box.innerHTML = '';
    for (const cam of valid) {
      const isConnected = activeViewerSession && activeViewerSession.cameraId === cam.cameraId;
      const item = document.createElement('div');
      item.className = 'cam-item';
      const viaLabel = cam.via === 'tailscale-hub' ? 'Tailscale Hub' : '加密信令';
      item.innerHTML = `
        <div class="cam-meta">
          <div class="cam-name">🟢 ${escapeHtml(cam.cameraName)}</div>
          <div class="cam-sub">信令: ${viaLabel} · 現場音量 ${cam.audioLevel}%</div>
        </div>
      `;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = isConnected ? 'btn btn-ok btn-sm' : 'btn btn-primary btn-sm';
      btn.textContent = isConnected ? '🔄 重新連線' : '▶ 連線觀看';
      btn.onclick = () => connectToCamera(cam.cameraId, cam.cameraName);
      item.appendChild(btn);
      box.appendChild(item);
    }
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
  }

  setInterval(() => {
    if (cfg.role === 'viewer') renderCameraList();
  }, 5000);

  async function connectToCamera(cameraId, cameraName) {
    disconnectViewerWebrtc();
    const sessionId = 'sess-' + randomCode(10);
    const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });

    activeViewerSession = {
      sessionId,
      cameraId,
      cameraName,
      pc,
      dc: null,
      pendingIce: [],
      statsTimer: null,
      lastBytes: 0,
      lastTs: 0
    };

    $('webrtcConnBadge').textContent = `正在連線 ${cameraName}…`;
    $('webrtcPlaceholder').textContent = '正在透過 Tailscale 交換 P2P 通道…';
    $('btnRemoteDisconnect').classList.remove('hidden');

    pc.ontrack = (ev) => {
      const stream = ev.streams && ev.streams[0] ? ev.streams[0] : new MediaStream([ev.track]);
      const rv = $('remoteVideo');
      if (rv.srcObject !== stream) {
        rv.srcObject = stream;
      }
      $('webrtcPlaceholder').classList.add('hidden');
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
      activeViewerSession.dc = ev.channel;
      ev.channel.onmessage = (m) => {
        try {
          const d = JSON.parse(m.data);
          if (d.type === 'telemetry') {
            $('remoteAudioMeter').style.width = (d.audioLevel || 0) + '%';
            $('remoteAudioDb').textContent = (d.audioLevel || 0) + '%';
          }
        } catch {}
      };
    };

    pc.onicecandidate = (ev) => {
      if (ev.candidate) {
        bus.send('webrtc-ice', {
          sessionId,
          targetId: cameraId,
          candidate: ev.candidate.toJSON()
        });
      }
    };

    pc.onconnectionstatechange = () => {
      const st = pc.connectionState;
      if (st === 'connected') {
        $('webrtcConnBadge').textContent = `🟢 已連線 · ${cameraName}`;
        startWebrtcStatsLoop();
      } else if (st === 'connecting') {
        $('webrtcConnBadge').textContent = '🟡 建立 P2P 直連中…';
      } else if (st === 'failed' || st === 'disconnected') {
        $('webrtcConnBadge').textContent = '🔴 連線中斷（點上方重新連線）';
      }
    };

    await bus.send('viewer-request-offer', {
      targetCameraId: cameraId,
      sessionId
    });
  }

  async function handleCameraOffer(msg) {
    if (!activeViewerSession || activeViewerSession.sessionId !== msg.sessionId) return;
    const { pc, pendingIce, cameraId, sessionId } = activeViewerSession;
    await pc.setRemoteDescription(new RTCSessionDescription(msg.sdp));
    while (pendingIce.length) {
      const c = pendingIce.shift();
      try { await pc.addIceCandidate(new RTCIceCandidate(c)); } catch {}
    }
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    await bus.send('webrtc-answer', {
      sessionId,
      targetCameraId: cameraId,
      sdp: pc.localDescription
    });
  }

  async function handleRemoteIce(msg) {
    if (activeViewerSession && msg.sessionId === activeViewerSession.sessionId) {
      if (activeViewerSession.pc.remoteDescription) {
        try { await activeViewerSession.pc.addIceCandidate(new RTCIceCandidate(msg.candidate)); } catch {}
      } else {
        activeViewerSession.pendingIce.push(msg.candidate);
      }
    } else if (cameraPeers.has(msg.sessionId)) {
      const entry = cameraPeers.get(msg.sessionId);
      if (entry.pc.remoteDescription) {
        try { await entry.pc.addIceCandidate(new RTCIceCandidate(msg.candidate)); } catch {}
      } else {
        entry.pendingIce.push(msg.candidate);
      }
    }
  }

  function startWebrtcStatsLoop() {
    if (!activeViewerSession) return;
    if (activeViewerSession.statsTimer) clearInterval(activeViewerSession.statsTimer);
    activeViewerSession.statsTimer = setInterval(async () => {
      if (!activeViewerSession) return;
      try {
        const stats = await activeViewerSession.pc.getStats();
        let remoteIp = '';
        let remoteType = '';
        let bytes = 0;
        let fps = 0;

        let activeRemoteCandidateId = null;
        stats.forEach((r) => {
          if (r.type === 'candidate-pair' && (r.nominated || r.state === 'succeeded')) {
            activeRemoteCandidateId = r.remoteCandidateId;
          }
          if (r.type === 'inbound-rtp' && r.kind === 'video') {
            bytes = r.bytesReceived || 0;
            fps = Math.round(r.framesPerSecond || 0);
          }
        });

        if (activeRemoteCandidateId && stats.has(activeRemoteCandidateId)) {
          const rc = stats.get(activeRemoteCandidateId);
          remoteIp = rc.address || rc.ip || '';
          remoteType = rc.candidateType || '';
        }

        let routeLabel = 'P2P 直連';
        if (/^100\./.test(remoteIp)) {
          routeLabel = `Tailscale 直連 (${remoteIp})`;
        } else if (/^(192\.168\.|10\.|172\.)/.test(remoteIp)) {
          routeLabel = `區網直連 (${remoteIp})`;
        } else if (remoteIp) {
          routeLabel = `P2P (${remoteType || 'UDP'})`;
        }

        const now = Date.now();
        let kbps = 0;
        if (activeViewerSession.lastTs && bytes > activeViewerSession.lastBytes) {
          kbps = Math.round(((bytes - activeViewerSession.lastBytes) * 8) / (now - activeViewerSession.lastTs));
        }
        activeViewerSession.lastBytes = bytes;
        activeViewerSession.lastTs = now;

        const rv = $('remoteVideo');
        const res = rv.videoWidth ? `${rv.videoWidth}x${rv.videoHeight}` : '';
        $('webrtcConnBadge').textContent = `🟢 ${routeLabel}`;
        $('webrtcStatsBadge').textContent = [res, fps ? `${fps}fps` : '', kbps ? `${kbps}kbps` : ''].filter(Boolean).join(' · ') || '串流中';
      } catch {}
    }, 2000);
  }

  function disconnectViewerWebrtc() {
    if (activeViewerSession) {
      if (activeViewerSession.statsTimer) clearInterval(activeViewerSession.statsTimer);
      try { activeViewerSession.pc.close(); } catch {}
      activeViewerSession = null;
    }
    const rv = $('remoteVideo');
    rv.srcObject = null;
    $('webrtcPlaceholder').classList.remove('hidden');
    $('webrtcPlaceholder').textContent = '在上方點選在線的 iPhone 13 即可透過 Tailscale 建立 P2P 影音直連';
    $('webrtcConnBadge').textContent = '尚未連線';
    $('webrtcStatsBadge').textContent = '--';
    $('btnRemoteDisconnect').classList.add('hidden');
    $('btnUnmuteRemote').classList.add('hidden');
  }

  function sendRemoteCameraCmd(cmd) {
    if (!activeViewerSession) {
      alert('請先連線到一台攝影機');
      return;
    }
    if (activeViewerSession.dc && activeViewerSession.dc.readyState === 'open') {
      activeViewerSession.dc.send(JSON.stringify({ cmd }));
    } else {
      bus.send('remote-cmd', { targetCameraId: activeViewerSession.cameraId, cmd });
    }
  }

  // ==================== P37 Windows 遠端開鏡與收音邏輯 ====================
  async function scanP37Devices() {
    const statusEl = $('p37DeviceStatus');
    const hub = (cfg.hubUrl || '').replace(/\/+$/, '');
    if (!hub) {
      statusEl.textContent = '⚠️ 尚未設定 P37 Tailscale HTTPS 網址（請展開上方「配對房號与 P37 網址」設定，或直接從 P37 的 Tailscale 網址開啟本頁）。';
      return;
    }

    statusEl.textContent = '正在連線 P37 掃描攝像頭與麥克風…';
    try {
      const res = await fetch(`${hub}/api/p37/devices`, { cache: 'no-store' });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();

      const vSel = $('selectP37Video');
      const aSel = $('selectP37Audio');
      vSel.innerHTML = '';
      aSel.innerHTML = '';

      if (data.video && data.video.length) {
        for (const d of data.video) {
          const opt = document.createElement('option');
          opt.value = d.id;
          opt.textContent = d.name;
          vSel.appendChild(opt);
        }
      } else {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = '（目前未偵測到 USB 視訊鏡頭）';
        vSel.appendChild(opt);
      }

      if (data.audio && data.audio.length) {
        for (const d of data.audio) {
          const opt = document.createElement('option');
          opt.value = d.id;
          opt.textContent = d.name;
          aSel.appendChild(opt);
        }
      } else {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = '（未偵測到麥克風）';
        aSel.appendChild(opt);
      }

      const vCount = (data.video || []).length;
      const aCount = (data.audio || []).length;
      if (vCount > 0) {
        statusEl.textContent = `🟢 P37 在線（${data.hostname || 'P37'}）· 已就緒：視訊鏡頭 ${vCount} 台、麥克風 ${aCount} 組`;
      } else {
        statusEl.textContent = `🟢 P37 在線（${data.hostname || 'P37'}）· 目前未插上 USB 視訊鏡頭（已偵測到麥克風 ${aCount} 組，可先單獨遠端收音；插上 USB 鏡頭後點「掃描 P37 硬體」即可開鏡）`;
      }
    } catch (err) {
      statusEl.textContent = `🔴 無法連上 P37 (${hub})：請確認你手機 i17 的 Tailscale 已開啟，且 P37 電腦開機中。`;
    }
  }

  async function toggleP37Video() {
    const hub = (cfg.hubUrl || '').replace(/\/+$/, '');
    if (!hub) return alert('請先確認 P37 Tailscale 網址');

    if (p37VideoActive) {
      stopP37Video();
      return;
    }

    let dev = $('selectP37Video').value;
    if (!dev) {
      await scanP37Devices();
      dev = $('selectP37Video').value;
      if (!dev) {
        alert('P37 目前尚未偵測到 USB 視訊鏡頭！\n請確認 P37 的 USB 攝像頭已插好，再點「🔄 掃描 P37 硬體」即可遠端開啟。');
        return;
      }
    }

    const img = $('p37MjpegImg');
    p37VideoActive = true;
    $('p37Placeholder').classList.add('hidden');
    img.classList.remove('hidden');
    $('p37VideoBadge').textContent = '🟢 P37 鏡頭開啟串流中';
    $('btnP37ToggleVideo').textContent = '⏹ 關閉 P37 攝像頭';
    $('btnP37ToggleVideo').className = 'btn btn-danger btn-sm';
    img.onerror = () => {
      if (p37VideoActive) {
        $('p37VideoBadge').textContent = '⚠️ 鏡頭串流中斷或無畫面';
      }
    };
    img.src = `${hub}/api/p37/video.mjpeg?device=${encodeURIComponent(dev)}&t=${Date.now()}`;
  }

  function stopP37Video() {
    p37VideoActive = false;
    const img = $('p37MjpegImg');
    img.src = '';
    img.classList.add('hidden');
    if (!p37AudioActive) $('p37Placeholder').classList.remove('hidden');
    $('p37VideoBadge').textContent = '鏡頭已關閉（不佔用燈號）';
    $('btnP37ToggleVideo').textContent = '🎥 遠端開啟 P37 攝像頭';
    $('btnP37ToggleVideo').className = 'btn btn-ok btn-sm';

    const hub = (cfg.hubUrl || '').replace(/\/+$/, '');
    if (hub) {
      fetch(`${hub}/api/p37/stop-video`, { method: 'POST' }).catch(() => {});
    }
  }

  async function toggleP37Audio() {
    const hub = (cfg.hubUrl || '').replace(/\/+$/, '');
    if (!hub) return alert('請先確認 P37 Tailscale 網址');

    if (p37AudioActive) {
      stopP37Audio();
      return;
    }

    let dev = $('selectP37Audio').value;
    if (!dev) {
      await scanP37Devices();
      dev = $('selectP37Audio').value;
      if (!dev) {
        alert('P37 未偵測到麥克風裝置');
        return;
      }
    }

    const AC = window.AudioContext || window.webkitAudioContext;
    p37AudioCtx = new AC({ sampleRate: 16000 });
    await p37AudioCtx.resume();
    p37NextPlayTime = 0;

    const wsUrl = hub.replace(/^http/, 'ws') + `/ws/p37-audio?device=${encodeURIComponent(dev)}`;
    const ws = new WebSocket(wsUrl);
    ws.binaryType = 'arraybuffer';
    p37AudioWs = ws;
    p37AudioActive = true;

    $('p37AudioBadge').textContent = '🟡 P37 收音連線中…';
    $('btnP37ToggleAudio').textContent = '⏹ 關閉 P37 收音';
    $('btnP37ToggleAudio').className = 'btn btn-danger btn-sm';

    ws.onopen = () => {
      $('p37AudioBadge').textContent = '🔊 P37 即時收音中';
    };

    ws.onmessage = (ev) => {
      if (!(ev.data instanceof ArrayBuffer) || !p37AudioCtx) return;
      const int16 = new Int16Array(ev.data);
      if (!int16.length) return;
      const float32 = new Float32Array(int16.length);
      let sum = 0;
      for (let i = 0; i < int16.length; i++) {
        const s = int16[i] / 32768;
        float32[i] = s;
        sum += s * s;
      }
      const rms = Math.sqrt(sum / int16.length);
      const pct = Math.min(100, Math.round(rms * 320));
      $('p37AudioMeter').style.width = pct + '%';
      $('p37AudioDb').textContent = pct + '%';

      const audioBuf = p37AudioCtx.createBuffer(1, float32.length, 16000);
      audioBuf.getChannelData(0).set(float32);
      const src = p37AudioCtx.createBufferSource();
      src.buffer = audioBuf;
      src.connect(p37AudioCtx.destination);

      const now = p37AudioCtx.currentTime;
      if (p37NextPlayTime < now || p37NextPlayTime > now + 0.6) {
        p37NextPlayTime = now + 0.08;
      }
      src.start(p37NextPlayTime);
      p37NextPlayTime += audioBuf.duration;
    };

    ws.onclose = () => {
      if (p37AudioActive) stopP37Audio();
    };
  }

  function stopP37Audio() {
    p37AudioActive = false;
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
    $('p37AudioBadge').textContent = '收音已關閉';
    $('btnP37ToggleAudio').textContent = '🎙️ 遠端開啟 P37 收音';
    $('btnP37ToggleAudio').className = 'btn btn-primary btn-sm';
    if (!p37VideoActive) $('p37Placeholder').classList.remove('hidden');
  }

  // ==================== UI 事件綁定 ====================
  function bindEvents() {
    $('tabViewer').onclick = () => switchRole('viewer');
    $('tabCamera').onclick = () => switchRole('camera');

    $('btnSavePairing').onclick = async () => {
      cfg.room = $('inputRoom').value.trim() || cfg.room;
      cfg.secret = $('inputSecret').value.trim() || cfg.secret;
      cfg.hubUrl = $('inputHubUrl').value.trim().replace(/\/+$/, '');
      saveConfig();
      await bus.connect(cfg.room, cfg.secret, cfg.hubUrl);
      if (cfg.role === 'viewer') scanP37Devices();
      $('pairingHint').textContent = '✅ 已儲存並重新連線信令通道！';
    };

    $('btnCopyPairLink').onclick = async () => {
      cfg.room = $('inputRoom').value.trim() || cfg.room;
      cfg.secret = $('inputSecret').value.trim() || cfg.secret;
      cfg.hubUrl = $('inputHubUrl').value.trim().replace(/\/+$/, '');
      saveConfig();
      const base = location.origin + location.pathname;
      const hash = new URLSearchParams({
        room: cfg.room,
        key: cfg.secret,
        ...(cfg.hubUrl ? { hub: cfg.hubUrl } : {})
      }).toString();
      const pairUrl = `${base}#${hash}`;
      try {
        await navigator.clipboard.writeText(pairUrl);
        $('pairingHint').textContent = '✅ 已複製一鍵配對連結！傳到另一支手機用 Safari 打開即可自動完成配對。';
      } catch {
        prompt('請複製以下一鍵配對連結：', pairUrl);
      }
    };

    $('btnToggleSecret').onclick = () => {
      const inp = $('inputSecret');
      inp.type = inp.type === 'password' ? 'text' : 'password';
    };

    // 攝影機端按鈕
    $('btnStartCamera').onclick = startCameraMode;
    $('btnStopCamera').onclick = stopCameraMode;
    $('btnLocalFlip').onclick = flipLocalCamera;
    $('btnLocalTorch').onclick = () => executeCameraCommand('toggle-torch');
    $('btnStealthMode').onclick = enterStealthMode;

    let lastMaskTap = 0;
    $('stealthMask').addEventListener('click', () => {
      const now = Date.now();
      if (now - lastMaskTap < 450) {
        exitStealthMode();
      }
      lastMaskTap = now;
    });

    // 監看端 WebRTC 按鈕
    $('btnRefreshCameras').onclick = () => bus.send('viewer-discover');
    $('btnUnmuteRemote').onclick = () => {
      const rv = $('remoteVideo');
      rv.muted = false;
      rv.play().catch(() => {});
      $('btnUnmuteRemote').classList.add('hidden');
    };
    $('btnRemoteNight').onclick = () => {
      remoteNightBoost = !remoteNightBoost;
      $('webrtcStage').classList.toggle('night-boost', remoteNightBoost);
      $('btnRemoteNight').textContent = `🌙 夜視增亮: ${remoteNightBoost ? '開' : '關'}`;
    };
    $('btnRemoteTorch').onclick = () => sendRemoteCameraCmd('toggle-torch');
    $('btnRemoteFlip').onclick = () => sendRemoteCameraCmd('switch-camera');
    $('btnRemoteMute').onclick = () => {
      const rv = $('remoteVideo');
      rv.muted = !rv.muted;
      $('btnRemoteMute').textContent = rv.muted ? '🔇 已靜音' : '🔊 收音中';
    };
    $('btnRemoteFullscreen').onclick = () => requestStageFullscreen($('webrtcStage'), $('remoteVideo'));
    $('btnRemoteSiren').onclick = () => {
      if (confirm('確定要讓家裡的攝影機端發出警報聲嗎？')) {
        sendRemoteCameraCmd('play-siren');
      }
    };
    $('btnRemoteDisconnect').onclick = disconnectViewerWebrtc;

    // P37 按鈕
    $('btnP37Scan').onclick = scanP37Devices;
    $('btnP37ToggleVideo').onclick = toggleP37Video;
    $('btnP37ToggleAudio').onclick = toggleP37Audio;
    $('btnP37Night').onclick = () => {
      p37NightBoost = !p37NightBoost;
      $('p37Stage').classList.toggle('night-boost', p37NightBoost);
      $('btnP37Night').textContent = `🌙 夜視增亮: ${p37NightBoost ? '開' : '關'}`;
    };
    $('btnP37Fullscreen').onclick = () => requestStageFullscreen($('p37Stage'), $('p37MjpegImg'));
    $('btnP37StopAll').onclick = () => {
      stopP37Video();
      stopP37Audio();
    };
  }

  function requestStageFullscreen(stageEl, mediaEl) {
    if (stageEl.requestFullscreen) {
      stageEl.requestFullscreen().catch(() => {});
    } else if (mediaEl && mediaEl.webkitEnterFullscreen) {
      mediaEl.webkitEnterFullscreen();
    }
  }

  // ==================== 啟動 ====================
  (async () => {
    bindEvents();
    await initConfig();
    await bus.connect(cfg.room, cfg.secret, cfg.hubUrl);
  })();
})();
