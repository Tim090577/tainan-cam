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
    EncryptedBus,
    RELAYS,
    openRelay
  } = window.TainanZeroTrust;

  const masterNodeId = 'i17-' + randomCode(8);
  const $ = (id) => document.getElementById(id);

  let masterKeys = null;
  let masterFp = '';
  let autoPinFromHash = '';
  let cfg = {
    room: '',
    channelKey: '',
    // iPhone 13 用自己的房間和金鑰，P37 拿不到；兩台被控機互相看不到對方
    sensorRoom: '',
    sensorKey: '',
    hubUrl: '',
    p37Bound: false
  };

  const sensors = new Map();
  let activeSession = null;
  let remoteNight = false;

  let p37VideoOn = false;
  let p37AudioOn = false;
  let p37Night = false;
  let p37AudioWs = null;
  let p37LastReply = 0;
  let p37LastFrame = 0;
  let p37ScanSeq = 0;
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
    if (!cfg.sensorRoom) cfg.sensorRoom = 'rs-' + randomCode(6);
    if (!cfg.sensorKey) cfg.sensorKey = randomCode(24);
    saveCfg();
    $('inputHubUrl').value = cfg.hubUrl;
    if (!cfg.hubUrl || autoPinFromHash) {
      $('securitySetupDetails').open = true;
    }
  }

  function saveCfg() {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(cfg));
  }

  const bus = new EncryptedBus(masterNodeId, onP37Message, onP37BusStatus);
  const sensorBus = new EncryptedBus(masterNodeId, onSensorMessage, onSensorBusStatus);

  sensorBus.onReady = pingSensors;
  bus.onReady = async () => {
    if (autoPinFromHash) {
      autoPinFromHash = '';
      await enrollP37();
    } else if (Date.now() - p37LastReply > 5000) {
      await scanP37Devices(); // 每條線路接通都會進來一次，剛問到就不再問
    }
  };

  // 上方兩顆燈只說實話：對方真的回應過才亮綠燈
  let p37Link = { hubConnected: false, mqttConnected: false };
  let sensorLinkUp = false;

  function onP37BusStatus(st) {
    p37Link = st;
    renderPills();
  }

  function onSensorBusStatus({ mqttConnected }) {
    sensorLinkUp = mqttConnected;
    renderPills();
  }

  function renderPills() {
    const set = (id, state, text) => {
      $(id).textContent = text;
      $(id).className = state ? 'pill ' + state : 'pill';
    };
    const up = p37Link.hubConnected || p37Link.mqttConnected;
    if (!up) set('pillTailscaleHub', 'warn', '🟡 P37：連線中');
    else if (Date.now() - Math.max(p37LastReply, p37LastFrame) < 150000) set('pillTailscaleHub', 'ok', p37Link.hubConnected ? '🟢 P37：在線（直連）' : '🟢 P37：在線');
    else if (cfg.p37Bound) set('pillTailscaleHub', 'warn', '🟡 P37：等它回應');
    else set('pillTailscaleHub', '', 'P37：還沒綁定');

    if (!sensorLinkUp) set('pillCloudBackup', 'warn', '🟡 iPhone 13：連線中');
    else if (sensors.size) set('pillCloudBackup', 'ok', '🟢 iPhone 13：在線');
    else set('pillCloudBackup', '', 'iPhone 13：沒看到');
  }

  async function pingSensors() {
    if (!masterKeys) return;
    const auth = await signMasterCommand(masterKeys.privateKey, 'discover', '*');
    await sensorBus.send('master-discover', { auth });
  }

  async function onSensorMessage(msg) {
    const s = activeSession;
    const mine = s && msg.sessionId === s.sessionId && msg.from === s.sensorId;
    if (msg.type === 'sensor-status') {
      if (msg.boundFp !== masterFp || msg.from !== msg.sensorId) return;
      sensors.set(msg.sensorId, {
        sensorId: String(msg.sensorId).slice(0, 32),
        name: String(msg.name || 'iPhone 13').slice(0, 40),
        audioLevel: Math.max(0, Math.min(100, Number(msg.audioLevel) || 0)),
        streaming: Boolean(msg.streaming),
        lastSeen: Date.now()
      });
      renderSensors();
    } else if (msg.type === 'sensor-offline') {
      sensors.delete(msg.sensorId);
      renderSensors();
    } else if (msg.type === 'webrtc-offer') {
      if (mine) await onSensorOffer(msg);
    } else if (msg.type === 'webrtc-ice') {
      if (mine && msg.targetId === masterNodeId) {
        if (s.pc.remoteDescription) {
          try { await s.pc.addIceCandidate(new RTCIceCandidate(msg.candidate)); } catch {}
        } else {
          s.pendingIce.push(msg.candidate);
        }
      }
    } else if (msg.type === 'sensor-video-frame') {
      if (mine && s.relayTimer && typeof msg.jpg === 'string') {
        s.relayFrames++;
        $('relayImg').src = 'data:image/jpeg;base64,' + msg.jpg;
        $('relayImg').classList.remove('hidden');
        $('webrtcPlaceholder').classList.add('hidden');
      }
    } else if (msg.type === 'sensor-audio-chunk') {
      if (mine && s.relayTimer && typeof msg.pcm === 'string') relayPlayer.push(msg.pcm, msg.sr);
    }
  }

  async function onP37Message(msg) {
    if (msg.type === 'p37-devices') {
      applyP37DevicesData(msg);
    } else if (msg.type === 'p37-video-frame') {
      if (p37VideoOn && typeof msg.jpg === 'string') {
        p37LastFrame = Date.now();
        $('p37MjpegImg').src = 'data:image/jpeg;base64,' + msg.jpg;
        $('p37VideoBadge').textContent = '🟢 P37 加密串流中';
      }
    } else if (msg.type === 'p37-audio-chunk') {
      if (p37AudioOn && typeof msg.pcm === 'string') {
        p37Player.push(msg.pcm, msg.sr);
        $('p37AudioBadge').textContent = '🔊 P37 加密收音中';
      }
    } else if (msg.type === 'p37-error') {
      p37LastReply = Date.now();
      $('p37DeviceStatus').textContent = `⚠️ P37 回報：${msg.error || '硬體無回應'}`;
    }
  }

  // ==================== 聲音播放（P37 與 iPhone 13 備援共用） ====================
  function makePcmPlayer(meterId, dbId) {
    let ctx = null;
    let nextTime = 0;
    let muted = false;
    return {
      // 一定要在按鈕的點擊事件裡呼叫，iPhone 才准網頁出聲
      async open() {
        try { if (navigator.audioSession) navigator.audioSession.type = 'playback'; } catch {} // 手機撥在靜音也聽得到
        if (!ctx) ctx = new (window.AudioContext || window.webkitAudioContext)();
        nextTime = 0;
        muted = false;
        // 有些情況 resume 永遠不回覆（例如正在講電話），最多等一下就往下走
        await Promise.race([ctx.resume(), new Promise((r) => setTimeout(r, 800))]);
      },
      push(b64, sampleRate) {
        const bin = atob(b64);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        this.pushRaw(bytes.buffer, sampleRate);
      },
      pushRaw(arrayBuf, sampleRate) {
        const i16 = new Int16Array(arrayBuf);
        if (!ctx || !i16.length) return;
        const f32 = new Float32Array(i16.length);
        let sum = 0;
        for (let i = 0; i < i16.length; i++) {
          f32[i] = i16[i] / 32768;
          sum += f32[i] * f32[i];
        }
        const pct = Math.min(100, Math.round(Math.sqrt(sum / i16.length) * 320));
        $(meterId).style.width = pct + '%';
        $(dbId).textContent = pct + '%';
        if (muted) return;
        const ab = ctx.createBuffer(1, f32.length, Number(sampleRate) || 16000);
        ab.getChannelData(0).set(f32);
        const src = ctx.createBufferSource();
        src.buffer = ab;
        src.connect(ctx.destination);
        const now = ctx.currentTime;
        if (nextTime < now || nextTime > now + 1.5) nextTime = now + 0.15;
        src.start(nextTime);
        nextTime += ab.duration;
      },
      setMuted(on) { muted = on; },
      close() {
        if (ctx) { try { ctx.close(); } catch {} }
        ctx = null;
        $(meterId).style.width = '0%';
        $(dbId).textContent = '--';
      }
    };
  }
  const p37Player = makePcmPlayer('p37AudioMeter', 'p37AudioDb');
  const relayPlayer = makePcmPlayer('remoteAudioMeter', 'remoteAudioDb');

  function renderSensors() {
    const box = $('sensorList');
    const now = Date.now();
    for (const [id, s] of sensors.entries()) {
      if (now - s.lastSeen > 18000) sensors.delete(id);
    }
    renderPills();

    box.textContent = '';
    if (!sensors.size) {
      const hint = document.createElement('div');
      hint.className = 'hint';
      hint.textContent = '還沒看到 iPhone 13。第一次使用請展開上方設定，產生 QR Code 給 iPhone 13 掃描，再按它畫面上的「啟動受控待命」。';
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

      const btnReload = document.createElement('button');
      btnReload.type = 'button';
      btnReload.className = 'btn btn-sm';
      btnReload.textContent = '↻ 重新整理它';
      btnReload.onclick = () => reloadSensor(s.sensorId, s.name);

      actions.appendChild(btnFull);
      actions.appendChild(btnMicOnly);
      actions.appendChild(btnReload);
      row.appendChild(meta);
      row.appendChild(actions);
      box.appendChild(row);
    }
  }

  setInterval(renderSensors, 5000);

  // ==================== 單向只收不發 (recvonly) WebRTC 調用 iPhone 13 ====================
  async function summonSensor(sensorId, sensorName, wantVideo, wantAudio) {
    relayPlayer.open().catch(() => {}); // 先趁這次點擊取得出聲權限，備援要用
    await hangupSensor(false);

    const sessionId = 's-' + randomCode(12);
    const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
    pc.addTransceiver('video', { direction: 'recvonly' });
    pc.addTransceiver('audio', { direction: 'recvonly' });

    const session = {
      sessionId,
      sensorId,
      sensorName,
      wantVideo,
      wantAudio,
      pc,
      pendingIce: [],
      statsTimer: null,
      relayTimer: null,
      relayFrames: 0,
      lastBytes: 0,
      lastTs: 0
    };
    activeSession = session;
    const live = () => activeSession === session;

    $('webrtcConnBadge').textContent = `正在簽章調用 ${sensorName}…`;
    $('webrtcPlaceholder').textContent = '正在驗證 i17 私鑰簽章並建立單向通道…';
    $('btnRemoteDisconnect').classList.remove('hidden');

    pc.ontrack = (ev) => {
      if (!live()) return;
      const stream = ev.streams && ev.streams[0] ? ev.streams[0] : new MediaStream([ev.track]);
      const rv = $('remoteVideo');
      if (rv.srcObject !== stream) rv.srcObject = stream;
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
      ev.channel.onmessage = (m) => {
        try {
          const d = JSON.parse(m.data);
          if (live() && d && d.type === 'telemetry') {
            const lv = Math.max(0, Math.min(100, Number(d.audioLevel) || 0));
            $('remoteAudioMeter').style.width = lv + '%';
            $('remoteAudioDb').textContent = lv + '%';
          }
        } catch {}
      };
    };

    pc.onicecandidate = (ev) => {
      if (ev.candidate && live()) {
        sensorBus.send('webrtc-ice', {
          sessionId,
          targetId: sensorId,
          candidate: ev.candidate.toJSON()
        });
      }
    };

    pc.onconnectionstatechange = () => {
      if (!live() || session.relayTimer) return;
      const st = pc.connectionState;
      if (st === 'connected') {
        $('webrtcConnBadge').textContent = `🟢 單向接收中 · ${sensorName}`;
        if (wantVideo) {
          $('webrtcPlaceholder').classList.add('hidden');
        } else {
          $('webrtcPlaceholder').textContent = `🎙️ 純麥克風收音調用中（${sensorName} 不傳送畫面）`;
        }
        startWebrtcStats();
      } else if (st === 'failed') {
        startSensorRelay(session);
      } else if (st === 'disconnected') {
        $('webrtcConnBadge').textContent = '🟡 訊號不穩，等待恢復…';
        setTimeout(() => { if (live() && pc.connectionState !== 'connected') startSensorRelay(session); }, 7000);
      }
    };

    // 兩支手機打不通彼此（行動網路常見）就改走加密轉送，不要讓畫面一直空等
    setTimeout(() => { if (live() && pc.connectionState !== 'connected') startSensorRelay(session); }, 12000);

    const auth = await signMasterCommand(masterKeys.privateKey, 'summon', sensorId, [sessionId, wantVideo, wantAudio]);
    if (live()) await sensorBus.send('master-summon', { targetSensorId: sensorId, sessionId, wantVideo, wantAudio, auth });
  }

  // 備援：請 iPhone 13 把畫面一張張縮小加密後，走信令通道送過來。每 8 秒續約，沒續約它就自己停
  async function startSensorRelay(session) {
    if (activeSession !== session || session.relayTimer) return;
    const { sessionId, sensorId, sensorName, wantVideo, wantAudio, pc } = session;
    if (session.statsTimer) clearInterval(session.statsTimer);
    try { pc.close(); } catch {}
    $('remoteVideo').srcObject = null;
    $('btnUnmuteRemote').classList.add('hidden');
    $('webrtcPlaceholder').classList.remove('hidden');
    $('webrtcPlaceholder').textContent = wantVideo
      ? '兩支手機沒辦法直接連線，改走加密轉送…'
      : `🎙️ 純麥克風收音調用中（${sensorName}，加密轉送）`;
    $('webrtcConnBadge').textContent = `🟠 加密轉送 · ${sensorName}`;

    const ask = async () => {
      const auth = await signMasterCommand(masterKeys.privateKey, 'relay', sensorId, [sessionId, wantVideo, wantAudio]);
      if (activeSession === session) await sensorBus.send('master-relay', { targetSensorId: sensorId, sessionId, wantVideo, wantAudio, auth });
    };
    let ticks = 0;
    session.relayTimer = setInterval(() => {
      ticks++;
      if (ticks % 4 === 0) ask();
      $('webrtcStatsBadge').textContent = wantVideo ? `每秒 ${(session.relayFrames / 2).toFixed(1)} 張 · 只收不發` : '只收不發';
      session.relayFrames = 0;
    }, 2000);
    await ask();
  }

  async function onSensorOffer(msg) {
    const { pc, pendingIce, sensorId, sessionId, relayTimer } = activeSession;
    if (relayTimer || pc.signalingState !== 'stable' || pc.remoteDescription) return;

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
    const auth = await signMasterCommand(masterKeys.privateKey, 'answer', sensorId, [sessionId, pc.localDescription.sdp]);
    await sensorBus.send('webrtc-answer', {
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

        const route = /^(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)|\.local$/.test(remoteIp) ? '家裡區網直連' : '跨網直連';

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
      const { sensorId, sessionId, statsTimer, relayTimer, pc } = activeSession;
      if (statsTimer) clearInterval(statsTimer);
      if (relayTimer) clearInterval(relayTimer);
      try { pc.close(); } catch {}
      activeSession = null;
      if (notifyRemote && masterKeys) {
        const auth = await signMasterCommand(masterKeys.privateKey, 'hangup', sensorId, [sessionId]);
        await sensorBus.send('master-hangup', { targetSensorId: sensorId, sessionId, auth });
      }
    }
    if (notifyRemote) relayPlayer.close();
    $('remoteVideo').srcObject = null;
    $('relayImg').removeAttribute('src');
    $('relayImg').classList.add('hidden');
    $('webrtcPlaceholder').classList.remove('hidden');
    $('webrtcPlaceholder').textContent = '已停止調用（iPhone 13 回到不外送的待命狀態）';
    $('webrtcConnBadge').textContent = '待機（未調用）';
    $('webrtcStatsBadge').textContent = 'i17 只收不發';
    $('btnRemoteMute').textContent = '🔊 收音中';
    $('btnRemoteDisconnect').classList.add('hidden');
    $('btnUnmuteRemote').classList.add('hidden');
  }

  async function sendSignedSensorCmd(cmd, sensorId = activeSession && activeSession.sensorId) {
    if (!sensorId) return alert('請先點選調用 iPhone 13');
    const auth = await signMasterCommand(masterKeys.privateKey, `cmd:${cmd}`, sensorId);
    await sensorBus.send('master-cmd', { targetSensorId: sensorId, cmd, auth });
  }

  async function reloadSensor(sensorId, name) {
    if (!confirm(`要讓 ${name} 重新整理嗎？\n\n畫面卡住或網頁有新版時才用。它會自己回到待命，大約 20 秒後再出現在清單上。\n\n前提是它的 Safari 已經把這個網站的相機和麥克風設成「允許」，不然它會停在詢問權限的畫面，要有人在家按。`)) return;
    if (activeSession && activeSession.sensorId === sensorId) await hangupSensor(true);
    await sendSignedSensorCmd('reload', sensorId);
    sensors.delete(sensorId);
    renderSensors();
  }

  // ==================== P37 公鑰綁定（支援直連 + 跨網加密橋接自動容錯） ====================
  // 兩台中繼站一起送，每 3 秒重送一次，直到 P37 回覆或 25 秒逾時
  async function enrollP37OverEncryptedMqtt(pin) {
    if (!window.mqtt) throw new Error('MQTT 元件未載入');
    const enc = new ChannelCrypto();
    await enc.init('enroll-p37', 'pin-' + pin);
    const topic = `tcam/zt2/${enc.topicHash}`;
    const clients = [];
    const up = new Set();
    let timer = null;
    let resend = null;

    const push = async (targets) => {
      const pkt = await enc.encrypt({
        type: 'p37-enroll',
        bindPin: pin,
        masterPubKey: masterKeys.pubSpkiB64Url,
        room: cfg.room,
        channelKey: cfg.channelKey,
        auth: await signMasterCommand(masterKeys.privateKey, 'enroll', 'p37')
      });
      for (const c of targets) {
        try { c.publish(topic, pkt, { qos: 0 }); } catch {}
      }
    };

    try {
      return await new Promise((resolve, reject) => {
        timer = setTimeout(() => reject(new Error(up.size
          ? 'P37 沒有回應。請確認 P37 開著、有網路，而且綁定連結是最新的那一個'
          : '這支手機連不上中繼站，請換個網路再試')), 25000);
        resend = setInterval(() => push([...up]), 3000);
        for (const relay of RELAYS) {
          clients.push(openRelay(relay, topic, (c) => { up.add(c); push([c]); }, (c) => up.delete(c), async (raw) => {
            const msg = await enc.decrypt(raw);
            if (msg && msg.type === 'p37-enroll-ack' && msg.ok) resolve(msg);
          }));
        }
      });
    } finally {
      clearTimeout(timer);
      clearInterval(resend);
      for (const c of clients) {
        try { c.end(true); } catch {}
      }
    }
  }

  async function enrollP37() {
    const hub = $('inputHubUrl').value.trim().replace(/\/+$/, '');
    const pin = $('inputBindPin').value.trim();
    if (!pin) return alert('請先貼上 P37 的綁定碼');

    if (hub) cfg.hubUrl = hub;
    saveCfg();
    $('enrollStatus').textContent = '⏳ 正在透過端對端加密通道將此 i17 公鑰鎖定至 P37…';

    // 1. 若同網域或直連可通，優先嘗試 HTTP 直連 (2.5 秒逾時後自動無縫改走加密 WSS 橋接！)
    if (hub) {
      try {
        const auth = await signMasterCommand(masterKeys.privateKey, 'enroll', 'p37');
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
          cfg.p37Bound = true;
          saveCfg();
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
      const ack = await enrollP37OverEncryptedMqtt(pin);
      cfg.p37Bound = true;
      saveCfg();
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
    p37LastReply = Date.now();
    if (!cfg.p37Bound) {
      cfg.p37Bound = true;
      saveCfg();
    }
    renderPills();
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
      o.textContent = '（鏡頭關著）';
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
      : `🟢 P37 已驗證此 i17 簽章 · 麥克風 ${ac} 組可用。鏡頭是關著的：在 P37 鍵盤按 Fn+F12 打開，再點「簽章掃描 P37 硬體」`;
  }

  async function askP37Devices() {
    const auth = await signMasterCommand(masterKeys.privateKey, 'devices', 'p37');
    await bus.send('p37-cmd', { act: 'devices', auth });
  }

  // 沒收到回覆會自己再問，最多三次；三次都沒回才說 P37 沒回應
  async function scanP37Devices() {
    if (!masterKeys) return;
    const seq = ++p37ScanSeq;
    const asked = Date.now();
    $('p37DeviceStatus').textContent = '正在以 i17 私鑰簽章查詢 P37 硬體…';

    for (let i = 0; i < 3; i++) {
      await askP37Devices();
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
      for (let t = 0; t < 14 && p37LastReply < asked; t++) await new Promise((r) => setTimeout(r, 500));
      if (seq !== p37ScanSeq || p37LastReply >= asked) return;
    }
    $('p37DeviceStatus').textContent = cfg.p37Bound
      ? '⚠️ P37 沒有回應：可能關機、睡著或家裡斷網。等一下再點「簽章掃描 P37 硬體」'
      : '這支 i17 還沒有綁定 P37：請用綁定連結打開這一頁';
  }

  async function toggleP37Video() {
    if (p37VideoOn) return stopP37Video();

    const dev = $('selectP37Video').value;
    if (!dev) {
      await scanP37Devices();
      if (!$('selectP37Video').value) return alert('P37 的鏡頭是關著的。請在 P37 鍵盤按 Fn+F12 打開，上方顯示「可調用視訊鏡頭 1 台」後再點一次。');
      return toggleP37Video();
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
      p37LastFrame = Date.now();
      const auth = await signMasterCommand(masterKeys.privateKey, 'video', 'p37');
      await bus.send('p37-cmd', { act: 'video', device: dev, auth });
      if (p37VideoKeepTimer) clearInterval(p37VideoKeepTimer);
      p37VideoKeepTimer = setInterval(async () => {
        if (!p37VideoOn) return;
        const stalled = Date.now() - p37LastFrame > 9000; // 超過 9 秒沒畫面：重新開一次，不只是續約
        if (stalled) $('p37VideoBadge').textContent = '🟡 沒收到畫面，重新要求中…';
        const act = stalled ? 'video' : 'video-keepalive';
        const ka = await signMasterCommand(masterKeys.privateKey, act, 'p37');
        await bus.send('p37-cmd', { act, device: dev, auth: ka });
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
    img.removeAttribute('src');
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

  async function toggleP37Audio() {
    if (p37AudioOn) return stopP37Audio();
    const dev = $('selectP37Audio').value || '';

    await p37Player.open();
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
        if (ev.data instanceof ArrayBuffer) p37Player.pushRaw(ev.data, 16000);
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
    p37Player.close();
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
  // 只放 iPhone 13 自己的房間、金鑰和 i17 公鑰；不含 P37 的網址或金鑰
  function buildSensorPairUrl() {
    const baseDir = location.origin + location.pathname.replace(/\/[^/]*$/, '/');
    const hash = new URLSearchParams({
      room: cfg.sensorRoom,
      ckey: cfg.sensorKey,
      mpub: masterKeys.pubSpkiB64Url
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
      relayPlayer.setMuted(rv.muted);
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

    // 手機切到別的 App 再回來，舊連線多半已經斷了：離開超過 5 秒就整組重連
    let hiddenAt = 0;
    const reconnectAll = () => { bus.reconnect(); sensorBus.reconnect(); };
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden') { hiddenAt = Date.now(); return; }
      if (hiddenAt && Date.now() - hiddenAt > 5000) reconnectAll();
      hiddenAt = 0;
    });
    window.addEventListener('online', reconnectAll);
    setInterval(pingSensors, 60000);
    setInterval(() => {
      // 頁面開著時每兩分鐘問一次 P37，上方的燈才不會騙人；正在看或聽就不用問
      if (document.visibilityState === 'visible' && cfg.p37Bound && !p37VideoOn && !p37AudioOn && Date.now() - p37LastReply > 110000) askP37Devices();
    }, 20000);

    await Promise.all([
      bus.connect(cfg.room, cfg.channelKey, cfg.hubUrl),
      sensorBus.connect(cfg.sensorRoom, cfg.sensorKey, '')
    ]);
  })();
})();
