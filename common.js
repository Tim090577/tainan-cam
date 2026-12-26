/* Shared Zero-Trust Crypto & Encrypted Signaling Helper (No DOM innerHTML, No Media Capture) */
(() => {
  'use strict';

  // 兩台公用中繼站「同時」連。舊版一次只連一台、每次重連就換下一台，
  // i17 切個 App 再回來就跟 iPhone 13 落在不同台，互相找不到。
  const RELAYS = [
    { name: 'emqx', url: 'wss://broker.emqx.io:8084/mqtt' },
    { name: 'hivemq', url: 'wss://broker.hivemq.com:8884/mqtt' }
  ];

  function backlog(client) {
    const ws = client.stream && client.stream.socket;
    return (ws && ws.bufferedAmount) || 0;
  }

  function openRelay(relay, topic, onReady, onDown, onPayload) {
    const c = window.mqtt.connect(relay.url, {
      reconnectPeriod: 3500,
      connectTimeout: 8000,
      keepalive: 30,
      clean: true,
      // 一定要用原生計時器：預設會開 blob Worker 來計時，被本頁的 CSP 擋掉後保活訊號送不出去，
      // 中繼站每隔一陣子就把我們踢掉（v2.1 一直斷線的原因之一）
      timerVariant: 'native',
      clientId: 'tcz_' + randomCode(12)
    });
    c.on('connect', () => c.subscribe(topic, { qos: 0 }, (err) => { if (!err) onReady(c); }));
    c.on('close', () => onDown(c));
    c.on('error', () => {});
    c.on('message', (_t, payload) => onPayload(new TextDecoder().decode(payload)));
    return c;
  }

  function bufToB64Url(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function b64UrlToBuf(str) {
    const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }

  function randomCode(len = 10) {
    const chars = 'abcdefghjkmnpqrstuvwxyz23456789';
    const arr = new Uint8Array(len);
    crypto.getRandomValues(arr);
    return Array.from(arr, (b) => chars[b % chars.length]).join('');
  }

  async function pubKeyFingerprint(spkiB64Url) {
    try {
      const der = b64UrlToBuf(spkiB64Url);
      const digest = await crypto.subtle.digest('SHA-256', der);
      return Array.from(new Uint8Array(digest).slice(0, 4))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('')
        .toUpperCase();
    } catch {
      return 'INVALID';
    }
  }

  // IndexedDB 儲存不可匯出 (extractable: false) 的 i17 ECDSA P-256 主控私鑰
  function openKeyDb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open('tainan_cam_keystore_v1', 1);
      req.onupgradeneeded = () => {
        req.result.createObjectStore('keys');
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function getOrCreateMasterKeyPair() {
    const db = await openKeyDb();
    const existing = await new Promise((resolve) => {
      const tx = db.transaction('keys', 'readonly');
      const r = tx.objectStore('keys').get('master_ecdsa_p256');
      r.onsuccess = () => resolve(r.result || null);
      r.onerror = () => resolve(null);
    });

    if (existing && existing.privateKey && existing.pubSpkiB64Url) {
      db.close();
      return existing;
    }

    // extractable = false -> 私鑰永遠鎖在 i17 瀏覽器安全區，連 JS 都無法匯出私鑰位元組
    const pair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify']
    );
    const spki = await crypto.subtle.exportKey('spki', pair.publicKey);
    const record = {
      privateKey: pair.privateKey,
      publicKey: pair.publicKey,
      pubSpkiB64Url: bufToB64Url(spki)
    };

    await new Promise((resolve, reject) => {
      const tx = db.transaction('keys', 'readwrite');
      tx.objectStore('keys').put(record, 'master_ecdsa_p256');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    db.close();
    return record;
  }

  async function digestFields(fields) {
    const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(fields)));
    return bufToB64Url(d);
  }

  // fields：這個指令附帶的內容（工作階段、SDP…）。一起簽進去，別人就不能拿簽章去配別的內容。
  async function signMasterCommand(privateKey, action, target = '*', fields = undefined) {
    const bodyObj = {
      v: 1,
      act: action,
      tgt: target,
      ts: Date.now(),
      n: randomCode(10)
    };
    if (fields !== undefined) bodyObj.h = await digestFields(fields);
    const payloadStr = JSON.stringify(bodyObj);
    const payloadBytes = new TextEncoder().encode(payloadStr);
    const payloadB64 = bufToB64Url(payloadBytes.buffer);
    const sigBuf = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      privateKey,
      new TextEncoder().encode(payloadB64)
    );
    return `${payloadB64}.${bufToB64Url(sigBuf)}`;
  }

  class ReplayGuard {
    constructor() {
      this.usedNonces = new Map();
    }

    checkAndRecord(nonce, ts, maxSkewMs = 45000) {
      const now = Date.now();
      if (!nonce || typeof ts !== 'number' || Math.abs(now - ts) > maxSkewMs) {
        return false;
      }
      for (const [k, exp] of this.usedNonces.entries()) {
        if (exp < now) this.usedNonces.delete(k);
      }
      if (this.usedNonces.has(nonce)) return false;
      this.usedNonces.set(nonce, now + maxSkewMs + 5000);
      return true;
    }
  }

  async function verifyMasterCommand(tokenStr, spkiB64Url, expectedAction, expectedTarget, replayGuard, fields = undefined) {
    try {
      if (!tokenStr || !spkiB64Url) return null;
      const parts = String(tokenStr).split('.');
      if (parts.length !== 2) return null;
      const [payloadB64, sigB64] = parts;

      const pubKey = await crypto.subtle.importKey(
        'spki',
        b64UrlToBuf(spkiB64Url),
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify']
      );

      const validSig = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        pubKey,
        b64UrlToBuf(sigB64),
        new TextEncoder().encode(payloadB64)
      );
      if (!validSig) return null;

      const body = JSON.parse(new TextDecoder().decode(b64UrlToBuf(payloadB64)));
      if (!body || body.v !== 1) return null;
      if (expectedAction && body.act !== expectedAction) return null;
      if (expectedTarget && body.tgt !== '*' && body.tgt !== expectedTarget) return null;
      if (fields !== undefined && body.h !== await digestFields(fields)) return null;
      if (replayGuard && !replayGuard.checkAndRecord(body.n, body.ts)) return null;
      return body;
    } catch {
      return null;
    }
  }

  // AES-256-GCM 通道加密
  class ChannelCrypto {
    constructor() {
      this.aesKey = null;
      this.topicHash = '';
    }

    async init(room, channelKey) {
      const enc = new TextEncoder();
      const digest = await crypto.subtle.digest(
        'SHA-256',
        enc.encode(`tcam-zt-topic-v2:${room}:${channelKey}`)
      );
      this.topicHash = Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('')
        .slice(0, 28);

      const km = await crypto.subtle.importKey(
        'raw',
        enc.encode(channelKey || 'empty'),
        'PBKDF2',
        false,
        ['deriveKey']
      );
      this.aesKey = await crypto.subtle.deriveKey(
        {
          name: 'PBKDF2',
          salt: enc.encode(`tcam-zt-salt-v2:${room}`),
          iterations: 30000,
          hash: 'SHA-256'
        },
        km,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      );
    }

    async encrypt(obj) {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const pt = new TextEncoder().encode(JSON.stringify(obj));
      const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, this.aesKey, pt);
      return JSON.stringify({
        t: this.topicHash.slice(0, 10),
        iv: bufToB64Url(iv.buffer),
        ct: bufToB64Url(ct)
      });
    }

    async decrypt(rawStr) {
      try {
        const pkt = JSON.parse(rawStr);
        if (!pkt || pkt.t !== this.topicHash.slice(0, 10)) return null;
        const pt = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: new Uint8Array(b64UrlToBuf(pkt.iv)) },
          this.aesKey,
          b64UrlToBuf(pkt.ct)
        );
        return JSON.parse(new TextDecoder().decode(pt));
      } catch {
        return null;
      }
    }
  }

  class EncryptedBus {
    constructor(nodeId, onMessage, onStatus) {
      this.nodeId = nodeId;
      this.onMessage = onMessage;
      this.onStatus = onStatus;
      this.crypto = new ChannelCrypto();
      this.gen = 0; // 每次重連加一；舊連線晚到的事件一律不理
      this.params = null;
      this.hubWs = null;
      this.hubTimer = null;
      this.links = [];
      this.seen = new Set();
      this.hubConnected = false;
      this.hubUrl = '';
    }

    get mqttConnected() { return this.links.some((l) => l.up); }
    get connected() { return this.hubConnected || this.mqttConnected; }

    async connect(room, channelKey, hubUrl) {
      this.disconnect();
      const gen = this.gen;
      this.params = [room, channelKey, hubUrl];
      this.hubUrl = (hubUrl || '').replace(/\/+$/, '');
      await this.crypto.init(room, channelKey);
      if (gen !== this.gen) return;
      if (this.hubUrl) this._connectHub(gen);
      this._connectRelays(gen);
      this._emitStatus();
    }

    // 手機從背景回來時，舊連線常常已經死了、看起來卻還連著，所以整組重連
    reconnect() {
      return this.params ? this.connect(...this.params) : Promise.resolve();
    }

    disconnect() {
      this.gen++;
      if (this.hubTimer) clearTimeout(this.hubTimer);
      if (this.hubWs) {
        try { this.hubWs.close(); } catch {}
        this.hubWs = null;
      }
      for (const l of this.links) {
        try { l.client.end(true); } catch {}
      }
      this.links = [];
      this.hubConnected = false;
      this._emitStatus();
    }

    _emitStatus() {
      this.onStatus({
        hubConnected: this.hubConnected,
        hasHubUrl: Boolean(this.hubUrl),
        mqttConnected: this.mqttConnected
      });
    }

    _connectHub(gen) {
      if (gen !== this.gen || !this.hubUrl) return;
      const retry = () => {
        if (gen === this.gen) this.hubTimer = setTimeout(() => this._connectHub(gen), 8000);
      };
      try {
        const ws = new WebSocket(this.hubUrl.replace(/^http/, 'ws') + '/ws');
        this.hubWs = ws;
        ws.onopen = () => {
          if (gen !== this.gen) return ws.close();
          this.hubConnected = true;
          this._emitStatus();
          if (this.onReady) this.onReady();
        };
        ws.onmessage = (ev) => {
          if (gen === this.gen && typeof ev.data === 'string') this._onRaw(ev.data, 'tailscale-hub');
        };
        ws.onclose = () => {
          if (gen !== this.gen) return;
          this.hubConnected = false;
          this._emitStatus();
          retry();
        };
        ws.onerror = () => {};
      } catch { retry(); }
    }

    _connectRelays(gen) {
      if (!window.mqtt) return;
      const topic = `tcam/zt2/${this.crypto.topicHash}`;
      for (const relay of RELAYS) {
        const link = { name: relay.name, client: null, up: false };
        this.links.push(link);
        link.client = openRelay(relay, topic, () => {
          if (gen !== this.gen) return;
          link.up = true;
          this._emitStatus();
          if (this.onReady) this.onReady();
        }, () => {
          if (gen !== this.gen || !link.up) return;
          link.up = false;
          this._emitStatus();
        }, (raw) => {
          if (gen === this.gen) this._onRaw(raw, 'cloud-e2ee:' + relay.name);
        });
      }
    }

    // via：只走某一條路（量大的畫面用，免得同一張送好幾次）；沒指定就每條都送
    // droppable：線路塞住時寧可丟掉這一張，也不要越積越慢
    async send(type, fields = {}, via = '', droppable = false) {
      if (!this.crypto.aesKey) return;
      const pkt = await this.crypto.encrypt({
        id: randomCode(14),
        from: this.nodeId,
        ts: Date.now(),
        type,
        ...fields
      });
      if ((!via || via === 'tailscale-hub') && this.hubWs && this.hubWs.readyState === WebSocket.OPEN) {
        try { this.hubWs.send(pkt); } catch {}
      }
      for (const l of this.links) {
        if (!l.up || (via && via !== 'cloud-e2ee:' + l.name)) continue;
        if (droppable && backlog(l.client) > 200000) continue;
        try { l.client.publish(`tcam/zt2/${this.crypto.topicHash}`, pkt, { qos: 0 }); } catch {}
      }
    }

    async _onRaw(raw, via) {
      const msg = await this.crypto.decrypt(raw);
      if (!msg || !msg.id || msg.from === this.nodeId) return;
      if (Math.abs(Date.now() - (msg.ts || 0)) > 90000) return;
      if (this.seen.has(msg.id)) return;
      this.seen.add(msg.id);
      if (this.seen.size > 600) this.seen.delete(this.seen.values().next().value);
      this.onMessage(msg, via);
    }
  }

  window.TainanZeroTrust = {
    bufToB64Url,
    b64UrlToBuf,
    randomCode,
    pubKeyFingerprint,
    getOrCreateMasterKeyPair,
    signMasterCommand,
    verifyMasterCommand,
    ReplayGuard,
    ChannelCrypto,
    EncryptedBus,
    RELAYS,
    openRelay
  };
})();
