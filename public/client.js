// ChatClient — one instance per pane (Alice or Bob)
// All crypto happens here; private key never leaves this object.
class ChatClient {
  constructor({ userId, color, onMessage, onLog, onDirectoryUpdate, onConnected }) {
    this.userId = userId;
    this.color = color;
    this.onMessage = onMessage;
    this.onLog = onLog;
    this.onDirectoryUpdate = onDirectoryUpdate;
    this.onConnected = onConnected;

    this.sodium = null;
    this.keypair = null;   // { publicKey, privateKey } — Uint8Array
    this.directory = {};   // userId -> publicKey hex
    this.ws = null;
    this.connected = false;
  }

  async init() {
    await window._sodiumReady;
    this.sodium = window.sodium;

    this.keypair = this.sodium.crypto_kx_keypair();
    this._connect();
  }

  get publicKeyHex() {
    return this.sodium.to_hex(this.keypair.publicKey);
  }

  get privateKeyHex() {
    return this.sodium.to_hex(this.keypair.privateKey);
  }

  _connect() {
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    this.ws = new WebSocket(`${proto}://${location.host}`);

    this.ws.onopen = () => {
      this.connected = true;
      this.ws.send(JSON.stringify({
        type: 'register',
        userId: this.userId,
        publicKey: this.publicKeyHex,
      }));
      this.onConnected(true);
    };

    this.ws.onclose = () => {
      this.connected = false;
      this.onConnected(false);
    };

    this.ws.onmessage = ({ data }) => {
      let msg;
      try { msg = JSON.parse(data); } catch { return; }
      this._handle(msg);
    };
  }

  _handle(msg) {
    if (msg.type === 'directory') {
      this.directory = msg.directory;
      this.onDirectoryUpdate(msg.directory);

    } else if (msg.type === 'message') {
      this._decryptAndDeliver(msg);

    } else if (msg.type === 'serverLog') {
      this.onLog(msg);

    } else if (msg.type === 'reset') {
      // Regenerate keypair and re-register
      this.keypair = this.sodium.crypto_kx_keypair();
      this.directory = {};
      this.ws.send(JSON.stringify({
        type: 'register',
        userId: this.userId,
        publicKey: this.publicKeyHex,
      }));
    }
  }

  async send(recipientId, plaintext) {
    if (!this.connected) throw new Error('Not connected');

    const recipientPubHex = this.directory[recipientId];
    if (!recipientPubHex) throw new Error(`No public key for ${recipientId}`);

    const s = this.sodium;
    const recipientPub = s.from_hex(recipientPubHex);

    // Derive shared TX key (our send key)
    const { sharedTx } = s.crypto_kx_client_session_keys(
      this.keypair.publicKey,
      this.keypair.privateKey,
      recipientPub,
    );

    const nonce = s.randombytes_buf(s.crypto_secretbox_NONCEBYTES);
    const plaintextBytes = s.from_string(plaintext);
    const cipher = s.crypto_secretbox_easy(plaintextBytes, nonce, sharedTx);

    const payload = s.to_hex(new Uint8Array([...nonce, ...cipher]));

    this.ws.send(JSON.stringify({
      type: 'message',
      from: this.userId,
      to: recipientId,
      encryptedPayload: payload,
    }));

    return {
      recipientPubHex,
      sharedKeyHex: s.to_hex(sharedTx),
      nonceHex: s.to_hex(nonce),
      cipherHex: s.to_hex(cipher),
      payloadHex: payload,
    };
  }

  _decryptAndDeliver(msg) {
    const s = this.sodium;
    const senderPubHex = this.directory[msg.from];
    if (!senderPubHex) {
      this.onMessage({ from: msg.from, error: 'Unknown sender public key', raw: msg.encryptedPayload });
      return;
    }

    const senderPub = s.from_hex(senderPubHex);

    // Derive shared RX key (our receive key — matches sender's TX key by ECDH math)
    const { sharedRx } = s.crypto_kx_server_session_keys(
      this.keypair.publicKey,
      this.keypair.privateKey,
      senderPub,
    );

    const raw = s.from_hex(msg.encryptedPayload);
    const nonce = raw.slice(0, s.crypto_secretbox_NONCEBYTES);
    const cipher = raw.slice(s.crypto_secretbox_NONCEBYTES);

    let plaintext;
    try {
      const dec = s.crypto_secretbox_open_easy(cipher, nonce, sharedRx);
      plaintext = s.to_string(dec);
    } catch {
      plaintext = null;
    }

    this.onMessage({
      from: msg.from,
      plaintext,
      crypto: {
        senderPubHex,
        sharedKeyHex: s.to_hex(sharedRx),
        nonceHex: s.to_hex(nonce),
        cipherHex: s.to_hex(cipher),
        payloadHex: msg.encryptedPayload,
      },
    });
  }
}
