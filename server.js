const express = require('express');
const { WebSocketServer } = require('ws');
const http = require('http');
const path = require('path');

const app = express();
app.use(express.static(path.join(__dirname, 'public')));

const server = http.createServer(app);
const wss = new WebSocketServer({ server });

// In-memory state — restart wipes everything
const users = new Map();   // userId -> { ws, publicKey }

function broadcast(data) {
  const msg = JSON.stringify(data);
  for (const { ws } of users.values()) {
    if (ws.readyState === ws.OPEN) ws.send(msg);
  }
}

wss.on('connection', (ws) => {
  let myUserId = null;

  ws.on('message', (raw) => {
    let msg;
    try { msg = JSON.parse(raw); } catch { return; }

    if (msg.type === 'register') {
      myUserId = msg.userId;
      users.set(myUserId, { ws, publicKey: msg.publicKey });

      // Broadcast updated directory (public keys only) to everyone
      const directory = {};
      for (const [id, u] of users) directory[id] = u.publicKey;
      broadcast({ type: 'directory', directory });

      // Server log event
      broadcast({
        type: 'serverLog',
        event: 'register',
        userId: myUserId,
        publicKey: msg.publicKey,
        timestamp: Date.now(),
      });

    } else if (msg.type === 'message') {
      const recipient = users.get(msg.to);
      if (recipient && recipient.ws.readyState === recipient.ws.OPEN) {
        recipient.ws.send(JSON.stringify({
          type: 'message',
          from: msg.from,
          encryptedPayload: msg.encryptedPayload,
        }));
      }

      // Server log — only ciphertext, never plaintext
      broadcast({
        type: 'serverLog',
        event: 'message',
        from: msg.from,
        to: msg.to,
        encryptedPayload: msg.encryptedPayload,
        timestamp: Date.now(),
      });

    } else if (msg.type === 'reset') {
      users.clear();
      broadcast({ type: 'reset' });
      broadcast({ type: 'serverLog', event: 'reset', timestamp: Date.now() });
    }
  });

  ws.on('close', () => {
    if (myUserId) {
      users.delete(myUserId);
      const directory = {};
      for (const [id, u] of users) directory[id] = u.publicKey;
      broadcast({ type: 'directory', directory });
    }
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`E2EE Chat Tester running at http://localhost:${PORT}`);
});
