# E2EE Chat Tester

A browser-based tool for visually exploring end-to-end encrypted messaging. Two clients (Alice and Bob) exchange messages in real time — all encryption and decryption happens in the browser using [libsodium.js](https://github.com/jedisct1/libsodium.js). The server only ever sees ciphertext.

## How it works

- **Key exchange:** X25519 (`crypto_kx`) — each client generates an ephemeral keypair on load
- **Encryption:** XSalsa20-Poly1305 (`crypto_secretbox`) with a random nonce per message
- **Key derivation:** `crypto_kx_client_session_keys` / `crypto_kx_server_session_keys` derive asymmetric shared keys — Alice's `sharedTx` equals Bob's `sharedRx` (and vice versa)
- **Server role:** relays encrypted payloads and public keys only; no plaintext is ever sent server-side

Each message bubble has a **▸ crypto details** toggle that exposes the recipient public key, derived shared key, nonce, raw ciphertext, and decrypted plaintext — making the full encryption pipeline visible.

## Stack

| Layer | Technology |
|---|---|
| Server | Node.js, Express, `ws` (WebSocket) |
| Crypto | libsodium.js (WASM, browser-only) |
| Frontend | Vanilla JS, HTML, CSS |

## Getting started

```bash
npm install
npm start
# Open http://localhost:3000
```

Set a custom port with the `PORT` environment variable:

```bash
PORT=8080 npm start
```

## Project structure

```
├── server.js          # WebSocket relay — routes encrypted messages, never decrypts
├── public/
│   ├── index.html     # UI: Alice pane, Server Log pane, Bob pane
│   ├── client.js      # ChatClient class — all crypto lives here
│   └── style.css      # Dark-theme styles
└── package.json
```

## What the server sees

The centre pane is a live server log. It shows every event exactly as the server receives it:

- `REGISTER` — userId + public key
- `MESSAGE` — sender, recipient, and the encrypted payload (nonce prepended to ciphertext, hex-encoded)
- `RESET` — wipes all server-side state

No plaintext is ever logged or stored server-side. Restarting the server wipes all in-memory state.

## Security notes

This is a **testing and demonstration tool**, not a production chat application:

- Private keys are ephemeral — generated fresh in the browser on each page load or reset
- There is no authentication; any client can register any userId
- State is in-memory only; a server restart ends all sessions
- libsodium is loaded from a CDN — pin the version or self-host for production use
