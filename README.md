# Secure Multi-Client Messaging over TCP (AES-256-GCM)

**Course:** Computer Networks (24AM5PCCNS), AAT1: Application/Problem-based Learning

A TCP client-server system in Python in which every message, and the server's acknowledgment,
is encrypted before it travels over the network. The server handles several clients at once
and copes with lost, corrupted or duplicated messages.

## Features
- TCP sockets, one thread per client (up to 10 simultaneous clients)
- **AES-256-GCM** encryption: confidentiality plus tamper detection (authentication tag)
- Key derived from a shared passphrase with PBKDF2-HMAC-SHA256 (200,000 iterations)
- Fresh random 96-bit nonce for every message
- Length-prefixed framing, because TCP is a byte stream
- Encrypted ACK from the server, decrypted and shown by the client
- Error handling: connection retry with back-off, ACK time-out and retransmission,
  duplicate detection, NACK on corrupted/tampered/wrong-key data, idle time-out

## Files
| File | Purpose |
|---|---|
| `server.py` | Multi-client server: decrypts, prints the message, sends an encrypted ACK |
| `client.py` | Client: encrypts, sends, waits for the ACK, retries on failure |
| `test_errors.py` | Fault injection: flipped bit, re-sent message, wrong key |
| `app.py` | Streamlit demo UI (optional, not required by the assignment) |
| `requirements.txt` | Python dependencies |

## Setup
Python 3.9 or newer.

```bash
pip install -r requirements.txt     # or just: pip install cryptography
```

## Run (terminal demo)
```bash
# Terminal 1
python server.py

# Terminal 2 and 3 (two clients at the same time)
python client.py "Hello Server, this is Client 1" "Meeting at 5 PM - confidential"
python client.py "Greetings from Client 2"

# Interactive mode: run without arguments, type messages, type quit to exit
python client.py
```

Optional: `python server.py --manual` lets the server operator type the reply to each client.

## Error tests
With the server running:
```bash
python test_errors.py
```
It shows (1) a tampered message rejected with a NACK, (2) a retransmitted message acknowledged
but not processed twice, (3) a message encrypted with a wrong key rejected.

To see connection-failure handling, stop the server and run `python client.py "x"`:
the client retries 3 times and then exits cleanly.

## Streamlit demo UI (optional)
```bash
streamlit run app.py
```
Starts the real server in the background and lets you connect Client 1/2/3, send messages
(normal, tampered, or duplicate), and watch the plaintext, ciphertext and decrypted reply
next to the live server log.

### Deploy on Streamlit Community Cloud
1. Keep `app.py`, `server.py`, `client.py` and `requirements.txt` in the **root** of the repo.
2. Go to https://share.streamlit.io and sign in with GitHub.
3. Click **Create app**, choose this repository, branch `main`, main file path `app.py`, then **Deploy**.
4. You get a public link like `https://your-app-name.streamlit.app`.

How it works there: the server runs inside the app and the clients connect to it over the
container's own loopback address (127.0.0.1:5050), so no external port is needed. All visitors
share the one server, and a free app goes to sleep after a period of inactivity (click
"wake up" to restart it).

## Message frame
```
| 4-byte length | 12-byte nonce | ciphertext + 16-byte GCM tag |
```
The plaintext inside is JSON: `{"seq": 1, "text": "..."}` from the client and
`{"status": "ACK", "ack_seq": 1, "text": "..."}` from the server.

## Configuration
- Host/port: `127.0.0.1:5050` (constants at the top of `server.py` and `client.py`)
- Shared secret: environment variable `AAT1_SECRET` (a demo default is built in; set the same value on both sides)

## Limitations
- The key is pre-shared; there is no key exchange. A production system would use TLS or a
  Diffie-Hellman/RSA key exchange.
- The demo default passphrase is for demonstration only. Do not reuse it.
- Sequence numbers detect duplicates but are not a full replay-protection scheme.
