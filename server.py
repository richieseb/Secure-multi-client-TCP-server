"""
AAT1 - Secure multi-client TCP server
-------------------------------------
* Listens on a TCP port and serves many clients at the same time (one thread per client).
* Every message is AES-256-GCM encrypted (confidentiality + integrity/authentication).
* The server decrypts the message, prints the plaintext and returns an ENCRYPTED acknowledgment.
* Error handling: bad/tampered data, duplicate (re-sent) messages, idle/broken clients, port in use.

Frame format on the wire:  | 4-byte length | 12-byte nonce | ciphertext + 16-byte GCM tag |
"""
import hashlib, json, os, socket, struct, threading, time, sys
from collections import deque
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST, PORT = "127.0.0.1", 5050
MAX_CLIENTS = 10            # simultaneous connections allowed
IDLE_TIMEOUT = 30           # seconds of silence before a client is dropped
MAX_FRAME = 64 * 1024       # reject absurdly large frames

# Pre-shared secret -> 256-bit key (same passphrase must be configured on the client)
PASSPHRASE = os.environ.get("AAT1_SECRET", "cns-aat1-shared-secret")
KEY = hashlib.pbkdf2_hmac("sha256", PASSPHRASE.encode(), b"aat1-salt", 200_000, dklen=32)
aes = AESGCM(KEY)
slots = threading.BoundedSemaphore(MAX_CLIENTS)
print_lock = threading.Lock()
log_lines = deque(maxlen=500)   # last log lines (also read by the optional Streamlit demo app.py)
input_lock = threading.Lock()
MANUAL = "--manual" in sys.argv   # operator types the reply to each client (python server.py --manual)


def log(msg):
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    log_lines.append(line)
    with print_lock:
        print(line, flush=True)


def encrypt(obj: dict) -> bytes:
    nonce = os.urandom(12)                                   # fresh nonce for every message
    return nonce + aes.encrypt(nonce, json.dumps(obj).encode(), None)


def decrypt(blob: bytes) -> dict:
    return json.loads(aes.decrypt(blob[:12], blob[12:], None))   # raises InvalidTag if corrupted


def recv_exact(conn, n):
    """Read exactly n bytes (TCP is a byte stream, so one recv() may return less)."""
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed the connection")
        buf += chunk
    return buf


def send_frame(conn, payload: bytes):
    conn.sendall(struct.pack("!I", len(payload)) + payload)


def recv_frame(conn) -> bytes:
    (length,) = struct.unpack("!I", recv_exact(conn, 4))
    if not 12 + 16 <= length <= MAX_FRAME:
        raise ValueError(f"invalid frame length {length}")
    return recv_exact(conn, length)


def handle_client(conn, addr):
    tag = f"{addr[0]}:{addr[1]}"
    last_seq, last_ack = -1, None          # used to detect duplicates caused by client retransmission
    conn.settimeout(IDLE_TIMEOUT)
    log(f"[+] {tag} connected")
    try:
        while True:
            try:
                msg = decrypt(recv_frame(conn))
            except InvalidTag:
                log(f"[!] {tag} message failed authentication (corrupted/tampered) -> NACK")
                send_frame(conn, encrypt({"status": "NACK", "reason": "integrity check failed"}))
                continue
            seq, text = msg["seq"], msg["text"]

            if seq == last_seq:                                  # client did not see our ack -> resend it
                log(f"[=] {tag} duplicate seq={seq}, re-sending ack")
                send_frame(conn, last_ack)
                continue
            if text.strip().lower() == "quit":
                log(f"[-] {tag} requested close")
                break

            log(f"[<] {tag} seq={seq} decrypted message: {text!r}")
            last_seq = seq
            reply_text = f"Server received: {text!r} ({len(text)} chars)"
            if MANUAL:                                           # let the server operator type the reply
                with input_lock:
                    reply_text = input(f"Reply to {tag} (Enter = default ACK): ") or reply_text
            last_ack = encrypt({"status": "ACK", "ack_seq": seq, "text": reply_text})
            log(f"[>] {tag} ACK plaintext  : {reply_text!r}")
            log(f"[>] {tag} ACK ciphertext : {last_ack.hex()[:64]}...")
            send_frame(conn, last_ack)
            log(f"[>] {tag} encrypted ACK sent for seq={seq}")
    except socket.timeout:
        log(f"[x] {tag} idle for {IDLE_TIMEOUT}s -> closing")
    except (ConnectionError, ConnectionResetError, BrokenPipeError):
        log(f"[x] {tag} connection lost")
    except (ValueError, KeyError, json.JSONDecodeError) as e:
        log(f"[x] {tag} protocol error: {e}")
    finally:
        conn.close()
        slots.release()
        log(f"[-] {tag} closed")


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((HOST, PORT))
    except OSError as e:
        sys.exit(f"Cannot bind to {HOST}:{PORT} -> {e}")
    srv.listen()
    log(f"Server listening on {HOST}:{PORT} (AES-256-GCM, max {MAX_CLIENTS} clients)")
    try:
        while True:
            conn, addr = srv.accept()
            if not slots.acquire(blocking=False):                # server full
                log(f"[!] {addr[0]}:{addr[1]} rejected: too many clients")
                conn.close()
                continue
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        log("Server shutting down")
    finally:
        srv.close()


if __name__ == "__main__":
    main()
