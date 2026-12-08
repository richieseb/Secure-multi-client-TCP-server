"""
AAT1 - Secure TCP client
------------------------
* Connects to the server over TCP (retries with back-off if the server is unreachable).
* Encrypts each text message with AES-256-GCM before sending.
* Waits for the server's encrypted ACK, decrypts it and prints it.
* Message loss: if no ACK arrives before the timeout the message is re-sent (same seq number,
  so the server can detect duplicates).

Usage:  python client.py                      (interactive, type 'quit' to exit)
        python client.py "hello" "second msg"  (send given messages and exit)
"""
import hashlib, json, os, socket, struct, sys, time
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST, PORT = "127.0.0.1", 5050
CONNECT_RETRIES, ACK_TIMEOUT, SEND_RETRIES = 3, 3.0, 3

PASSPHRASE = os.environ.get("AAT1_SECRET", "cns-aat1-shared-secret")
KEY = hashlib.pbkdf2_hmac("sha256", PASSPHRASE.encode(), b"aat1-salt", 200_000, dklen=32)
aes = AESGCM(KEY)


def encrypt(obj: dict) -> bytes:
    nonce = os.urandom(12)
    return nonce + aes.encrypt(nonce, json.dumps(obj).encode(), None)


def decrypt(blob: bytes) -> dict:
    return json.loads(aes.decrypt(blob[:12], blob[12:], None))


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("server closed the connection")
        buf += chunk
    return buf


def send_frame(sock, payload: bytes):
    sock.sendall(struct.pack("!I", len(payload)) + payload)


def recv_frame(sock) -> bytes:
    (length,) = struct.unpack("!I", recv_exact(sock, 4))
    if not 28 <= length <= 64 * 1024:
        raise ValueError(f"invalid frame length {length}")
    return recv_exact(sock, length)


def connect():
    for attempt in range(1, CONNECT_RETRIES + 1):
        try:
            s = socket.create_connection((HOST, PORT), timeout=5)
            s.settimeout(ACK_TIMEOUT)
            print(f"Connected to {HOST}:{PORT}")
            return s
        except (ConnectionRefusedError, socket.timeout, OSError) as e:
            wait = 2 ** (attempt - 1)
            print(f"Connection attempt {attempt}/{CONNECT_RETRIES} failed: {e}")
            if attempt < CONNECT_RETRIES:
                print(f"  retrying in {wait}s ...")
                time.sleep(wait)
    sys.exit("Could not reach the server. Giving up.")


def send_message(sock, seq, text):
    """Send one encrypted message and wait for the encrypted ACK (stop-and-wait ARQ)."""
    frame = encrypt({"seq": seq, "text": text})
    print(f"  plaintext : {text!r}")
    print(f"  ciphertext: {frame.hex()[:64]}...")
    for attempt in range(1, SEND_RETRIES + 1):
        try:
            send_frame(sock, frame)
            blob = recv_frame(sock)
            print(f"  received ciphertext: {blob.hex()[:64]}...")
            reply = decrypt(blob)
            if reply.get("status") == "ACK" and reply.get("ack_seq") == seq:
                print(f"  ACK (decrypted): {reply['text']}")
                return True
            print(f"  server said {reply} -> resending")
        except socket.timeout:
            print(f"  no ACK within {ACK_TIMEOUT}s (attempt {attempt}/{SEND_RETRIES}) -> resending")
        except InvalidTag:
            print("  ACK failed authentication -> discarded, resending")
    print("  message could NOT be delivered")
    return False


def main():
    msgs = sys.argv[1:]
    sock = connect()
    seq = 0
    try:
        if msgs:
            for m in msgs:
                seq += 1
                print(f"\nMessage {seq}")
                send_message(sock, seq, m)
            send_frame(sock, encrypt({"seq": seq + 1, "text": "quit"}))
        else:
            while True:
                m = input("\nEnter message (quit to exit): ")
                seq += 1
                if m.strip().lower() == "quit":
                    send_frame(sock, encrypt({"seq": seq, "text": "quit"}))
                    break
                send_message(sock, seq, m)
    except (ConnectionError, BrokenPipeError, ConnectionResetError) as e:
        print(f"Connection lost: {e}")
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()
        print("Client closed.")


if __name__ == "__main__":
    main()
