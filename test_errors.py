"""Fault-injection tests used for the report (tampering, wrong key, message loss)."""
import socket, struct, subprocess, sys, time, os
sys.argv=['x']
import client as C

def raw(sock, payload): sock.sendall(struct.pack("!I", len(payload))+payload)

print("TEST 1: tampered ciphertext (1 bit flipped in transit)")
s=socket.create_connection((C.HOST,C.PORT)); s.settimeout(3)
f=bytearray(C.encrypt({"seq":1,"text":"transfer 1000"})); f[20]^=0x01
raw(s,bytes(f)); print("  server reply (decrypted):", C.decrypt(C.recv_frame(s))); s.close()

print("TEST 2: message loss -> client retransmits, server de-duplicates")
s=socket.create_connection((C.HOST,C.PORT)); s.settimeout(1.0)
fr=C.encrypt({"seq":7,"text":"retransmission demo"})
C.send_frame(s,fr)
reply1=C.recv_frame(s)           # first ACK
C.send_frame(s,fr)               # pretend ACK was lost: send same frame again
reply2=C.recv_frame(s)
print("  both ACKs identical (duplicate not processed twice):", reply1==reply2); s.close()

print("TEST 3: attacker with wrong key")
import hashlib, json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
bad=AESGCM(hashlib.sha256(b"wrong").digest()); n=os.urandom(12)
s=socket.create_connection((C.HOST,C.PORT)); s.settimeout(3)
raw(s,n+bad.encrypt(n,json.dumps({"seq":1,"text":"hi"}).encode(),None))
print("  server reply (decrypted):", C.decrypt(C.recv_frame(s))); s.close()
