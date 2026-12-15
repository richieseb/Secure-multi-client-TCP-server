"""
AAT1 - Secure TCP client-server demo UI  ->  run locally with:  streamlit run app.py
It reuses the REAL server.py and client.py code (same AES-256-GCM protocol over TCP sockets).
The server runs in a background thread of this app and the "clients" connect to it over
127.0.0.1:5050, so everything stays inside one machine/container. That is why it also works when
deployed on Streamlit Community Cloud (no outside network access is needed).
"""
import socket, threading, time
import pandas as pd
import streamlit as st
import server, client

HOST, PORT = client.HOST, client.PORT
st.set_page_config(page_title="Secure TCP Client-Server Demo", layout="wide")


def port_free():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((HOST, PORT)); return True
    except OSError:
        return False
    finally:
        s.close()


@st.cache_resource
def start_server():
    """Start server.py's server loop once, in a background thread of this app."""
    if not port_free():
        return "A server is already running on this port (started outside the app)."
    threading.Thread(target=server.main, daemon=True).start()
    time.sleep(0.5)
    return f"Server started by this app on {HOST}:{PORT} (AES-256-GCM, thread per client)."


status = start_server()
ss = st.session_state
ss.setdefault("clients", {}); ss.setdefault("history", [])


def connect(name):
    s = socket.create_connection((HOST, PORT), timeout=5); s.settimeout(3)
    ss.clients[name] = {"sock": s, "seq": 0}


def disconnect(name):
    c = ss.clients.pop(name, None)
    if c:
        try:
            client.send_frame(c["sock"], client.encrypt({"seq": c["seq"] + 1, "text": "quit"}))
        except OSError:
            pass
        c["sock"].close()


def exchange(name, text, mode):
    c = ss.clients[name]; c["seq"] += 1
    frame = client.encrypt({"seq": c["seq"], "text": text})
    wire = frame
    if mode.startswith("Tamper"):
        b = bytearray(frame); b[20] ^= 0x01; wire = bytes(b)
    client.send_frame(c["sock"], wire)
    blob = client.recv_frame(c["sock"])
    reply = client.decrypt(blob)
    note = ""
    if mode.startswith("Duplicate"):
        client.send_frame(c["sock"], wire)                  # pretend the first ACK was lost
        note = " (resent: server returned identical ACK, not processed twice)" if client.recv_frame(c["sock"]) == blob else " (resend: ACK differed!)"
    return frame, blob, reply, note


def send(name, text, mode):
    for attempt in (1, 2):                                   # 2nd attempt = reconnect after idle time-out
        try:
            if name not in ss.clients:
                connect(name)
            frame, blob, reply, note = exchange(name, text, mode)
            ss.history.append({"Time": time.strftime("%H:%M:%S"), "Client": name, "Mode": mode.split(" ")[0],
                               "Plaintext sent": text, "Ciphertext sent (hex)": frame.hex()[:48] + "...",
                               "Ciphertext received (hex)": blob.hex()[:48] + "...",
                               "Server reply (decrypted)": f"{reply.get('status')}: {reply.get('text', reply.get('reason', ''))}{note}"})
            return
        except (ConnectionError, OSError, socket.timeout) as e:
            ss.clients.pop(name, None)
            if attempt == 2:
                st.error(f"Could not deliver: {e}")


st.title("Secure TCP Client-Server Demo (AAT1)")
st.caption("Every message is encrypted with AES-256-GCM on the client, decrypted by the server, and the server's acknowledgment travels back encrypted.")
st.info(status)

left, right = st.columns([1, 1])
with left:
    st.subheader("Client")
    name = st.selectbox("Choose client", ["Client 1", "Client 2", "Client 3"], key="who")
    b1, b2 = st.columns(2)
    if b1.button("Connect", key="connect"):
        try: connect(name)
        except OSError as e: st.error(f"Connection failed: {e}")
    if b2.button("Disconnect", key="disconnect"): disconnect(name)
    st.write("Connected clients: " + (", ".join(ss.clients) or "none"))
    msg = st.text_input("Message to send", "Hello Server, this is a secret message", key="msg")
    mode = st.radio("Scenario", ["Normal", "Tamper (flip 1 bit in transit)", "Duplicate (simulate lost ACK, client resends)"], key="mode")
    if st.button("Send encrypted message", type="primary", key="send"):
        send(name, msg, mode)

with right:
    st.subheader("Server log (live)")
    @st.fragment(run_every=1)
    def log_panel():
        st.code("\n".join(list(server.log_lines)[-22:]) or "(no activity yet)", language=None)
    log_panel()

st.subheader("Message history (what each side saw)")
if ss.history:
    st.dataframe(pd.DataFrame(ss.history[::-1]), hide_index=True)
else:
    st.write("Send a message to see the plaintext, the ciphertext on the wire and the decrypted reply.")
