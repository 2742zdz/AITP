# Offline stand-in for the Google APIs agy calls during and after a login
# (userinfo, loadCodeAssist with a paid tier, fetchAvailableModels,
# fetchLicenses); anything else is a 404. Logs the request line only.
import ssl, socket, threading, sys, time
LOG = "/logs/mock-google.log"
def log(*a):
    with open(LOG, "a") as f: f.write(time.strftime("%H:%M:%S ") + " ".join(map(str, a)) + "\n")
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/certs/leaf.pem", "/certs/leaf.key")
ctx.set_alpn_protocols(["http/1.1"])
def sni(sock, name, c): sock.sni = name
ctx.sni_callback = sni
def handle(raw):
    try:
        s = ctx.wrap_socket(raw, server_side=True)
    except Exception as e:
        log("HANDSHAKE_FAIL", repr(e)); raw.close(); return
    try:
        s.settimeout(10)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = s.recv(65536)
            if not chunk: break
            data += chunk
        line = data.split(b"\r\n", 1)[0].decode(errors="replace")
        host = [l for l in data.split(b"\r\n") if l.lower().startswith(b"host:")]
        log("OK sni=%s alpn=%s req=%s host=%s" % (getattr(s, "sni", None), s.selected_alpn_protocol(), line.split(" ")[0] + " " + line.split(" ")[1].split("?")[0] if " " in line else line, host[0].decode() if host else None))
        path = line.split(" ")[1].split("?")[0] if " " in line else ""
        status, body = b"404 Not Found", b"{}"
        if path == "/oauth2/v2/userinfo":
            status, body = b"200 OK", b'{"id":"100000000000000000001","email":"user@example.invalid","verified_email":true,"name":"Test User","picture":""}'
        elif path.endswith(":loadCodeAssist"):
            status, body = b"200 OK", b'{"currentTier":{"id":"standard-tier","name":"Standard"},"paidTier":{"id":"g1-pro-tier","name":"Google AI Pro"},"allowedTiers":[{"id":"standard-tier","name":"Standard","isDefault":true}],"cloudaicompanionProject":"mock-project-1"}'
        elif path.endswith(":fetchAvailableModels"):
            status, body = b"200 OK", b'{"models":{"gemini-3-flash":{"displayName":"Gemini 3 Flash"}}}'
        elif path.endswith(":fetchLicenses"):
            status, body = b"200 OK", b'{}'
        s.sendall(b"HTTP/1.1 " + status + b"\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
    except Exception as e:
        log("REQ_FAIL", repr(e))
    finally:
        try: s.close()
        except Exception: pass
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 443)); srv.listen(64)
log("listening")
while True:
    c, _ = srv.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
