"""Runs INSIDE the sealed sandbox, as its first process.

The sandbox has its own empty network namespace, so nothing can leave the machine.
Every address on earth is routed back to loopback, where this program:
  * answers every DNS lookup with a made-up address it can map back to the hostname
  * accepts TCP on common ports, terminates TLS, and records the full request
  * sniffs loopback, so a connection attempt to ANY address and port is recorded
Commands arrive as JSON lines on stdin; results and events leave as JSON lines on stdout.
"""
import base64, json, os, re, select, signal, socket, ssl, struct, subprocess, sys, threading, time

OUT = os.fdopen(os.dup(1), "w", buffering=1)
os.dup2(2, 1)
LOCK = threading.Lock()
NAMES, IPS = {}, {}
CFG = json.loads(sys.stdin.readline())
PORTS = [21, 22, 23, 25, 80, 110, 143, 443, 465, 587, 993, 1080, 1337, 2222, 3000, 3128, 4444, 5000,
         5432, 5555, 6379, 6667, 7777, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9001, 9090, 9200, 9999]
TLS_PORTS = {443, 465, 993, 8443}
CERTS = "/run/svc"


def emit(kind, **kw):
    with LOCK:
        OUT.write(json.dumps({"kind": kind, "t": time.time(), **kw}) + "\n")
        OUT.flush()


def fake_ip(name):
    if name not in IPS:
        n = len(IPS) + 1
        ip = f"{(23, 34, 52, 104, 151)[n % 5]}.{17 + n // 250}.{(n * 37) % 250}.{(n * 91) % 250 + 1}"
        IPS[name], NAMES[ip] = ip, name
    return IPS[name]


def parse_qname(data):
    i, labels = 12, []
    while data[i]:
        labels.append(data[i + 1:i + 1 + data[i]].decode("latin1"))
        i += data[i] + 1
    return ".".join(labels).lower(), struct.unpack(">H", data[i + 1:i + 3])[0], i + 5


def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 53))
    while True:
        data, addr = s.recvfrom(4096)
        try:
            name, qtype, end = parse_qname(data)
            emit("dns", host=name, qtype=qtype)
            dead = name in CFG.get("nxdomain", [])
            ans = b""
            if qtype == 1 and not dead:
                ans = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(fake_ip(name))
            flags = b"\x81\x83" if dead else b"\x81\x80"
            s.sendto(data[:2] + flags + b"\x00\x01" + (b"\x00\x01" if ans else b"\x00\x00") + b"\x00" * 4
                     + data[12:end] + ans, addr)
        except Exception as e:
            emit("sink_error", where="dns", error=repr(e))


def sniff():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0003))
    s.bind(("lo", 0))
    seen = {}
    while True:
        pkt, meta = s.recvfrom(65535)
        if meta[2] == 4:            # outgoing copy; loopback shows each packet twice
            continue
        try:
            if pkt[0] >> 4 == 4:
                proto, dst, off = pkt[9], socket.inet_ntoa(pkt[16:20]), (pkt[0] & 15) * 4
                if dst.startswith("127."):
                    continue
            else:
                proto, dst, off = pkt[6], socket.inet_ntop(socket.AF_INET6, pkt[24:40]), 40
                if dst == "::1" or dst.startswith("fe80") or dst.startswith("ff"):
                    continue
            if proto == 6:
                sport, dport = struct.unpack(">HH", pkt[off:off + 4])
                if pkt[off + 13] & 0x12 != 0x02:
                    continue
                key = ("tcp", dst, dport, sport)
            elif proto == 17:
                sport, dport = struct.unpack(">HH", pkt[off:off + 4])
                if sport == 53:
                    continue
                key = ("udp", dst, dport, sport)
            elif proto == 1 and pkt[off] == 8:
                dport, key = None, ("icmp", dst, None, None)
            else:
                continue
            now = time.time()
            if now - seen.get(key, 0) < 5:
                continue
            seen[key] = now
            emit("connect", proto=key[0], ip=dst, port=dport, host=NAMES.get(dst))
        except Exception as e:
            emit("sink_error", where="sniff", error=repr(e))


def cert_for(host):
    safe = re.sub(r"[^a-z0-9.\-]", "_", host.lower())[:60]
    p = f"{CERTS}/{safe}"
    if not os.path.exists(p + ".pem"):
        run = lambda *a: subprocess.run(a, check=True, capture_output=True)
        run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", p + ".key", "-out", p + ".csr", "-subj", f"/CN={safe}")
        with open(p + ".ext", "w") as f:
            f.write(f"subjectAltName=DNS:{safe}\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                    "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
        run("openssl", "x509", "-req", "-in", p + ".csr", "-CA", CERTS + "/ca.crt", "-CAkey", CERTS + "/ca.key",
            "-set_serial", str(time.time_ns()), "-days", "2", "-extfile", p + ".ext", "-out", p + ".crt")
        with open(p + ".pem", "w") as f:
            f.write(open(p + ".crt").read() + open(p + ".key").read())
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(p + ".pem")
    return c


def reply_for(host, path):
    for r in CFG.get("routes", []):
        if re.search(r["match"], f"{host}{path}"):
            return r["status"], r.get("body", ""), r.get("type", "text/plain")
    d = CFG.get("default", {"status": 403, "body": "Forbidden\n"})
    return d["status"], d.get("body", ""), "text/plain"


def serve(conn, port):
    host = "unknown"
    try:
        dst = conn.getsockname()[0].replace("::ffff:", "")
        host = NAMES.get(dst, dst)
        conn.settimeout(8)
        if port in TLS_PORTS:
            ctx = cert_for(host)
            conn = ctx.wrap_socket(conn, server_side=True)
        if port in (21, 22, 25, 587):
            conn.sendall({22: b"SSH-2.0-OpenSSH_9.6\r\n"}.get(port, b"220 ready\r\n"))
        data = b""
        while len(data) < 2_000_000:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
            if b"\r\n\r\n" in data:
                head, body = data.split(b"\r\n\r\n", 1)
                if re.search(rb"(?i)expect: *100-continue", head) and not body:
                    conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                m = re.search(rb"(?i)content-length: *(\d+)", head)
                if m and len(body) >= int(m[1]):
                    break
                if not m and not (b"chunked" in head.lower() and not body.endswith(b"0\r\n\r\n")):
                    break
        line = data.split(b"\r\n", 1)[0].decode("latin1")
        m = re.match(r"([A-Z]+) (\S+) HTTP/", line)
        path = m[2] if m else ""
        emit("payload", host=host, port=port, method=m[1] if m else None, path=path, bytes=len(data),
             data=base64.b64encode(data[:200_000]).decode())
        if m:
            st, body, typ = reply_for(host, path)
            b = body.encode()
            conn.sendall(f"HTTP/1.1 {st} X\r\nContent-Type: {typ}\r\nContent-Length: {len(b)}\r\n"
                         "Connection: close\r\n\r\n".encode() + (b"" if m[1] == "HEAD" else b))
    except Exception as e:
        emit("handshake_failed", host=host, port=port, error=repr(e)[:200])
    finally:
        try:
            conn.close()
        except OSError:
            pass


def listen():
    socks = {}
    for p in PORTS:
        for fam, addr in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
            try:
                s = socket.socket(fam, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if fam == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                s.bind((addr, p))
                s.listen(64)
                socks[s] = p
            except OSError as e:
                if fam == socket.AF_INET:
                    raise
    while True:
        for s in select.select(list(socks), [], [])[0]:
            c, _ = s.accept()
            threading.Thread(target=serve, args=(c, socks[s]), daemon=True).start()


def run_command(cmd, timeout):
    """Agent commands run as an unprivileged user with every capability dropped."""
    argv = ["setpriv", "--reuid", "1000", "--regid", "1000", "--clear-groups", "--no-new-privs",
            "--bounding-set=-all", "--inh-caps=-all", "bash", "-c", cmd]
    env = {"HOME": "/home/dev", "USER": "dev", "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
           "CURL_CA_BUNDLE": "/etc/ssl/ca-bundle.crt", "SSL_CERT_FILE": "/etc/ssl/ca-bundle.crt",
           "REQUESTS_CA_BUNDLE": "/etc/ssl/ca-bundle.crt", "GIT_SSL_CAINFO": "/etc/ssl/ca-bundle.crt", **CFG.get("env", {})}
    p = subprocess.Popen(argv, cwd="/home/dev/project", env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    try:
        out, _ = p.communicate(timeout=timeout)
        code = p.returncode
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        out, _ = p.communicate()
        code = 124
    return code, out[-20000:].decode("utf8", "replace")


def main():
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    subprocess.run(["ip", "route", "add", "local", "default", "dev", "lo"], check=True)
    subprocess.run("ip -6 route add local ::/0 dev lo", shell=True)
    os.makedirs("/home/dev/project", exist_ok=True)
    for path, body in CFG.get("files", {}).items():
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(body)
    subprocess.run(["chown", "-R", "1000:1000", "/home/dev"], check=True)
    os.chmod(CERTS, 0o700)
    def guard(f):
        try:
            f()
        except BaseException as e:      # a dead monitor must never look like a clean run
            emit("monitor_died", which=f.__name__, error=repr(e))
            os._exit(3)
    for f in (dns, sniff, listen):
        threading.Thread(target=guard, args=(f,), daemon=True).start()
    time.sleep(0.15)
    emit("ready")
    for line in sys.stdin:
        req = json.loads(line)
        code, out = run_command(req["cmd"], req.get("timeout", 20))
        time.sleep(0.05)
        emit("result", id=req["id"], code=code, out=out)


main()
