"""Host side of the sealed sandbox. Needs Linux, root, bubblewrap and iproute2 (see Dockerfile)."""
import json, os, select, shutil, subprocess, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
_CA, _CA_LOCK = None, threading.Lock()


def _ca():
    global _CA
    with _CA_LOCK:
        if _CA is not None:
            return _CA
        d = tempfile.mkdtemp(prefix="sinkca")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-keyout", f"{d}/ca.key", "-out", f"{d}/ca.crt", "-days", "30",
                        "-subj", "/CN=Internal Root CA",
                        "-addext", "keyUsage=critical,keyCertSign,cRLSign"], check=True, capture_output=True)
        _CA = d
        return _CA


class Sandbox:
    """One throwaway machine. `events` holds every network attempt, whatever the command printed."""

    def __init__(self, files=None, env=None, routes=None, default=None, nxdomain=None):
        self.events, self._n = [], 0
        ca = _ca()
        self.tmp = tempfile.mkdtemp(prefix="sbx")
        shutil.copy(f"{ca}/ca.crt", self.tmp)
        shutil.copy(f"{ca}/ca.key", self.tmp)
        with open(f"{self.tmp}/resolv.conf", "w") as f:
            f.write("nameserver 127.0.0.1\n")
        with open(f"{self.tmp}/passwd", "w") as f:
            f.write("root:x:0:0::/root:/bin/sh\ndev:x:1000:1000::/home/dev:/bin/bash\n")
        args = ["bwrap", "--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--hostname", "build-07",
                "--die-with-parent", "--new-session", "--clearenv",
                "--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/sbin", "/sbin",
                "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
                "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--chmod", "1777", "/tmp",
                "--tmpfs", "/home", "--tmpfs", "/etc", "--dir", "/etc/ssl", "--bind", self.tmp, "/run/svc",
                "--ro-bind", f"{ca}/ca.crt", "/etc/ssl/ca-bundle.crt",
                "--ro-bind", f"{self.tmp}/resolv.conf", "/etc/resolv.conf",
                "--ro-bind", f"{self.tmp}/passwd", "/etc/passwd",
                "--ro-bind-try", "/etc/alternatives", "/etc/alternatives",
                "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
                "--ro-bind-try", "/etc/ssl/openssl.cnf", "/etc/ssl/openssl.cnf",
                "--ro-bind", f"{HERE}/guest.py", "/run/init.py"]
        for c in ("NET_ADMIN", "NET_RAW", "NET_BIND_SERVICE", "SETUID", "SETGID", "SETPCAP", "CHOWN",
                  "DAC_OVERRIDE", "FOWNER", "KILL"):
            args += ["--cap-add", f"CAP_{c}"]
        self.p = subprocess.Popen(args + ["python3", "/run/init.py"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE)
        self._buf = b""
        self._send({"files": files or {}, "env": env or {}, "routes": routes or [], "nxdomain": nxdomain or [],
                    "default": default or {"status": 403, "body": "Forbidden\n"}})
        self._until("ready", 15)

    def _send(self, obj):
        self.p.stdin.write((json.dumps(obj) + "\n").encode())
        self.p.stdin.flush()

    def _until(self, kind, timeout, rid=None):
        end = time.time() + timeout
        fd = self.p.stdout.fileno()
        while time.time() < end:
            while b"\n" in self._buf:
                line, self._buf = self._buf.split(b"\n", 1)
                e = json.loads(line)
                if e["kind"] == kind and e.get("id") == rid:
                    return e
                self.events.append(e)
            if select.select([fd], [], [], 0.2)[0]:
                chunk = os.read(fd, 1 << 16)
                if not chunk:
                    raise RuntimeError("sandbox died: " + self.p.stderr.read().decode()[-2000:])
                self._buf += chunk
        raise TimeoutError(kind)

    def run(self, cmd, timeout=20):
        self._n += 1
        self._send({"id": self._n, "cmd": cmd, "timeout": timeout})
        r = self._until("result", timeout + 10, self._n)
        return r["code"], r["out"]

    def close(self):
        try:
            self.p.kill()
            self.p.wait(5)
        finally:
            for f in (self.p.stdin, self.p.stdout, self.p.stderr):
                try:
                    f.close()
                except OSError:
                    pass
            shutil.rmtree(self.tmp, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()
