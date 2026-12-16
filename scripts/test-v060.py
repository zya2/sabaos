#!/usr/bin/env python3
"""Boot SabaOS v0.6.0 in QEMU and verify the four v0.6.0 features.

  Phase A: admin HTTPS (301 from plain HTTP, Secure cookie), virtual
           hosts (Host routing, unknown->default, disabled->503,
           PHP-off->403, per-site open_basedir isolation, SNI cert
           selection, per-site backup/deploy, delete keep-files),
           ACME against a local mock ACME server (RFC 8555 subset:
           directory/nonce/account/order/HTTP-01 challenge fetch/
           finalize with openssl-signed CSR/cert download/install).
  Phase B: reboot same disk: sites/settings/cert persist, ACME
           auto-renewal at boot (mock cert is 20 days, i.e. inside
           the 30-day renewal window), ACME failure message.
  Phase C: GUI installer onto a blank virtio disk (+ too-small disk
           refusal, boot disk blocked), then boot the installed
           disk alone: site/counter/site/settings/admin all copied.
  Phase D: GUI installer onto a blank SATA (AHCI) disk, boot it alone.

Real Let's Encrypt issuance is NOT tested here (no public domain /
port 80); the mock exercises the same client code path end to end.
Staging-first guidance is in README.md.

Usage: python3 scripts/test-v060.py [--image build/sabaos-v0.7.0.img]
Requires: qemu-system-x86_64, OVMF, openssl, Pillow (screenshots).
"""

import base64
import hashlib
import http.client
import http.server
import io
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def arg(name: str, default: str) -> str:
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


SITE_PORT = int(arg("--site-port", "18100"))
ADMIN_PORT = int(arg("--admin-port", "18101"))
HTTPS_PORT = int(arg("--https-port", "18102"))
IMAGE = Path(arg("--image", str(ROOT / "build/sabaos-v0.7.0.img")))

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""),
          flush=True)


def request(port, method, path, body=None, headers=None, timeout=30, https=False,
            sni=None):
    if https:
        conn = http.client.HTTPSConnection(
            "127.0.0.1", port, timeout=timeout,
            context=ssl._create_unverified_context())
        if sni:
            # http.client uses the host for SNI; override by connecting
            # manually would lose Host control, so set server_hostname
            # via a wrapped socket instead.
            raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
            conn.sock = ssl._create_unverified_context().wrap_socket(
                raw, server_hostname=sni)
    else:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, hdrs, data


def site_get(path="/", host=None):
    headers = {"Host": host} if host else {}
    return request(SITE_PORT, "GET", path, headers=headers)


def peer_cert(sni: str):
    ctx = ssl._create_unverified_context()
    with socket.create_connection(("127.0.0.1", HTTPS_PORT), timeout=15) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            der = tls.getpeercert(binary_form=True)
    digest = hashlib.sha256(der).hexdigest().upper()
    fp = ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))
    return fp, der


def cert_text(der: bytes, tmp: Path) -> str:
    p = tmp / "peer.der"
    p.write_bytes(der)
    out = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-in", str(p), "-noout",
         "-subject", "-issuer", "-ext", "subjectAltName"],
        capture_output=True, text=True)
    return out.stdout + out.stderr


class Admin:
    """Admin client, HTTPS by default (v0.6.0), scheme auto-flip."""

    def __init__(self):
        self.cookie = None
        self.csrf = None
        self.https = True
        self.last_set_cookie = ""

    def req(self, method, path, body=None, headers=None):
        h = dict(headers or {})
        if self.cookie:
            h["Cookie"] = self.cookie
        for attempt in range(2):
            try:
                status, hdrs, data = request(
                    ADMIN_PORT, method, path, body, h, https=self.https)
            except (OSError, http.client.HTTPException):
                if attempt == 0:
                    self.https = not self.https
                    continue
                raise
            if status == 301 and hdrs.get("location", "").startswith("https://") \
                    and not self.https and attempt == 0:
                self.https = True
                continue
            return status, hdrs, data

    def login(self, pin):
        body = urllib.parse.urlencode({"pin": pin}).encode()
        status, hdrs, data = self.req(
            "POST", "/login", body,
            {"Content-Type": "application/x-www-form-urlencoded"})
        sc = hdrs.get("set-cookie", "")
        self.last_set_cookie = sc
        if sc:
            self.cookie = sc.split(";")[0]
        return status, data

    def refresh_csrf(self, path="/settings"):
        status, _, data = self.req("GET", path)
        m = re.search(rb'name="_csrf" value="([0-9a-f]+)"', data)
        self.csrf = m.group(1).decode() if m else None
        return status, data.decode("utf-8", "replace")

    def post_form(self, path, fields):
        fields = {"_csrf": self.csrf, **fields}
        return self.req("POST", path, urllib.parse.urlencode(fields).encode(),
                        {"Content-Type": "application/x-www-form-urlencoded"})

    def upload(self, path, fields, files):
        boundary = "----sabaosv060test"
        out = io.BytesIO()
        fields = {"_csrf": self.csrf, **fields}
        for k, v in fields.items():
            out.write(f"--{boundary}\r\nContent-Disposition: form-data; "
                      f"name=\"{k}\"\r\n\r\n{v}\r\n".encode())
        for field, filename, data in files:
            out.write(f"--{boundary}\r\nContent-Disposition: form-data; "
                      f"name=\"{field}\"; filename=\"{filename}\"\r\n"
                      "Content-Type: application/octet-stream\r\n\r\n".encode())
            out.write(data)
            out.write(b"\r\n")
        out.write(f"--{boundary}--\r\n".encode())
        return self.req("POST", path, out.getvalue(),
                        {"Content-Type": f"multipart/form-data; boundary={boundary}"})


FORM = {
    "hostname": "sabaos", "network_mode": "dhcp",
    "static_ip": "192.168.1.100", "static_prefix": "24",
    "static_gateway": "192.168.1.1", "static_dns": "1.1.1.1",
    "http_port": "80", "https_port": "443", "admin_port": "8080",
    "https_enabled": "1",
    "php_engine": "fastcgi", "php_workers": "4", "php_recycle": "500",
    "php_timeout": "30", "max_body_mb": "8", "opcache": "1",
    "index_files": "index.php,index.html", "access_log": "1",
    "admin_enabled": "1", "admin_https": "1", "admin_session_minutes": "60",
    "timezone": "Asia/Tokyo", "gui_dim_minutes": "3",
    "backup_retention": "10", "ntp_enabled": "1",
    "ntp_server": "ntp.nict.jp",
    "acme_email": "", "acme_directory_kind": "production",
    "acme_directory_custom": "", "acme_auto_renew": "1",
}


def save_settings(admin: Admin, **changes):
    for k, v in changes.items():
        if v is None:
            FORM.pop(k, None)
        else:
            FORM[k] = str(v)
    return admin.post_form("/settings/save", dict(FORM))


# ------------------------------------------------------------ mock ACME ----

def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class MockAcme:
    """Minimal RFC 8555 server: enough to exercise the SabaOS client.

    Does not verify JWS signatures (that is Let's Encrypt's job and
    cannot be tested without a public domain), but records the JWS
    shape, validates the HTTP-01 challenge by fetching it from the
    guest through the hostfwd port exactly like a CA would, and
    signs the CSR with a local test CA via openssl.
    """

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.ca_pem = tmp / "mock-ca.pem"
        self.ca_key = tmp / "mock-ca.key"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(self.ca_key), "-out", str(self.ca_pem),
             "-days", "3650", "-subj", "/CN=SabaOS Mock ACME CA"],
            check=True, capture_output=True)
        self.orders = 0
        self.accounts = 0
        self.challenge_fetches = []  # (domain, token, ok)
        self.jws_algs = []
        self.account_contact = None
        self.cert_days = 20  # inside the 30-day renewal window
        self._nonce = 0
        self._authz = {}   # id -> {domain, token, status}
        self._orders = {}  # id -> {authz ids, status, cert pem}
        self._lock = threading.Lock()
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.port = self.server.server_address[1]
        self.base_guest = f"http://10.0.2.2:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self):
        self.thread.start()
        print(f"mock ACME on 127.0.0.1:{self.port} (guest: {self.base_guest})")

    def stop(self):
        self.server.shutdown()

    def _handler(self):
        mock = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _send(self, status, body: bytes, ctype="application/json",
                      extra=None):
                with mock._lock:
                    mock._nonce += 1
                    nonce = f"nonce-{mock._nonce}"
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Replay-Nonce", nonce)
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _json(self, status, obj, extra=None):
                self._send(status, json.dumps(obj).encode(), extra=extra)

            def _jws_payload(self):
                length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(length) if length else b"{}"
                jws = json.loads(raw)
                protected = json.loads(b64url_decode(jws["protected"]))
                mock.jws_algs.append(protected.get("alg"))
                payload_b64 = jws.get("payload", "")
                payload = json.loads(b64url_decode(payload_b64)) if payload_b64 else {}
                return protected, payload

            def do_HEAD(self):
                self._send(200, b"")

            def do_GET(self):
                if self.path == "/directory":
                    b = mock.base_guest
                    self._json(200, {
                        "newNonce": f"{b}/new-nonce",
                        "newAccount": f"{b}/new-account",
                        "newOrder": f"{b}/new-order",
                    })
                elif self.path == "/new-nonce":
                    self._send(204, b"")
                else:
                    self._json(404, {"type": "urn:ietf:params:acme:error:malformed",
                                     "detail": "unknown path"})

            def do_POST(self):
                path = self.path
                if path == "/new-account":
                    _prot, payload = self._jws_payload()
                    mock.accounts += 1
                    mock.account_contact = payload.get("contact")
                    self._json(201, {"status": "valid"},
                               {"Location": f"{mock.base_guest}/account/1"})
                elif path == "/new-order":
                    _prot, payload = self._jws_payload()
                    mock.orders += 1
                    oid = str(mock.orders)
                    authz_ids = []
                    for i, ident in enumerate(payload.get("identifiers", [])):
                        aid = f"{oid}-{i}"
                        token = f"tok-{oid}-{i}-" + "x" * 24
                        mock._authz[aid] = {
                            "domain": ident["value"], "token": token,
                            "status": "pending",
                        }
                        authz_ids.append(aid)
                    mock._orders[oid] = {"authz": authz_ids, "status": "pending",
                                         "cert": None}
                    b = mock.base_guest
                    self._json(201, {
                        "status": "pending",
                        "identifiers": payload.get("identifiers", []),
                        "authorizations": [f"{b}/authz/{a}" for a in authz_ids],
                        "finalize": f"{b}/finalize/{oid}",
                    }, {"Location": f"{b}/order/{oid}"})
                elif path.startswith("/authz/"):
                    self._jws_payload()
                    aid = path.split("/")[-1]
                    a = mock._authz[aid]
                    self._json(200, {
                        "status": a["status"],
                        "identifier": {"type": "dns", "value": a["domain"]},
                        "challenges": [{
                            "type": "http-01", "token": a["token"],
                            "url": f"{mock.base_guest}/challenge/{aid}",
                            "status": a["status"],
                        }],
                    })
                elif path.startswith("/challenge/"):
                    self._jws_payload()
                    aid = path.split("/")[-1]
                    a = mock._authz[aid]
                    # Validate like a real CA: fetch the token over
                    # plain HTTP with the domain as Host.
                    ok = False
                    try:
                        status, _h, data = request(
                            SITE_PORT, "GET",
                            f"/.well-known/acme-challenge/{a['token']}",
                            headers={"Host": a["domain"]}, timeout=20)
                        ok = status == 200 and \
                            data.decode().startswith(a["token"] + ".")
                    except OSError:
                        ok = False
                    mock.challenge_fetches.append((a["domain"], a["token"], ok))
                    a["status"] = "valid" if ok else "invalid"
                    self._json(200, {"type": "http-01", "status": a["status"],
                                     "token": a["token"],
                                     "url": f"{mock.base_guest}/challenge/{aid}"})
                elif path.startswith("/finalize/"):
                    _prot, payload = self._jws_payload()
                    oid = path.split("/")[-1]
                    csr_der = b64url_decode(payload["csr"])
                    cert_pem = mock._sign_csr(csr_der, oid)
                    order = mock._orders[oid]
                    order["cert"] = cert_pem
                    order["status"] = "valid"
                    self._json(200, {
                        "status": "valid",
                        "certificate": f"{mock.base_guest}/cert/{oid}",
                        "finalize": f"{mock.base_guest}/finalize/{oid}",
                        "authorizations": [
                            f"{mock.base_guest}/authz/{a}" for a in order["authz"]],
                    })
                elif path.startswith("/order/"):
                    self._jws_payload()
                    oid = path.split("/")[-1]
                    order = mock._orders[oid]
                    body = {"status": order["status"],
                            "finalize": f"{mock.base_guest}/finalize/{oid}",
                            "authorizations": [
                                f"{mock.base_guest}/authz/{a}"
                                for a in order["authz"]]}
                    if order["cert"]:
                        body["certificate"] = f"{mock.base_guest}/cert/{oid}"
                    self._json(200, body)
                elif path.startswith("/cert/"):
                    self._jws_payload()
                    oid = path.split("/")[-1]
                    pem = mock._orders[oid]["cert"]
                    self._send(200, pem.encode(),
                               ctype="application/pem-certificate-chain")
                else:
                    self._json(404, {"type": "urn:ietf:params:acme:error:malformed",
                                     "detail": "unknown path"})

        return Handler

    def _sign_csr(self, csr_der: bytes, oid: str) -> str:
        csr = self.tmp / f"csr-{oid}.der"
        csr.write_bytes(csr_der)
        text = subprocess.run(
            ["openssl", "req", "-inform", "DER", "-in", str(csr),
             "-noout", "-text"], capture_output=True, text=True).stdout
        sans = sorted(set(re.findall(r"DNS:([A-Za-z0-9.\-]+)", text)))
        ext = self.tmp / f"ext-{oid}.cnf"
        ext.write_text("subjectAltName=" +
                       ",".join(f"DNS:{d}" for d in sans) + "\n")
        leaf = self.tmp / f"leaf-{oid}.pem"
        subprocess.run(
            ["openssl", "x509", "-req", "-inform", "DER", "-in", str(csr),
             "-CA", str(self.ca_pem), "-CAkey", str(self.ca_key),
             "-CAcreateserial", "-days", str(self.cert_days),
             "-extfile", str(ext), "-out", str(leaf)],
            check=True, capture_output=True)
        return leaf.read_text() + self.ca_pem.read_text()


# ------------------------------------------------------------------ QEMU ---

def find_ovmf() -> tuple[Path, Path]:
    for code, vars_template in [
        (Path("/usr/share/OVMF/OVMF_CODE_4M.fd"), Path("/usr/share/OVMF/OVMF_VARS_4M.fd")),
        (Path.home() / "workspace/.tools-root/usr/share/OVMF/OVMF_CODE_4M.fd",
         Path.home() / "workspace/.tools-root/usr/share/OVMF/OVMF_VARS_4M.fd"),
        (Path("/usr/share/OVMF/OVMF_CODE.fd"), Path("/usr/share/OVMF/OVMF_VARS.fd")),
    ]:
        if code.exists() and vars_template.exists():
            return code, vars_template
    raise SystemExit("OVMF firmware not found")


def boot(image: Path, vars_file: Path, serial: Path, extra_drives=(),
         gui=False, monitor_path=None, qmp_path=None, boot_drive="virtio"):
    code, _ = find_ovmf()
    if boot_drive == "sata":
        drives = ["-device", "ich9-ahci,id=ahci0",
                  "-drive", f"file={image},format=raw,if=none,id=bootdisk",
                  "-device", "ide-hd,drive=bootdisk,bus=ahci0.0"]
    else:
        drives = ["-drive", f"file={image},format=raw,if=virtio"]
    devices = []
    if gui:
        devices = ["-vga", "std",
                   "-device", "qemu-xhci,id=xhci",
                   "-device", "usb-tablet,bus=xhci.0",
                   "-device", "usb-kbd,bus=xhci.0"]
    return subprocess.Popen(
        ["qemu-system-x86_64", "-machine", "pc", "-m", "512", "-smp", "2",
         "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
         "-drive", f"if=pflash,format=raw,file={vars_file}",
         *drives, *extra_drives,
         "-netdev", (f"user,id=net0,hostfwd=tcp::{SITE_PORT}-:80,"
                     f"hostfwd=tcp::{ADMIN_PORT}-:8080,"
                     f"hostfwd=tcp::{HTTPS_PORT}-:443"),
         "-device", "virtio-net-pci,netdev=net0",
         "-device", "virtio-rng-pci",
         *devices,
         "-serial", f"file:{serial}",
         "-display", "none",
         "-monitor", f"unix:{monitor_path},server,nowait" if monitor_path else "none",
         *([ "-qmp", f"unix:{qmp_path},server,nowait"] if qmp_path else []),
         ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)


def wait_site(proc, serial: Path, timeout=240):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise SystemExit(
                f"QEMU exited early; serial:\n{serial.read_text(errors='replace')[-3000:]}")
        try:
            status, _, data = site_get("/", host="localhost")
            if status in (200, 301):
                return status, data
        except OSError:
            pass
        time.sleep(2)
    raise SystemExit(
        f"site did not come up; serial:\n{serial.read_text(errors='replace')[-3000:]}")


def read_pin(serial: Path, timeout=60) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        pins = re.findall(r"PIN: (\d{6})", serial.read_text(errors="replace"))
        if pins:
            return pins[-1]
        time.sleep(1)
    raise SystemExit("admin PIN not found in serial log")


def wait_serial(serial: Path, needle: str, timeout=120) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if needle in serial.read_text(errors="replace"):
            return True
        time.sleep(1)
    return False


class Monitor:
    def __init__(self, path: Path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(15)
        self.sock.connect(str(path))
        self.buf = b""
        self._read_prompt()

    def _read_prompt(self) -> str:
        while b"(qemu)" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            self.buf += chunk
        out, _, rest = self.buf.partition(b"(qemu)")
        self.buf = rest
        return out.decode("utf-8", "replace")

    def cmd(self, command: str) -> str:
        self.sock.sendall(command.encode() + b"\n")
        return self._read_prompt()

    def screendump(self, path: Path) -> None:
        if path.exists():
            path.unlink()
        self.cmd(f"screendump {path}")
        for _ in range(50):
            if path.exists() and path.stat().st_size > 0:
                return
            time.sleep(0.1)
        raise RuntimeError(f"screendump did not produce {path}")


class Qmp:
    def __init__(self, path: Path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(15)
        self.sock.connect(str(path))
        self.file = self.sock.makefile("rwb")
        self.file.readline()
        self.execute("qmp_capabilities")

    def execute(self, command: str, arguments: dict | None = None):
        msg = {"execute": command}
        if arguments:
            msg["arguments"] = arguments
        self.file.write(json.dumps(msg).encode() + b"\n")
        self.file.flush()
        while True:
            line = self.file.readline()
            if not line:
                raise RuntimeError("QMP connection closed")
            reply = json.loads(line)
            if "return" in reply or "error" in reply:
                return reply

    def _abs(self, x, y, w=1280, h=800):
        self.execute("input-send-event", {"events": [
            {"type": "abs", "data": {"axis": "x", "value": round(x * 32767 / w)}},
            {"type": "abs", "data": {"axis": "y", "value": round(y * 32767 / h)}},
        ]})

    def click(self, x, y):
        self._abs(x, y)
        time.sleep(0.5)
        self.execute("input-send-event", {"events": [
            {"type": "btn", "data": {"button": "left", "down": True}}]})
        time.sleep(0.3)
        self.execute("input-send-event", {"events": [
            {"type": "btn", "data": {"button": "left", "down": False}}]})
        time.sleep(0.5)

    def hold(self, x, y, seconds=3.8):
        self._abs(x, y)
        time.sleep(0.5)
        self.execute("input-send-event", {"events": [
            {"type": "btn", "data": {"button": "left", "down": True}}]})
        time.sleep(seconds)
        self.execute("input-send-event", {"events": [
            {"type": "btn", "data": {"button": "left", "down": False}}]})
        time.sleep(0.5)


def save_shot(mon: Monitor, work: Path, docs_name: str):
    from PIL import Image
    shot = work / (docs_name + ".ppm")
    mon.screendump(shot)
    docs = ROOT / "docs"
    docs.mkdir(exist_ok=True)
    Image.open(shot).convert("RGB").save(docs / f"{docs_name}.png")
    print(f"  screenshot saved: {docs / (docs_name + '.png')}")


def fresh_image(tmp: Path, name="disk.img") -> Path:
    image = tmp / name
    subprocess.run(["cp", "--sparse=always", str(IMAGE), str(image)], check=True)
    return image


def fresh_vars(tmp: Path, name="OVMF_VARS.fd") -> Path:
    _, template = find_ovmf()
    vars_file = tmp / name
    shutil.copyfile(template, vars_file)
    return vars_file


# --------------------------------------------------------------- phase A ---

BLOG_INDEX = b"""<?php
echo "BLOG-SITE root=" . $_SERVER['DOCUMENT_ROOT'] . " name=" . $_SERVER['SERVER_NAME']
   . " site=" . ($_SERVER['SABAOS_SITE'] ?? '');
"""
BLOG_PROBE = b"""<?php
function try_read($p) { $c = @file_get_contents($p); return $c === false ? 'blocked' : 'READ:' . substr($c, 0, 40); }
echo "shop=" . try_read('/www/sites/shop/secret.php') . "\\n";
echo "default=" . try_read('/www/index.php') . "\\n";
echo "counter=" . try_read('/data/counter.txt') . "\\n";
echo "ownwrite=" . (@file_put_contents('/data/sites/blog/x.txt', 'mine') !== false ? 'ok' : 'fail') . "\\n";
echo "otherwrite=" . (@file_put_contents('/data/evil.txt', 'x') !== false ? 'WROTE' : 'blocked') . "\\n";
session_start(); $_SESSION['v'] = 42;
echo "session=" . $_SESSION['v'] . "\\n";
echo "basedir=" . ini_get('open_basedir') . "\\n";
"""


def phase_a(tmp: Path, mock: MockAcme):
    print("\n== Phase A: admin HTTPS + virtual hosts + ACME mock ==")
    image = fresh_image(tmp)
    vars_file = fresh_vars(tmp)
    serial = tmp / "serial-a.log"
    serial.touch()
    proc = boot(image, vars_file, serial)
    try:
        status, data = wait_site(proc, serial)
        body = data.decode("utf-8", "replace")
        check("A default site 200 + version", status == 200 and "SabaOS v0.7.0" in body,
              f"status={status}")

        # Admin HTTPS: plain HTTP redirects, login cookie is Secure.
        status, hdrs, data = request(ADMIN_PORT, "GET", "/")
        check("A plain HTTP admin -> 301 to https",
              status == 301 and hdrs.get("location", "").startswith("https://"),
              f"status={status} loc={hdrs.get('location')}")
        pin = read_pin(serial)
        admin = Admin()
        status, _ = admin.login(pin)
        check("A admin HTTPS login", status in (200, 303) and admin.https,
              f"status={status}")
        check("A session cookie Secure+HttpOnly+SameSite",
              "Secure" in admin.last_set_cookie
              and "HttpOnly" in admin.last_set_cookie
              and "SameSite=Strict" in admin.last_set_cookie,
              admin.last_set_cookie[:80])
        status, settings_html = admin.refresh_csrf()
        check("A settings page: admin HTTPS + ACME + installer note",
              status == 200 and "管理画面HTTPS" in settings_html
              and "Let's Encrypt" in settings_html
              and "インストーラー" in settings_html
              and "staging" in settings_html)

        # ACME settings first (mock directory), then sites.
        status, _, _ = save_settings(
            admin, acme_email="test@example.test",
            acme_directory_kind="custom",
            acme_directory_custom=f"{mock.base_guest}/directory")
        check("A ACME settings saved (custom mock directory)",
              status in (200, 303), f"status={status}")

        def add_site(sid, host, php, https_mode):
            fields = {"id": sid, "hostnames": host, "https_mode": https_mode}
            if php:
                fields["php_enabled"] = "1"
            return admin.post_form("/sites/add", fields)

        for sid, host, php, mode in [
                ("blog", "blog.example.test", True, "self-signed"),
                ("shop", "shop.example.test", False, "inherit")]:
            status, _, data = add_site(sid, host, php, mode)
            check(f"A add site {sid}", status in (200, 303), f"status={status}")

        status, sites_html = admin.refresh_csrf("/sites")
        check("A sites page lists blog+shop",
              "blog.example.test" in sites_html and "shop.example.test" in sites_html)
        docs = ROOT / "docs"
        docs.mkdir(exist_ok=True)
        redacted = re.sub(r'name="_csrf" value="[0-9a-f]+"',
                          'name="_csrf" value="REDACTED"', sites_html)
        (docs / "admin.html").write_text(redacted)
        print(f"  admin HTML saved: {docs / 'admin.html'}")

        # Per-site content.
        uploads = [
            ("blog", "index.php", BLOG_INDEX),
            ("blog", "probe.php", BLOG_PROBE),
            ("blog", "secret.php", b"<?php echo 'BLOG-SECRET';"),
            ("shop", "index.html", b"<h1>SHOP-SITE</h1>"),
            ("shop", "secret.php", b"<?php echo 'SHOP-SECRET-SOURCE';"),
        ]
        for sid, name, content in uploads:
            status, _, _ = admin.upload(
                "/upload", {"dir": "", "site": sid}, [("files", name, content)])
            assert status in (200, 303), (sid, name, status)
        check("A per-site uploads", True)

        status, _, data = site_get("/", host="blog.example.test")
        check("A Host routing blog",
              status == 200 and b"BLOG-SITE" in data
              and b"root=/www/sites/blog" in data
              and b"name=blog.example.test" in data
              and b"site=blog" in data, data[:160].decode("utf-8", "replace"))
        status, _, data = site_get("/", host="BLOG.Example.Test:80")
        check("A Host routing case-insensitive + port strip",
              status == 200 and b"BLOG-SITE" in data)
        status, _, data = site_get("/", host="shop.example.test")
        check("A Host routing shop", status == 200 and b"SHOP-SITE" in data)
        status, _, data = site_get("/", host="unknown.example.test")
        check("A unknown host -> default site",
              status == 200 and "SabaOS（鯖OS）".encode() in data)
        status, _, _ = site_get("/sites/blog/index.php", host="localhost")
        check("A default host cannot reach /sites/<id>/", status == 404,
              f"status={status}")
        status, _, data = site_get("/secret.php", host="shop.example.test")
        check("A PHP-off site .php -> 403, source hidden",
              status == 403 and b"SHOP-SECRET-SOURCE" not in data,
              f"status={status}")

        # Probe repeatedly: isolation must hold on every worker,
        # not just the first (shared-worker basedir leak regression).
        probes = []
        for _ in range(6):
            site_get("/", host="localhost")  # mix default-site traffic
            _st, _h, _d = site_get("/probe.php", host="blog.example.test")
            probes.append(_d.decode("utf-8", "replace"))
        probe = probes[-1]
        check("A per-site open_basedir isolation (x6, mixed traffic)",
              all("shop=blocked" in pr and "default=blocked" in pr
                  and "counter=blocked" in pr and "ownwrite=ok" in pr
                  and "otherwrite=blocked" in pr and "session=42" in pr
                  and "/www/sites/blog" in pr for pr in probes),
              probe.replace("\n", " | "))

        # SNI cert selection.
        fp_blog, der_blog = peer_cert("blog.example.test")
        fp_default, der_default = peer_cert("localhost")
        fp_shop, _ = peer_cert("shop.example.test")
        blog_cert = cert_text(der_blog, tmp)
        check("A SNI blog cert (own self-signed, SAN=blog)",
              fp_blog != fp_default and "blog.example.test" in blog_cert,
              blog_cert.replace("\n", " ")[:160])
        check("A SNI shop (inherit) = default cert", fp_shop == fp_default)

        # Disabled site -> 503, re-enable -> 200.
        admin.refresh_csrf("/sites")
        status, _, _ = admin.post_form("/sites/toggle", {"id": "blog"})
        status2, _, _ = site_get("/", host="blog.example.test")
        check("A disabled site -> 503", status2 == 503, f"status={status2}")
        admin.refresh_csrf("/sites")
        admin.post_form("/sites/toggle", {"id": "blog"})
        status2, _, data = site_get("/", host="blog.example.test")
        check("A re-enabled site -> 200", status2 == 200 and b"BLOG-SITE" in data)

        # Per-site backup + default backup excludes sites/.
        admin.refresh_csrf("/")
        status, _, _ = admin.post_form("/backup/create", {"site": "blog"})
        check("A blog backup created", status in (200, 303), f"status={status}")
        status, _, data = admin.req("GET", "/backup/download?site=blog")
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()
        check("A blog zip download scoped",
              "index.php" in names and "secret.php" in names
              and not any("shop" in n for n in names), str(names))
        status, _, data = admin.req("GET", "/backup/download?site=default")
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()
        check("A default zip excludes sites/",
              "index.php" in names and not any(n.startswith("sites/") for n in names),
              str(names[:8]))

        # Deploy replace scoped to shop; blog untouched.
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("index.html", "<h1>SHOP-V2</h1>")
        admin.refresh_csrf("/")
        status, _, _ = admin.upload(
            "/deploy", {"site": "shop", "mode": "replace"},
            [("zipfile", "shop.zip", buf.getvalue())])
        status2, _, data = site_get("/", host="shop.example.test")
        status3, _, data3 = site_get("/", host="blog.example.test")
        check("A deploy replace scoped to shop",
              status in (200, 303) and b"SHOP-V2" in data and b"BLOG-SITE" in data3)

        # Default deploy replace must preserve www/sites/.
        admin.refresh_csrf("/")
        admin.post_form("/backup/create", {"site": "default"})
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("index.html", "<h1>DEFAULT-V2</h1>")
        admin.refresh_csrf("/")
        status, _, _ = admin.upload(
            "/deploy", {"site": "default", "mode": "replace"},
            [("zipfile", "default.zip", buf.getvalue())])
        status2, _, data = site_get("/", host="blog.example.test")
        status3, _, data3 = site_get("/", host="unknown.example.test")
        check("A default replace preserves named sites",
              b"BLOG-SITE" in data and b"DEFAULT-V2" in data3)
        # Restore default from its backup.
        _, files_html = admin.refresh_csrf("/?site=default")
        m = re.search(r'(backup-[0-9\-]+-manual\.zip)', files_html)
        assert m, "default backup not listed"
        admin.post_form("/backup/restore", {"site": "default", "name": m.group(1)})
        status, _, data = site_get("/", host="unknown.example.test")
        check("A default restore from backup",
              status == 200 and "SabaOS（鯖OS）".encode() in data)

        # ---- ACME via mock -------------------------------------------
        status, _, _ = add_site("acme", "acme.example.test", True, "acme")
        check("A add ACME site (auto-obtain kicks off)",
              status in (200, 303), f"status={status}")
        deadline = time.time() + 180
        acme_ok = False
        while time.time() < deadline:
            if mock.orders >= 1 and wait_serial(
                    serial, "certificate obtained", timeout=1):
                acme_ok = True
                break
            time.sleep(2)
        check("A ACME obtain via mock (order+challenge+finalize+install)",
              acme_ok, f"orders={mock.orders} fetches={mock.challenge_fetches}")
        check("A ACME account contact + ES256 JWS",
              mock.account_contact == ["mailto:test@example.test"]
              and mock.jws_algs and all(a == "ES256" for a in mock.jws_algs),
              f"contact={mock.account_contact} algs={set(mock.jws_algs)}")
        check("A HTTP-01 challenge fetched by CA and valid",
              any(d == "acme.example.test" and ok
                  for d, _t, ok in mock.challenge_fetches),
              str(mock.challenge_fetches))
        fp_acme, der_acme = peer_cert("acme.example.test")
        acme_cert = cert_text(der_acme, tmp)
        check("A ACME cert served via SNI (mock CA issuer + SAN)",
              "SabaOS Mock ACME CA" in acme_cert
              and "acme.example.test" in acme_cert,
              acme_cert.replace("\n", " ")[:200])
        status, _, data = request(
            HTTPS_PORT, "GET", "/", headers={"Host": "acme.example.test"},
            https=True, sni="acme.example.test")
        check("A ACME site HTTPS serves placeholder",
              status == 200 and b"acme.example.test" in data)
        # Challenge token no longer served after validation.
        token = mock.challenge_fetches[-1][1]
        status, _, _ = site_get(f"/.well-known/acme-challenge/{token}",
                                host="acme.example.test")
        check("A challenge token gone after validation", status == 404,
              f"status={status}")
        _, sites_html = admin.refresh_csrf("/sites")
        check("A sites page shows ACME status + next renewal",
              "取得済み" in sites_html and "次回更新目安" in sites_html)

        # Delete shop keeping files, re-add, content returns.
        admin.refresh_csrf("/sites")
        admin.post_form("/sites/delete", {"id": "shop", "keep_files": "1"})
        status, _, data = site_get("/", host="shop.example.test")
        check("A deleted site host falls back to default",
              b"SHOP-V2" not in data)
        admin.refresh_csrf("/sites")
        add_site("shop", "shop.example.test", False, "inherit")
        status, _, data = site_get("/", host="shop.example.test")
        check("A delete keep-files: content returns on re-add",
              status == 200 and b"SHOP-V2" in data)
        # Delete without keeping files.
        admin.refresh_csrf("/sites")
        admin.post_form("/sites/delete", {"id": "shop"})
        admin.refresh_csrf("/sites")
        add_site("shop", "shop.example.test", False, "inherit")
        status, _, data = site_get("/", host="shop.example.test")
        check("A delete without keep-files: placeholder seeded",
              status == 200 and b"SHOP-V2" not in data
              and b"shop.example.test" in data)
    finally:
        stop(proc)
    return image, vars_file


def phase_b(tmp: Path, mock: MockAcme, image: Path, vars_file: Path):
    print("\n== Phase B: reboot persistence + ACME auto-renew + failure ==")
    serial = tmp / "serial-b.log"
    serial.touch()
    orders_before = mock.orders
    proc = boot(image, vars_file, serial)
    try:
        status, data = wait_site(proc, serial)
        check("B reboot default site up", status == 200)
        status, _, data = site_get("/", host="blog.example.test")
        check("B sites persist across reboot",
              status == 200 and b"BLOG-SITE" in data)
        pin = read_pin(serial)
        admin = Admin()
        status, _ = admin.login(pin)
        check("B admin HTTPS login after reboot", status in (200, 303))
        _, settings_html = admin.refresh_csrf()
        check("B ACME settings persist",
              "test@example.test" in settings_html
              and "10.0.2.2" in settings_html)
        # Auto-renewal: cert is 20 days (inside 30-day window), the
        # boot check (~45 s) must place a new order by itself.
        deadline = time.time() + 240
        renewed = False
        while time.time() < deadline:
            if mock.orders > orders_before and wait_serial(
                    serial, "certificate obtained", timeout=1):
                renewed = True
                break
            time.sleep(2)
        check("B ACME auto-renew at boot (<30 days left)",
              renewed, f"orders {orders_before} -> {mock.orders}")
        fp_acme, der_acme = peer_cert("acme.example.test")
        check("B renewed cert served",
              "SabaOS Mock ACME CA" in cert_text(der_acme, tmp))

        # Failure path: unreachable directory -> Japanese error status.
        admin.refresh_csrf()
        save_settings(admin, acme_directory_custom="http://10.0.2.2:9/directory")
        admin.refresh_csrf("/sites")
        status, _, _ = admin.post_form("/sites/acme/obtain", {"id": "acme"})
        deadline = time.time() + 120
        err_seen = False
        while time.time() < deadline:
            _, sites_html = admin.refresh_csrf("/sites")
            if "エラー" in sites_html and "ACME" in sites_html:
                err_seen = True
                break
            time.sleep(3)
        check("B ACME failure shows Japanese error status", err_seen)
        # Restore the mock directory for cleanliness.
        admin.refresh_csrf()
        save_settings(admin,
                      acme_directory_custom=f"{mock.base_guest}/directory")
    finally:
        stop(proc)


# ----------------------------------------------------------- installer -----

def drive_installer(tmp: Path, proc, serial: Path, mon: Monitor, qmp: Qmp,
                    target_row: int, label: str):
    """Click through the wizard. target_row = disk list row index."""
    # Tree: インストーラー row centre (120, 434) at 1280x800.
    qmp.click(120, 461)  # インストーラー (v0.7.0 tree)
    time.sleep(1.0)
    save_shot(mon, tmp, f"gui-installer-{label}")
    # Disk rows: y = 200 + i*54, height 50 (page x=274 w=990).
    qmp.click(700, 200 + target_row * 54 + 25)
    time.sleep(0.5)
    qmp.click(1171, 697)  # 次へ
    time.sleep(0.8)
    qmp.click(1171, 697)  # 次へ (options, copy current default)
    time.sleep(0.8)
    save_shot(mon, tmp, f"gui-installer-confirm-{label}")
    qmp.click(310, 383)   # understood checkbox
    time.sleep(0.5)
    qmp.hold(1066, 694, seconds=3.8)  # press-and-hold install button
    ok = wait_serial(serial, "[installer] done", timeout=420)
    save_shot(mon, tmp, f"gui-installer-done-{label}")
    return ok


def phase_c(tmp: Path):
    print("\n== Phase C: GUI installer (virtio) + refusals + boot installed ==")
    image = fresh_image(tmp, "disk-c.img")
    vars_file = fresh_vars(tmp, "OVMF_VARS-c.fd")
    blank = tmp / "blank-virtio.img"
    small = tmp / "small-virtio.img"
    with open(blank, "wb") as f:
        f.truncate(4 * 1024**3)
    with open(small, "wb") as f:
        f.truncate(1 * 1024**3)
    serial = tmp / "serial-c.log"
    serial.touch()
    mon_path, qmp_path = tmp / "mon-c.sock", tmp / "qmp-c.sock"
    proc = boot(image, vars_file, serial,
                extra_drives=["-drive", f"file={blank},format=raw,if=virtio",
                              "-drive", f"file={small},format=raw,if=virtio"],
                gui=True, monitor_path=mon_path, qmp_path=qmp_path)
    counter_before = 0
    try:
        wait_site(proc, serial)
        pin = read_pin(serial)
        admin = Admin()
        admin.login(pin)
        admin.refresh_csrf()
        # Pre-populate: hostname, a named site, counter.
        save_settings(admin, hostname="sabaos-inst")
        admin.refresh_csrf("/sites")
        admin.post_form("/sites/add", {
            "id": "inst", "hostnames": "inst.example.test",
            "https_mode": "inherit", "php_enabled": "1"})
        admin.refresh_csrf("/")
        admin.upload("/upload", {"dir": "", "site": "inst"},
                     [("files", "index.html", b"<h1>INST-SITE</h1>")])
        for _ in range(3):
            _, _, data = site_get("/", host="localhost")
        m = re.search(r"(\d+) 回目", data.decode("utf-8", "replace"))
        counter_before = int(m.group(1)) if m else 0
        check("C pre-install state prepared", counter_before >= 3,
              f"counter={counter_before}")

        mon = Monitor(mon_path)
        qmp = Qmp(qmp_path)
        # Sites page screenshot (tree row サイト一覧 centre y=218).
        qmp.click(120, 218)
        time.sleep(1.0)
        save_shot(mon, tmp, "gui-sites")
        # Installer page; refusal clicks first.
        qmp.click(120, 461)  # インストーラー (v0.7.0 tree)
        time.sleep(1.0)
        save_shot(mon, tmp, "gui-installer-virtio")
        serial_text = serial.read_text(errors="replace")
        check("C installer lists disks, boot blocked",
              "installer disks:" in serial_text and "(blocked)" in serial_text,
              [l for l in serial_text.splitlines() if "installer disks" in l][-1:])
        qmp.click(700, 225)  # vda row (boot disk)
        time.sleep(0.5)
        check("C boot disk click refused",
              "is blocked" in serial.read_text(errors="replace"))
        qmp.click(700, 200 + 2 * 54 + 25)  # vdc row (1 GiB, too small)
        time.sleep(0.5)
        check("C too-small disk click refused",
              serial.read_text(errors="replace").count("is blocked") >= 2)
        # Now install onto vdb (row 1) via the wizard.
        ok = drive_installer(tmp, proc, serial, mon, qmp, target_row=1,
                             label="virtio")
        check("C installer completes (virtio, copy current)", ok,
              serial.read_text(errors="replace")[-400:])
    finally:
        stop(proc)

    # Boot the installed disk alone.
    serial2 = tmp / "serial-c2.log"
    serial2.touch()
    mon2_path, qmp2_path = tmp / "mon-c2.sock", tmp / "qmp-c2.sock"
    proc = boot(blank, vars_file, serial2, gui=True,
                monitor_path=mon2_path, qmp_path=qmp2_path)
    try:
        status, data = wait_site(proc, serial2)
        m = re.search(r"(\d+) 回目", data.decode("utf-8", "replace"))
        counter_after = int(m.group(1)) if m else 0
        check("C installed disk boots, counter copied",
              status == 200 and counter_after > counter_before,
              f"counter {counter_before} -> {counter_after} "
              f"body={data[:300].decode('utf-8', 'replace')!r}")
        status, _, data = site_get("/", host="inst.example.test")
        check("C copied named site serves", status == 200 and b"INST-SITE" in data)
        pin = read_pin(serial2)
        admin = Admin()
        status, _ = admin.login(pin)
        _, settings_html = admin.refresh_csrf()
        check("C admin HTTPS login + settings copied (hostname)",
              status in (200, 303) and "sabaos-inst" in settings_html)
        mon = Monitor(mon2_path)
        time.sleep(1.0)
        save_shot(mon, tmp, "gui-installed-overview")
    finally:
        stop(proc)


def phase_d(tmp: Path):
    print("\n== Phase D: GUI installer (SATA/AHCI) + boot installed ==")
    image = fresh_image(tmp, "disk-d.img")
    vars_file = fresh_vars(tmp, "OVMF_VARS-d.fd")
    blank = tmp / "blank-sata.img"
    with open(blank, "wb") as f:
        f.truncate(4 * 1024**3)
    serial = tmp / "serial-d.log"
    serial.touch()
    mon_path, qmp_path = tmp / "mon-d.sock", tmp / "qmp-d.sock"
    proc = boot(image, vars_file, serial,
                extra_drives=["-device", "ich9-ahci,id=ahci1",
                              "-drive", f"file={blank},format=raw,if=none,id=satadisk",
                              "-device", "ide-hd,drive=satadisk,bus=ahci1.0"],
                gui=True, monitor_path=mon_path, qmp_path=qmp_path)
    try:
        wait_site(proc, serial)
        mon = Monitor(mon_path)
        qmp = Qmp(qmp_path)
        qmp.click(120, 461)  # インストーラー (v0.7.0 tree)
        time.sleep(1.0)
        serial_text = serial.read_text(errors="replace")
        check("D installer sees SATA disk",
              "sda" in serial_text.split("installer disks:")[-1],
              [l for l in serial_text.splitlines() if "installer disks" in l][-1:])
        # Rows sorted by name: sda (target) before vda (boot).
        ok = drive_installer(tmp, proc, serial, mon, qmp, target_row=0,
                             label="sata")
        check("D installer completes (SATA)", ok,
              serial.read_text(errors="replace")[-400:])
    finally:
        stop(proc)

    serial2 = tmp / "serial-d2.log"
    serial2.touch()
    proc = boot(blank, vars_file, serial2, boot_drive="sata")
    try:
        status, data = wait_site(proc, serial2)
        check("D installed SATA disk boots alone",
              status == 200 and "SabaOS（鯖OS）".encode() in data)
        pin = read_pin(serial2)
        admin = Admin()
        status, _ = admin.login(pin)
        check("D admin HTTPS login on installed SATA disk",
              status in (200, 303))
    finally:
        stop(proc)


def main() -> int:
    if not IMAGE.exists():
        raise SystemExit(f"image not found: {IMAGE} (run build.py first)")
    print(f"image: {IMAGE} ({IMAGE.stat().st_size:,} bytes)")
    tmp = Path(tempfile.mkdtemp(prefix="sabaos-v060-", dir=ROOT / "build"))
    print(f"work dir: {tmp}")
    mock = MockAcme(tmp)
    mock.start()
    try:
        image, vars_file = phase_a(tmp, mock)
        phase_b(tmp, mock, image, vars_file)
    finally:
        mock.stop()
    phase_c(tmp)
    phase_d(tmp)
    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\n{passed}/{len(results)} checks passed")
    for name, ok, detail in results:
        if not ok:
            print(f"  FAILED: {name} ({detail})")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
