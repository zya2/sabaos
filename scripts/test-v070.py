#!/usr/bin/env python3
"""Boot SabaOS v0.7.0 in QEMU and verify the five v0.7.0 features.

  Phase A: display speedup (gzip/Vary, identity, binary not gzipped,
           small not gzipped, PHP gzip, keep-alive reuse + close +
           HTTP/1.0, ETag/Last-Modified 304s, Range 206/416, HEAD)
           + benchmark (gzip on/off bytes+time, keep-alive vs close
           for 20 asset requests; numbers printed for README).
  Phase B: stats + logs (known requests, admin 統計 SVG/top paths,
           per-site selector, log viewer filters/download, logs not
           web-accessible, PHP error counted), manual full backup
           (download contents, restore reverts + safety backup,
           delete), accelerated auto backup (1-minute interval,
           retention prune keeps manual), stats survive reboot.
  Phase C: OS update A/B (corrupt package rejected, valid package
           -> slot B pending -> reboot boots B marked good, data
           preserved; rollback -> slot A; downgrade warning + force).
  Phase D: legacy ESP layout migration (v0.7.0 init on pre-A/B ESP
           layout; first update creates slots A/B). NOTE: a real
           v0.6.0 admin has no update page, so v0.6.0 -> v0.7.0 is by
           image rewrite / installer copy; A/B updates work from
           v0.7.0 on. This phase tests the layout migration honestly.
  Phase E: GUI 統計/アップデート pages via tree clicks + screenshots.

Usage: python3 scripts/test-v070.py [--image build/sabaos-v0.7.0.img]
       [--update-zip build/sabaos-v0.7.0-update.zip]
Requires: qemu-system-x86_64, OVMF, mtools, Pillow (screenshots).
"""

import gzip
import hashlib
import http.client
import io
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def arg(name: str, default: str) -> str:
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


SITE_PORT = int(arg("--site-port", "18200"))
ADMIN_PORT = int(arg("--admin-port", "18201"))
HTTPS_PORT = int(arg("--https-port", "18202"))
IMAGE = Path(arg("--image", str(ROOT / "build/sabaos-v0.7.0.img")))
UPDATE_ZIP = Path(arg("--update-zip", str(ROOT / "build/sabaos-v0.7.0-update.zip")))

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""),
          flush=True)


def request(port, method, path, body=None, headers=None, timeout=30, https=False):
    if https:
        conn = http.client.HTTPSConnection(
            "127.0.0.1", port, timeout=timeout,
            context=ssl._create_unverified_context())
    else:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, hdrs, data


def site(method, path, headers=None, body=None):
    return request(SITE_PORT, method, path, body=body, headers=headers)


class Admin:
    def __init__(self):
        self.cookie = None
        self.csrf = None
        self.https = True

    def req(self, method, path, body=None, headers=None):
        h = dict(headers or {})
        if self.cookie:
            h["Cookie"] = self.cookie
        for attempt in range(2):
            try:
                status, hdrs, data = request(
                    ADMIN_PORT, method, path, body, h, https=self.https, timeout=120)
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
        boundary = "----sabaosv070test"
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
    "backup_retention": "7", "ntp_enabled": "1",
    "ntp_server": "ntp.nict.jp",
    "acme_email": "", "acme_directory_kind": "production",
    "acme_directory_custom": "", "acme_auto_renew": "1",
    "gzip_enabled": "1", "gzip_min_bytes": "1024",
    "keepalive_enabled": "1", "keepalive_timeout_secs": "5",
    "keepalive_max_requests": "100", "static_cache_max_age": "3600",
    "auto_backup_enabled": "1", "auto_backup_time": "03:00",
    "auto_backup_interval_minutes": "0",
    "log_retention_days": "14", "log_max_mb": "8",
}


def save_settings(admin: Admin, **changes):
    for k, v in changes.items():
        if v is None:
            FORM.pop(k, None)
        else:
            FORM[k] = str(v)
    return admin.post_form("/settings/save", dict(FORM))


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


def boot(image: Path, vars_file: Path, serial: Path, gui=False,
         monitor_path=None, qmp_path=None):
    code, _ = find_ovmf()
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
         "-drive", f"file={image},format=raw,if=virtio",
         "-netdev", (f"user,id=net0,hostfwd=tcp::{SITE_PORT}-:80,"
                     f"hostfwd=tcp::{ADMIN_PORT}-:8080,"
                     f"hostfwd=tcp::{HTTPS_PORT}-:443"),
         "-device", "virtio-net-pci,netdev=net0",
         "-device", "virtio-rng-pci",
         *devices,
         "-serial", f"file:{serial}",
         "-display", "none",
         "-monitor", f"unix:{monitor_path},server,nowait" if monitor_path else "none",
         *(["-qmp", f"unix:{qmp_path},server,nowait"] if qmp_path else []),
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
            status, _, data = site("GET", "/", headers={"Host": "localhost"})
            if status in (200, 301):
                return status, data
        except OSError:
            pass
        time.sleep(2)
    raise SystemExit(
        f"site did not come up; serial:\n{serial.read_text(errors='replace')[-3000:]}")


def read_pin(serial: Path, timeout=90) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        pins = re.findall(r"PIN: (\d{6})", serial.read_text(errors="replace"))
        if pins:
            return pins[-1]
        time.sleep(1)
    raise SystemExit("admin PIN not found in serial log")


def admin_login(serial: Path) -> Admin:
    admin = Admin()
    status, _ = admin.login(read_pin(serial))
    assert status in (200, 303), f"admin login status {status}"
    admin.refresh_csrf()
    return admin


def fresh_image(tmp: Path, name="disk.img") -> Path:
    image = tmp / name
    subprocess.run(["cp", "--sparse=always", str(IMAGE), str(image)], check=True)
    return image


def fresh_vars(tmp: Path, name="OVMF_VARS.fd") -> Path:
    _, template = find_ovmf()
    vars_file = tmp / name
    shutil.copyfile(template, vars_file)
    return vars_file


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

    def click(self, x, y, w=1280, h=800):
        self.execute("input-send-event", {"events": [
            {"type": "abs", "data": {"axis": "x", "value": round(x * 32767 / w)}},
            {"type": "abs", "data": {"axis": "y", "value": round(y * 32767 / h)}},
        ]})
        time.sleep(0.5)
        self.execute("input-send-event", {"events": [
            {"type": "btn", "data": {"button": "left", "down": True}}]})
        time.sleep(0.3)
        self.execute("input-send-event", {"events": [
            {"type": "btn", "data": {"button": "left", "down": False}}]})
        time.sleep(0.8)


def save_shot(mon: Monitor, work: Path, docs_name: str):
    from PIL import Image
    shot = work / (docs_name + ".ppm")
    mon.screendump(shot)
    docs = ROOT / "docs"
    docs.mkdir(exist_ok=True)
    Image.open(shot).convert("RGB").save(docs / f"{docs_name}.png")
    print(f"  screenshot saved: {docs / (docs_name + '.png')}")


# --------------------------------------------------------------- phase A ---

BIG_CSS = ("/* sabaos benchmark asset */\n" + "".join(
    f".cls-{i} {{ margin: {i % 17}px; padding: 4px; color: #123456; }}\n"
    for i in range(400))).encode()
BIG_PHP = b"<?php echo str_repeat('SabaOS-PHP-GZIP ', 300); ?>"
SMALL_TXT = b"small\n"
BIN_DATA = bytes(range(256)) * 40


def upload_site_file(admin: Admin, name: str, data: bytes):
    admin.refresh_csrf("/?site=default&dir=")
    status, _, body = admin.upload(
        "/upload", {"dir": "", "site": "default"}, [("files", name, data)])
    return status, body.decode("utf-8", "replace")


def phase_a(tmp: Path):
    print("\n== Phase A: display speedup + benchmark ==")
    image = fresh_image(tmp, "a.img")
    vars_file = fresh_vars(tmp, "vars-a.fd")
    serial = tmp / "serial-a.log"
    serial.touch()
    proc = boot(image, vars_file, serial)
    try:
        wait_site(proc, serial)
        admin = admin_login(serial)
        for name, data in [("big.css", BIG_CSS), ("big.php", BIG_PHP),
                           ("small.txt", SMALL_TXT), ("blob.bin", BIN_DATA)]:
            status, _ = upload_site_file(admin, name, data)
            check(f"upload {name}", status in (200, 303), f"status={status}")

        # gzip on text asset
        status, hdrs, data = site("GET", "/big.css",
                                  {"Accept-Encoding": "gzip"})
        ok = (status == 200 and hdrs.get("content-encoding") == "gzip"
              and "accept-encoding" in hdrs.get("vary", "").lower()
              and gzip.decompress(data) == BIG_CSS
              and len(data) < len(BIG_CSS) // 2)
        check("gzip css + Vary + roundtrip", ok,
              f"{len(BIG_CSS)} -> {len(data)} bytes")
        # identity without Accept-Encoding
        status, hdrs, data = site("GET", "/big.css")
        check("identity without Accept-Encoding",
              status == 200 and "content-encoding" not in hdrs and data == BIG_CSS)
        # binary not gzipped
        status, hdrs, data = site("GET", "/blob.bin",
                                  {"Accept-Encoding": "gzip"})
        check("binary not gzipped",
              status == 200 and "content-encoding" not in hdrs and data == BIN_DATA)
        # small not gzipped
        status, hdrs, data = site("GET", "/small.txt",
                                  {"Accept-Encoding": "gzip"})
        check("small response not gzipped",
              status == 200 and "content-encoding" not in hdrs and data == SMALL_TXT)
        # PHP output gzipped
        status, hdrs, data = site("GET", "/big.php",
                                  {"Accept-Encoding": "gzip"})
        plain = b"SabaOS-PHP-GZIP " * 300
        check("PHP output gzipped",
              status == 200 and hdrs.get("content-encoding") == "gzip"
              and gzip.decompress(data) == plain,
              f"{len(plain)} -> {len(data)} bytes")

        # ETag / Last-Modified / Cache-Control / Accept-Ranges
        status, hdrs, data = site("GET", "/big.css")
        etag = hdrs.get("etag", "")
        lastmod = hdrs.get("last-modified", "")
        check("ETag + Last-Modified + Cache-Control + Accept-Ranges",
              bool(etag) and bool(lastmod)
              and "max-age=3600" in hdrs.get("cache-control", "")
              and hdrs.get("accept-ranges") == "bytes",
              f"etag={etag} lm={lastmod}")
        status, hdrs2, data2 = site("GET", "/big.css",
                                    {"If-None-Match": etag})
        check("If-None-Match -> 304 empty",
              status == 304 and data2 == b"" and hdrs2.get("etag") == etag)
        status, _, data2 = site("GET", "/big.css",
                                {"If-Modified-Since": lastmod})
        check("If-Modified-Since -> 304", status == 304 and data2 == b"")
        status, _, data2 = site("GET", "/big.css",
                                {"If-None-Match": '"stale-etag"'})
        check("stale ETag -> 200", status == 200 and data2 == BIG_CSS)

        # Range
        status, hdrs, data = site("GET", "/big.css", {"Range": "bytes=0-3"})
        check("Range bytes=0-3 -> 206",
              status == 206 and data == BIG_CSS[:4]
              and hdrs.get("content-range") == f"bytes 0-3/{len(BIG_CSS)}")
        status, hdrs, data = site("GET", "/big.css", {"Range": "bytes=-5"})
        check("Range suffix -> 206", status == 206 and data == BIG_CSS[-5:])
        status, hdrs, data = site(
            "GET", "/big.css", {"Range": f"bytes={len(BIG_CSS) + 100}-"})
        check("Range unsatisfiable -> 416",
              status == 416
              and hdrs.get("content-range") == f"bytes */{len(BIG_CSS)}")

        # HEAD
        g_status, g_hdrs, g_data = site("GET", "/big.css",
                                        {"Accept-Encoding": "gzip"})
        h_status, h_hdrs, h_data = site("HEAD", "/big.css",
                                        {"Accept-Encoding": "gzip"})
        check("HEAD headers match GET, no body",
              h_status == 200 and h_data == b""
              and h_hdrs.get("content-length") == g_hdrs.get("content-length")
              and h_hdrs.get("content-encoding") == "gzip")

        # keep-alive: 5 requests on one socket (raw)
        raw = socket.create_connection(("127.0.0.1", SITE_PORT), timeout=15)
        f = raw.makefile("rb")
        keep_ok = True
        for i in range(5):
            last = i == 4
            raw.sendall((f"GET /small.txt HTTP/1.1\r\nHost: x\r\n"
                         + ("Connection: close\r\n" if last else "")
                         + "\r\n").encode())
            status_line = f.readline().decode()
            headers = {}
            while True:
                line = f.readline().decode()
                if line in ("\r\n", "\n", ""):
                    break
                k, _, v = line.partition(":")
                headers[k.strip().lower()] = v.strip()
            body = f.read(int(headers.get("content-length", "0")))
            if "200" not in status_line or body != SMALL_TXT:
                keep_ok = False
            if not last and headers.get("connection") != "keep-alive":
                keep_ok = False
            if last and headers.get("connection") != "close":
                keep_ok = False
        raw.close()
        check("keep-alive reuse x5 + Connection: close honored", keep_ok)

        # HTTP/1.0 default close
        raw = socket.create_connection(("127.0.0.1", SITE_PORT), timeout=15)
        raw.sendall(b"GET /small.txt HTTP/1.0\r\nHost: x\r\n\r\n")
        resp = b""
        while True:
            chunk = raw.recv(4096)
            if not chunk:
                break
            resp += chunk
        raw.close()
        check("HTTP/1.0 closes by default",
              b"Connection: close" in resp and resp.endswith(SMALL_TXT))

        # ---- benchmark (honest QEMU TCG numbers) ----
        assets = ["/big.css", "/style.css", "/big.php", "/small.txt"]

        def fetch_all(gzip_on: bool, keepalive: bool, rounds: int):
            total_bytes = 0
            start = time.time()
            if keepalive:
                conn = http.client.HTTPConnection("127.0.0.1", SITE_PORT,
                                                  timeout=30)
            for _ in range(rounds):
                for path in assets:
                    headers = {}
                    if gzip_on:
                        headers["Accept-Encoding"] = "gzip"
                    if keepalive:
                        conn.request("GET", path, headers=headers)
                        resp = conn.getresponse()
                        total_bytes += len(resp.read())
                    else:
                        headers["Connection"] = "close"
                        _s, _h, data = site("GET", path, headers)
                        total_bytes += len(data)
            if keepalive:
                conn.close()
            return total_bytes, time.time() - start

        # warm up FastCGI
        fetch_all(False, True, 1)
        plain_bytes, plain_t = fetch_all(False, True, 5)
        gz_bytes, gz_t = fetch_all(True, True, 5)
        print(f"  BENCH page+assets x5: identity {plain_bytes} B in "
              f"{plain_t:.2f}s; gzip {gz_bytes} B in {gz_t:.2f}s")
        check("benchmark gzip reduces bytes", gz_bytes < plain_bytes,
              f"{plain_bytes} -> {gz_bytes} B")

        def fetch_20(keepalive: bool):
            start = time.time()
            if keepalive:
                conn = http.client.HTTPConnection("127.0.0.1", SITE_PORT,
                                                  timeout=30)
                for _ in range(20):
                    conn.request("GET", "/style.css")
                    resp = conn.getresponse()
                    resp.read()
                conn.close()
            else:
                for _ in range(20):
                    site("GET", "/style.css", {"Connection": "close"})
            return time.time() - start

        fetch_20(True)
        ka_t = fetch_20(True)
        close_t = fetch_20(False)
        print(f"  BENCH 20 asset requests: keep-alive {ka_t:.2f}s; "
              f"close {close_t:.2f}s")
        check("benchmark keep-alive not slower than close",
              ka_t <= close_t * 1.5 + 0.5,
              f"ka={ka_t:.2f}s close={close_t:.2f}s")
        return image, vars_file
    finally:
        stop(proc)


# --------------------------------------------------------------- phase B ---

def backup_names(admin: Admin):
    _s, _h, data = admin.req("GET", "/backups")
    return sorted(set(re.findall(
        r"full-\d{8}-\d{6}-(?:auto|manual|before-restore)(?:-\d+)?\.zip",
        data.decode("utf-8", "replace"))))


def phase_b(tmp: Path, image: Path, vars_file: Path):
    print("\n== Phase B: stats/logs + backup ==")
    serial = tmp / "serial-b.log"
    serial.touch()
    proc = boot(image, vars_file, serial)
    try:
        wait_site(proc, serial)
        admin = admin_login(serial)
        # Known traffic with referrer + UA, plus a 404 and PHP error.
        for i in range(3):
            site("GET", "/big.css", {"Referer": "https://example.com/page",
                                     "User-Agent": "Mozilla/5.0 Chrome/120"})
        site("GET", "/no-such-v070.html")
        upload_site_file(admin, "err.php",
                         b"<?php trigger_error('v070-test-error', E_USER_WARNING); echo 'ok'; ?>")
        site("GET", "/err.php")
        time.sleep(6)  # stats/log flush thread

        status, _h, data = admin.req("GET", "/stats")
        text = data.decode("utf-8", "replace")
        check("admin stats page with SVG graph",
              status == 200 and "<svg" in text and "リクエスト総数" not in text
              and "人気ページ" in text and "/big.css" in text)
        check("stats top referrer + UA family",
              "example.com" in text and "Chrome" in text)
        status, _h, data = admin.req("GET", "/stats?site=default&period=day")
        text = data.decode("utf-8", "replace")
        check("stats per-site + daily period",
              status == 200 and "過去30日" in text and "<svg" in text)

        status, _h, data = admin.req("GET", "/logs?file=access.log&q=big.css")
        text = data.decode("utf-8", "replace")
        check("access log viewer + text filter",
              status == 200 and "big.css" in text and "[default]" in text)
        status, _h, data = admin.req("GET", "/logs?file=access.log&status=404")
        check("access log status filter",
              status == 200 and "no-such-v070" in data.decode("utf-8", "replace"))
        status, _h, data = admin.req("GET", "/logs?file=error.log&q=v070-test-error")
        check("error log viewer shows PHP error",
              status == 200 and "v070-test-error" in data.decode("utf-8", "replace"))
        status, hdrs, data = admin.req("GET", "/logs/download?file=access.log")
        check("log download",
              status == 200 and b"big.css" in data
              and "attachment" in hdrs.get("content-disposition", ""))
        status, _h, _d = site("GET", "/logs/access.log")
        check("logs not web-accessible", status == 404, f"status={status}")
        status, _h, _d = site("GET", "/data/logs/access.log")
        check("data dir not web-accessible", status in (403, 404),
              f"status={status}")

        # Manual full backup + contents
        # A catch-up auto backup may still be running after boot;
        # retry manual creation until it succeeds.
        status = None
        for _attempt in range(12):
            admin.refresh_csrf("/backups")
            status, _h, _d = admin.post_form("/backups/create", {})
            if status in (200, 303):
                break
            time.sleep(5)
        names = backup_names(admin)
        manual = [n for n in names if "-manual" in n]
        check("manual full backup created",
              status in (200, 303) and len(manual) >= 1, f"{names}")
        status, _h, data = admin.req(
            "GET", f"/backups/download?name={urllib.parse.quote(manual[-1])}")
        zf = zipfile.ZipFile(io.BytesIO(data))
        entries = zf.namelist()
        manifest = zf.read("manifest.txt").decode()
        check("full backup contents (www/data/settings/certs/stats)",
              status == 200
              and "www/big.css" in entries
              and "data/settings.conf" in entries
              and any(e.startswith("data/tls/") for e in entries)
              and "data/stats/stats.txt" in entries
              and "秘密鍵" in manifest,
              f"{len(entries)} entries")

        # Change site, restore, verify revert + safety backup
        upload_site_file(admin, "after-backup.txt", b"changed\n")
        status, _h, _d = site("GET", "/after-backup.txt")
        check("changed file served before restore", status == 200)
        admin.refresh_csrf("/backups")
        status, _h, _d = admin.post_form("/backups/restore",
                                         {"name": manual[-1]})
        status2, _h, _d = site("GET", "/after-backup.txt")
        names2 = backup_names(admin)
        check("restore reverts www + safety backup taken",
              status in (200, 303) and status2 == 404
              and any("before-restore" in n for n in names2),
              f"restore={status} after={status2} {names2}")

        # Accelerated auto backup + retention prune (manual kept)
        admin.refresh_csrf("/settings")
        save_settings(admin, auto_backup_interval_minutes="1",
                      backup_retention="2")
        deadline = time.time() + 150
        auto = []
        while time.time() < deadline:
            auto = [n for n in backup_names(admin) if "-auto" in n]
            if auto:
                break
            time.sleep(5)
        check("auto backup created on 1-minute schedule", len(auto) >= 1,
              f"{auto}")
        # Wait for more autos; retention=2 must prune oldest auto only.
        deadline = time.time() + 200
        pruned = False
        while time.time() < deadline:
            names3 = backup_names(admin)
            auto = [n for n in names3 if "-auto" in n]
            if len(auto) >= 2:
                # Give the scheduler another cycle to prove pruning.
                time.sleep(65)
                names3 = backup_names(admin)
                auto = [n for n in names3 if "-auto" in n]
                pruned = len(auto) <= 2 and any("-manual" in n for n in names3)
                break
            time.sleep(5)
        check("retention prunes auto only, manual kept", pruned,
              f"auto={auto}")
        admin.refresh_csrf("/settings")
        save_settings(admin, auto_backup_interval_minutes="0",
                      backup_retention="7")

        # Delete a backup
        victim = [n for n in backup_names(admin) if "before-restore" in n]
        if victim:
            admin.refresh_csrf("/backups")
            status, _h, _d = admin.post_form("/backups/delete",
                                             {"name": victim[0]})
            check("backup delete",
                  status in (200, 303) and victim[0] not in backup_names(admin))
        else:
            check("backup delete", False, "no before-restore backup found")

        # Stats total before reboot (for persistence check)
        _s, _h, data = admin.req("GET", "/stats")
        m = re.search(r"<td>(\d+)</td>", data.decode("utf-8", "replace"))
        total_before = int(m.group(1)) if m else 0
        print(f"  stats total before reboot: {total_before}")
        return total_before
    finally:
        stop(proc)


def phase_b_reboot(tmp: Path, image: Path, vars_file: Path, total_before: int):
    print("\n== Phase B2: stats survive reboot ==")
    serial = tmp / "serial-b2.log"
    serial.touch()
    proc = boot(image, vars_file, serial)
    try:
        wait_site(proc, serial)
        admin = admin_login(serial)
        _s, _h, data = admin.req("GET", "/stats")
        m = re.search(r"<td>(\d+)</td>", data.decode("utf-8", "replace"))
        total_after = int(m.group(1)) if m else 0
        check("stats persist across reboot",
              total_after >= total_before and total_before > 0,
              f"{total_before} -> {total_after}")
        _s, _h, data = admin.req("GET", "/logs?file=access.log&q=big.css")
        check("access log persists across reboot",
              "big.css" in data.decode("utf-8", "replace"))
    finally:
        stop(proc)


# --------------------------------------------------------------- phase C ---

def make_package(version: str, kernel: bytes, initramfs: bytes,
                 product="SabaOS", bad_hash=False) -> bytes:
    manifest = (
        f"product={product}\nversion={version}\nbuild_date=2026-12-16\n"
        "min_version=0.7.0\n"
        f"sha256_vmlinuz={'0' * 64 if bad_hash else hashlib.sha256(kernel).hexdigest()}\n"
        f"sha256_initramfs={hashlib.sha256(initramfs).hexdigest()}\n"
    )
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.txt", manifest)
        z.writestr("vmlinuz", kernel)
        z.writestr("initramfs.cpio.gz", initramfs)
    return out.getvalue()


def update_page_text(admin: Admin) -> str:
    _s, _h, data = admin.req("GET", "/update")
    return data.decode("utf-8", "replace")


def reboot_via_admin(admin: Admin):
    admin.refresh_csrf("/update")
    try:
        admin.post_form("/update/reboot", {})
    except (OSError, http.client.HTTPException):
        pass


def phase_c(tmp: Path):
    print("\n== Phase C: OS update A/B + rollback ==")
    image = fresh_image(tmp, "c.img")
    vars_file = fresh_vars(tmp, "vars-c.fd")
    serial = tmp / "serial-c.log"
    serial.touch()
    pkg_bytes = UPDATE_ZIP.read_bytes()
    with zipfile.ZipFile(io.BytesIO(pkg_bytes)) as z:
        kernel = z.read("vmlinuz")
        initramfs = z.read("initramfs.cpio.gz")

    proc = boot(image, vars_file, serial)
    try:
        wait_site(proc, serial)
        # Counter state to prove data preservation.
        site("GET", "/")
        site("GET", "/")
        admin = admin_login(serial)
        text = update_page_text(admin)
        check("update page shows slot A running",
              "スロットA" in text and "v0.7.0" in text and "適用待ち" in text)

        # Corrupt package rejected.
        admin.refresh_csrf("/update")
        status, _h, data = admin.upload(
            "/update/apply", {},
            [("package", "bad.zip",
              make_package("0.7.0", kernel, initramfs, bad_hash=True))])
        check("corrupt package (hash mismatch) rejected in Japanese",
              status == 400 and "SHA-256" in data.decode("utf-8", "replace"),
              f"status={status}")
        # Wrong product rejected.
        admin.refresh_csrf("/update")
        status, _h, data = admin.upload(
            "/update/apply", {},
            [("package", "bad2.zip",
              make_package("0.7.0", kernel, initramfs, product="OtherOS"))])
        check("wrong-product package rejected",
              status == 400 and "SabaOS用パッケージ" in data.decode("utf-8", "replace"))
        # Downgrade without force rejected with warning.
        admin.refresh_csrf("/update")
        status, _h, data = admin.upload(
            "/update/apply", {},
            [("package", "old.zip", make_package("0.6.0", kernel, initramfs))])
        check("downgrade without force warned/rejected",
              status == 400 and "ダウングレード" in data.decode("utf-8", "replace"))

        # Valid package -> pending slot B.
        admin.refresh_csrf("/update")
        status, _h, data = admin.upload(
            "/update/apply", {}, [("package", "sabaos-update.zip", pkg_bytes)])
        text = data.decode("utf-8", "replace")
        check("valid update applied to inactive slot",
              status == 200 and "スロットB" in text, f"status={status}")
        reboot_via_admin(admin)
        # Wait for guest reboot: site down then up. Poll serial for a
        # second PIN line.
        pins_before = len(re.findall(r"PIN: \d{6}",
                                     serial.read_text(errors="replace")))
        deadline = time.time() + 240
        booted = False
        while time.time() < deadline:
            pins = re.findall(r"PIN: (\d{6})", serial.read_text(errors="replace"))
            if len(pins) > pins_before:
                try:
                    status, _h, data = site("GET", "/")
                    if status == 200:
                        booted = True
                        break
                except OSError:
                    pass
            time.sleep(2)
        check("reboot into updated slot B", booted)
        admin = admin_login(serial)
        text = update_page_text(admin)
        check("slot B marked good after boot",
              "スロットB" in text and "なし" in text and "起動成功" in text)
        status, _h, data = site("GET", "/")
        check("site/counter preserved after update",
              status == 200 and b"SabaOS" in data)

        # Rollback -> slot A.
        admin.refresh_csrf("/update")
        status, _h, data = admin.post_form("/update/rollback", {})
        check("rollback set to previous slot",
              status == 200 and "ロールバック" in data.decode("utf-8", "replace"))
        reboot_via_admin(admin)
        pins_before = len(re.findall(r"PIN: \d{6}",
                                     serial.read_text(errors="replace")))
        deadline = time.time() + 240
        booted = False
        while time.time() < deadline:
            pins = re.findall(r"PIN: (\d{6})", serial.read_text(errors="replace"))
            if len(pins) > pins_before:
                try:
                    status, _h, data = site("GET", "/")
                    if status == 200:
                        booted = True
                        break
                except OSError:
                    pass
            time.sleep(2)
        check("rollback reboot boots", booted)
        admin = admin_login(serial)
        text = update_page_text(admin)
        check("back on slot A, history recorded",
              "（スロットA）" in text and "ロールバック" in text)
        status, _h, data = site("GET", "/")
        check("data preserved after rollback", status == 200 and b"SabaOS" in data)
    finally:
        stop(proc)


# --------------------------------------------------------------- phase D ---

def esp_offset(image: Path) -> int:
    """Byte offset of partition 1 from the GPT."""
    with open(image, "rb") as f:
        f.seek(512)
        header = f.read(512)
        entries_lba = int.from_bytes(header[72:80], "little")
        f.seek(entries_lba * 512)
        entry = f.read(128)
        first_lba = int.from_bytes(entry[32:40], "little")
        return first_lba * 512


def mtools(image: Path, *args: str, check_rc=True):
    offset = esp_offset(image)
    env = {"MTOOLS_SKIP_CHECK": "1"}
    import os
    full_env = dict(os.environ, **env)
    cmd = [args[0], "-i", f"{image}@@{offset}", *args[1:]]
    out = subprocess.run(cmd, capture_output=True, text=True, env=full_env)
    if check_rc and out.returncode != 0:
        raise RuntimeError(f"{cmd} failed: {out.stdout} {out.stderr}")
    return out


def make_legacy_image(tmp: Path) -> Path:
    """Rearrange a v0.7.0 image ESP into the pre-A/B legacy layout."""
    image = fresh_image(tmp, "d.img")
    work = tmp / "legacy"
    work.mkdir()
    # Extract slot A payload.
    mtools(image, "mcopy", "::slots/a/vmlinuz", str(work / "vmlinuz"))
    mtools(image, "mcopy", "::slots/a/initramfs.cpio.gz",
           str(work / "initramfs.cpio.gz"))
    # Remove A/B layout.
    mtools(image, "mdeltree", "::slots")
    mtools(image, "mdeltree", "::sabaos")
    for entry in ("sabaos-a.conf", "sabaos-b.conf"):
        mtools(image, "mdel", f"::loader/entries/{entry}", check_rc=False)
    # Legacy payload at ESP root.
    mtools(image, "mcopy", str(work / "vmlinuz"), "::vmlinuz")
    mtools(image, "mcopy", str(work / "initramfs.cpio.gz"),
           "::initramfs.cpio.gz")
    # Legacy entries + loader.conf.
    entries = {
        "sabaos.conf": ("SabaOS v0.7.0 (legacy layout test)", ""),
        "sabaos-fallback.conf": ("SabaOS fallback (noapic)", " noapic"),
        "sabaos-nogui.conf": ("SabaOS nogui", " phpwebos.nogui"),
    }
    for name, (title, extra) in entries.items():
        p = work / name
        p.write_text(
            f"title {title}\nlinux /vmlinuz\ninitrd /initramfs.cpio.gz\n"
            f"options console=tty0 console=ttyS0,115200 quiet loglevel=3{extra}\n")
        mtools(image, "mcopy", "-o", str(p), f"::loader/entries/{name}")
    loader = work / "loader.conf"
    loader.write_text("timeout 3\ndefault sabaos.conf\nconsole-mode keep\n")
    mtools(image, "mcopy", "-o", str(loader), "::loader/loader.conf")
    return image


def phase_d(tmp: Path):
    print("\n== Phase D: legacy ESP layout migration ==")
    image = make_legacy_image(tmp)
    vars_file = fresh_vars(tmp, "vars-d.fd")
    serial = tmp / "serial-d.log"
    serial.touch()
    proc = boot(image, vars_file, serial)
    try:
        wait_site(proc, serial)
        admin = admin_login(serial)
        text = update_page_text(admin)
        check("legacy layout detected on update page",
              "旧レイアウト" in text)
        admin.refresh_csrf("/update")
        status, _h, data = admin.upload(
            "/update/apply", {},
            [("package", "sabaos-update.zip", UPDATE_ZIP.read_bytes())])
        check("first update migrates legacy ESP to A/B",
              status == 200 and "スロットB" in data.decode("utf-8", "replace"),
              f"status={status}")
        reboot_via_admin(admin)
        pins_before = len(re.findall(r"PIN: \d{6}",
                                     serial.read_text(errors="replace")))
        deadline = time.time() + 240
        booted = False
        while time.time() < deadline:
            pins = re.findall(r"PIN: (\d{6})", serial.read_text(errors="replace"))
            if len(pins) > pins_before:
                try:
                    status, _h, data = site("GET", "/")
                    if status == 200:
                        booted = True
                        break
                except OSError:
                    pass
            time.sleep(2)
        check("migrated system boots slot B", booted)
        admin = admin_login(serial)
        text = update_page_text(admin)
        check("A/B layout after migration, old slot kept",
              "旧レイアウト" not in text and "スロットA" in text
              and "v0.7.0" in text)
    finally:
        stop(proc)


# --------------------------------------------------------------- phase E ---

def phase_e(tmp: Path):
    print("\n== Phase E: GUI stats/update pages ==")
    image = fresh_image(tmp, "e.img")
    vars_file = fresh_vars(tmp, "vars-e.fd")
    serial = tmp / "serial-e.log"
    serial.touch()
    mon_path = tmp / "mon-e.sock"
    qmp_path = tmp / "qmp-e.sock"
    proc = boot(image, vars_file, serial, gui=True,
                monitor_path=mon_path, qmp_path=qmp_path)
    try:
        wait_site(proc, serial)
        for _ in range(3):
            site("GET", "/style.css")
        time.sleep(2)
        mon = Monitor(mon_path)
        qmp = Qmp(qmp_path)
        # Tree rows (27px, 概要 center y=137): 統計 is row 6, アップデート row 13.
        qmp.click(120, 137 + 27 * 6)
        save_shot(mon, tmp, "gui-stats")
        check("GUI stats page screenshot", (ROOT / "docs/gui-stats.png").exists())
        qmp.click(120, 137 + 27 * 13)
        save_shot(mon, tmp, "gui-update")
        check("GUI update page screenshot", (ROOT / "docs/gui-update.png").exists())
        # Admin HTML snapshot (stats page, CSRF redacted).
        admin = admin_login(serial)
        _s, _h, data = admin.req("GET", "/stats")
        html = re.sub(rb'value="[0-9a-f]{16,}"', b'value="REDACTED"', data)
        (ROOT / "docs/admin.html").write_bytes(html)
        check("admin stats HTML saved", b"<svg" in html)
    finally:
        stop(proc)


def main():
    if not IMAGE.exists():
        raise SystemExit(f"image not found: {IMAGE}")
    if not UPDATE_ZIP.exists():
        raise SystemExit(f"update zip not found: {UPDATE_ZIP}")
    tmp = Path(tempfile.mkdtemp(prefix="sabaos-v070-", dir=str(ROOT / "build")))
    print(f"work dir: {tmp}")
    image, vars_file = phase_a(tmp)
    total = phase_b(tmp, image, vars_file)
    phase_b_reboot(tmp, image, vars_file, total)
    phase_c(tmp)
    phase_d(tmp)
    phase_e(tmp)
    passed = sum(1 for _n, ok, _d in results if ok)
    print(f"\n{passed}/{len(results)} passed")
    for name, ok, detail in results:
        if not ok:
            print(f"  FAILED: {name} ({detail})")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
