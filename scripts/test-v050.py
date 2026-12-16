#!/usr/bin/env python3
"""Boot SabaOS v0.5.0 in QEMU and verify FastCGI + HTTPS + settings.

Two boots of the SAME disk image copy:
  boot 1: FastCGI GET/POST/status/redirect/headers, concurrency,
          HTTPS + cert fingerprint vs admin display, CGI<->FastCGI
          switch + benchmark (sequential median + 8-parallel),
          production/development presets (301 + HSTS + error display),
          settings save/validation/worker count, PHP timeout recovery,
          worker recycle, cert import valid/invalid, self-signed
          regeneration, NTP status, HTTP port change (restart-required).
  boot 2: settings + certificate persist, site answers on the new
          HTTP port only.

Usage: python3 scripts/test-v050.py [--image build/sabaos-v0.7.0.img]
Benchmark environment is QEMU TCG (software emulation); numbers are
relative CGI-vs-FastCGI on the same emulated machine, not real-hardware
performance.
"""

import concurrent.futures
import hashlib
import http.client
import io
import json
import re
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def arg(name: str, default: str) -> str:
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


SITE_PORT = int(arg("--site-port", "18090"))
ADMIN_PORT = int(arg("--admin-port", "18091"))
HTTPS_PORT = int(arg("--https-port", "18092"))
ALT_SITE_PORT = int(arg("--alt-site-port", "18093"))  # -> guest 8088
IMAGE = Path(arg("--image", str(ROOT / "build/sabaos-v0.7.0.img")))

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""), flush=True)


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


def https_request(path, timeout=30):
    ctx = ssl._create_unverified_context()
    conn = http.client.HTTPSConnection("127.0.0.1", HTTPS_PORT, timeout=timeout, context=ctx)
    conn.request("GET", path)
    version = conn.sock.version() if conn.sock else "?"
    resp = conn.getresponse()
    data = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, hdrs, data, version


def cert_fingerprint() -> str:
    ctx = ssl._create_unverified_context()
    with socket.create_connection(("127.0.0.1", HTTPS_PORT), timeout=15) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
            der = tls.getpeercert(binary_form=True)
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


class Admin:
    """Admin client. HTTPS by default since v0.6.0; flips scheme
    automatically when presets switch admin_https on/off."""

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
        if sc:
            self.cookie = sc.split(";")[0]
        return status, data

    def refresh_csrf(self):
        status, _, data = self.req("GET", "/settings")
        m = re.search(rb'name="_csrf" value="([0-9a-f]+)"', data)
        self.csrf = m.group(1).decode() if m else None
        return status, data.decode("utf-8", "replace")

    def post_form(self, path, fields):
        fields = {"_csrf": self.csrf, **fields}
        return self.req("POST", path, urllib.parse.urlencode(fields).encode(),
                        {"Content-Type": "application/x-www-form-urlencoded"})

    def upload(self, path, fields, files):
        boundary = "----sabaosv050test"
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


def boot(image: Path, vars_file: Path, serial: Path) -> subprocess.Popen:
    code, _ = find_ovmf()
    return subprocess.Popen(
        [
            "qemu-system-x86_64",
            "-machine", "pc",
            "-m", "512",
            "-smp", "2",
            "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
            "-drive", f"if=pflash,format=raw,file={vars_file}",
            "-drive", f"file={image},format=raw,if=virtio",
            "-netdev",
            (f"user,id=net0,hostfwd=tcp::{SITE_PORT}-:80,"
             f"hostfwd=tcp::{ADMIN_PORT}-:8080,"
             f"hostfwd=tcp::{HTTPS_PORT}-:443,"
             f"hostfwd=tcp::{ALT_SITE_PORT}-:8088"),
            "-device", "virtio-net-pci,netdev=net0",
            "-device", "virtio-rng-pci",
            "-serial", f"file:{serial}",
            "-display", "none",
            "-monitor", "none",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def wait_site(port, proc, serial: Path, timeout=240):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise SystemExit(f"QEMU exited early; serial:\n{serial.read_text(errors='replace')[-3000:]}")
        try:
            status, _, data = request(port, "GET", "/", timeout=10)
            if status in (200, 301):
                return status, data
        except OSError:
            pass
        time.sleep(2)
    raise SystemExit(f"site did not come up; serial:\n{serial.read_text(errors='replace')[-3000:]}")


def read_pin(serial: Path, timeout=60) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        pins = re.findall(r"PIN: (\d{6})", serial.read_text(errors="replace"))
        if pins:
            return pins[-1]
        time.sleep(1)
    raise SystemExit("admin PIN not found in serial log")


PROBE_PHP = b"""<?php
$mode = $_GET['mode'] ?? '';
if ($mode === 'status') { http_response_code(418); echo "teapot"; exit; }
if ($mode === 'redirect') { header('Location: /probe.php?mode=landed'); exit; }
header('X-Probe: yes');
echo json_encode([
  'method' => $_SERVER['REQUEST_METHOD'],
  'https' => $_SERVER['HTTPS'] ?? '',
  'engine' => $_SERVER['SABAOS_ENGINE'] ?? '',
  'mode' => $_SERVER['SABAOS_MODE'] ?? '',
  'post' => $_POST['msg'] ?? '',
  'q' => $_GET['q'] ?? '',
  'opcache' => (function_exists('opcache_get_status') && opcache_get_status()) ? 'on' : 'off',
]);
"""
SLOW_PHP = b"<?php sleep((int)($_GET['sec'] ?? 1)); echo 'slept';"
ERR_PHP = b"<?php echo $undefined_var_xyz; undefined_function_xyz();"
BENCH_PHP = b"""<?php
$acc = 0;
for ($i = 0; $i < 3000; $i++) { $acc += crc32("sabaos" . $i); }
echo "bench-ok " . $acc;
"""

# Mirror of the settings form (checkboxes present only when on).
FORM = {
    "hostname": "sabaos", "network_mode": "dhcp",
    "static_ip": "192.168.1.100", "static_prefix": "24",
    "static_gateway": "192.168.1.1", "static_dns": "1.1.1.1",
    "http_port": "80", "https_port": "443", "admin_port": "8080",
    "https_enabled": "1",
    "php_engine": "fastcgi", "php_workers": "4", "php_recycle": "500",
    "php_timeout": "30", "max_body_mb": "8", "opcache": "1",
    "index_files": "index.php,index.html", "access_log": "1",
    "admin_enabled": "1", "admin_session_minutes": "60",
    "timezone": "Asia/Tokyo", "gui_dim_minutes": "3",
    "backup_retention": "10", "ntp_enabled": "1",
    "ntp_server": "ntp.nict.jp",
    "admin_https": "1", "acme_email": "",
    "acme_directory_kind": "production", "acme_directory_custom": "",
    "acme_auto_renew": "1",
}


def save_settings(admin: Admin, **changes):
    for k, v in changes.items():
        if v is None:
            FORM.pop(k, None)
        else:
            FORM[k] = str(v)
    return admin.post_form("/settings/save", dict(FORM))


def bench(label: str):
    # Warm up, then sequential median + 8-parallel throughput.
    for _ in range(3):
        request(SITE_PORT, "GET", "/bench.php")
    times = []
    start = time.time()
    for _ in range(25):
        t0 = time.time()
        status, _, data = request(SITE_PORT, "GET", "/bench.php")
        times.append((time.time() - t0) * 1000)
        assert status == 200 and b"bench-ok" in data, (status, data[:100])
    seq_elapsed = time.time() - start
    median = statistics.median(times)

    def one(_):
        status, _, data = request(SITE_PORT, "GET", "/bench.php")
        return status == 200 and b"bench-ok" in data

    start = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        oks = list(ex.map(one, range(64)))
    par_elapsed = time.time() - start
    print(f"BENCH {label}: sequential median {median:.1f} ms/req, "
          f"{25 / seq_elapsed:.2f} req/s; 8-parallel {64 / par_elapsed:.2f} req/s "
          f"({sum(oks)}/64 ok)", flush=True)
    return median, 25 / seq_elapsed, 64 / par_elapsed, all(oks)


def main() -> int:
    if not IMAGE.exists():
        raise SystemExit(f"image not found: {IMAGE} (run build.py first)")
    tmp = Path(tempfile.mkdtemp(prefix="sabaos-v050-", dir=ROOT / "build"))
    image = tmp / "disk.img"
    subprocess.run(["cp", "--sparse=always", str(IMAGE), str(image)], check=True)
    _, vars_template = find_ovmf()
    vars_file = tmp / "OVMF_VARS.fd"
    shutil.copyfile(vars_template, vars_file)
    serial = tmp / "serial.log"
    serial.touch()

    proc = boot(image, vars_file, serial)
    try:
        status, data = wait_site(SITE_PORT, proc, serial)
        body = data.decode("utf-8", "replace")
        check("boot1 site 200 via FastCGI", status == 200 and "fastcgi" in body,
              f"status={status}")
        pin = read_pin(serial)
        admin = Admin()
        status, _ = admin.login(pin)
        check("admin login", status in (200, 303), f"status={status}")
        status, settings_html = admin.refresh_csrf()
        check("settings page loads", status == 200 and "本番モード" in settings_html)
        check("settings shows FastCGI workers",
              "ワーカー 4/4" in settings_html or "4/4 稼働" in settings_html)
        check("NTP status shown", "NTP" in settings_html and
              ("同期済み" in settings_html or "未同期" in settings_html))

        # Upload probe files through the admin.
        for name, content in [("probe.php", PROBE_PHP), ("slow.php", SLOW_PHP),
                              ("err.php", ERR_PHP), ("bench.php", BENCH_PHP)]:
            status, _, _ = admin.upload("/upload", {"dir": ""}, [("files", name, content)])
            assert status in (200, 303), (name, status)
        check("probe files uploaded via admin", True)

        status, hdrs, data = request(SITE_PORT, "GET", "/probe.php?q=hello")
        probe = json.loads(data)
        check("FastCGI GET params", status == 200 and probe["q"] == "hello"
              and probe["engine"] == "fastcgi" and probe["https"] == "", str(probe))
        check("FastCGI custom header + no X-Powered-By",
              hdrs.get("x-probe") == "yes" and "x-powered-by" not in hdrs)
        check("OPcache on in FastCGI worker", probe["opcache"] == "on", str(probe))

        status, _, data = request(
            SITE_PORT, "POST", "/probe.php",
            urllib.parse.urlencode({"msg": "テスト投稿123"}).encode(),
            {"Content-Type": "application/x-www-form-urlencoded"})
        probe = json.loads(data)
        check("FastCGI POST body", status == 200 and probe["method"] == "POST"
              and probe["post"] == "テスト投稿123", str(probe))

        status, _, data = request(SITE_PORT, "GET", "/probe.php?mode=status")
        check("FastCGI status 418", status == 418 and data == b"teapot", f"status={status}")
        status, hdrs, _ = request(SITE_PORT, "GET", "/probe.php?mode=redirect")
        check("FastCGI redirect 302", status == 302
              and hdrs.get("location", "").endswith("mode=landed"), str(hdrs.get("location")))

        # Concurrency: 8 x sleep(1) on 4 workers should queue in ~2 waves.
        start = time.time()
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            results8 = list(ex.map(
                lambda _: request(SITE_PORT, "GET", "/slow.php?sec=1", timeout=60)[0],
                range(8)))
        elapsed = time.time() - start
        check("8 concurrent sleep(1) all 200, queued on 4 workers",
              all(s == 200 for s in results8) and elapsed < 6.0,
              f"{elapsed:.1f}s statuses={results8}")

        # HTTPS + fingerprint vs admin display.
        status, hdrs, data, tls_version = https_request("/probe.php")
        probe = json.loads(data)
        check("HTTPS GET with HTTPS=on", status == 200 and probe["https"] == "on"
              and probe["engine"] == "fastcgi", f"{tls_version} {probe}")
        fp1 = cert_fingerprint()
        _, settings_html = admin.refresh_csrf()
        check("cert fingerprint matches admin display", fp1 in settings_html, fp1)
        check("self-signed cert shown", "自己署名" in settings_html)

        # Benchmark FastCGI, then switch to CGI and benchmark again.
        fcgi_median, fcgi_seq, fcgi_par, fcgi_ok = bench("FastCGI")
        check("FastCGI benchmark completed", fcgi_ok)
        status, _, _ = save_settings(admin, php_engine="cgi")
        check("engine switch to CGI saved", status in (200, 303), f"status={status}")
        time.sleep(1)
        status, _, data = request(SITE_PORT, "GET", "/probe.php")
        probe = json.loads(data)
        check("CGI engine effective", probe["engine"] == "cgi", str(probe))
        cgi_median, cgi_seq, cgi_par, cgi_ok = bench("CGI")
        check("CGI benchmark completed", cgi_ok)
        check("FastCGI faster than CGI (median)",
              fcgi_median < cgi_median,
              f"fastcgi {fcgi_median:.1f}ms vs cgi {cgi_median:.1f}ms")
        status, _, _ = save_settings(admin, php_engine="fastcgi")
        time.sleep(2)
        status, _, data = request(SITE_PORT, "GET", "/probe.php")
        check("engine switch back to FastCGI",
              json.loads(data)["engine"] == "fastcgi")

        # Production preset: 301 + HSTS + error display off.
        status, _, _ = admin.post_form("/settings/preset", {"preset": "production"})
        FORM.update({"redirect_https": "1", "hsts": "1"})
        FORM.pop("error_display", None)
        check("production preset saved", status in (200, 303), f"status={status}")
        status, hdrs, _ = request(SITE_PORT, "GET", "/probe.php")
        check("HTTP 301 to HTTPS in production mode", status == 301
              and hdrs.get("location", "").startswith("https://"),
              f"status={status} loc={hdrs.get('location')}")
        status, hdrs, data, _ = https_request("/probe.php")
        check("HSTS header in production mode",
              "strict-transport-security" in hdrs, str(hdrs.get("strict-transport-security")))
        check("mode=production visible to PHP",
              json.loads(data)["mode"] == "production")
        status, _, data, _ = https_request("/err.php")
        check("error display OFF in production mode",
              b"Fatal error" not in data and b"Warning" not in data,
              f"status={status} body={data[:80]!r}")

        # Development preset: redirect off, errors shown.
        status, _, _ = admin.post_form("/settings/preset", {"preset": "development"})
        FORM.pop("redirect_https", None)
        FORM.pop("hsts", None)
        FORM["error_display"] = "1"
        check("development preset saved", status in (200, 303), f"status={status}")
        status, _, _ = request(SITE_PORT, "GET", "/probe.php")
        check("HTTP 200 again in development mode", status == 200)
        status, _, data = request(SITE_PORT, "GET", "/err.php")
        check("error display ON in development mode",
              b"Warning" in data or b"Fatal error" in data,
              f"status={status} body={data[:80]!r}")
        # Back to production-safe defaults for the rest (custom mode).
        save_settings(admin, error_display=None)
        time.sleep(2)

        # Settings validation + worker count.
        status, _, data = save_settings(admin, php_workers="99")
        check("invalid worker count rejected", status == 400
              and "ワーカー" in data.decode("utf-8", "replace"), f"status={status}")
        FORM["php_workers"] = "4"  # rejected save must not stick
        status, _, _ = save_settings(admin, php_workers="2")
        check("worker count 2 saved", status in (200, 303), f"status={status}")
        time.sleep(2)
        _, settings_html = admin.refresh_csrf()
        check("pool running 2 workers", "2/2" in settings_html)
        status, _, data = request(SITE_PORT, "GET", "/probe.php")
        check("site works on 2 workers", status == 200
              and json.loads(data)["engine"] == "fastcgi")
        save_settings(admin, php_workers="4")
        time.sleep(2)

        # Timeout recovery: slow request killed, pool recovers.
        save_settings(admin, php_timeout="2")
        time.sleep(2)
        start = time.time()
        status, _, _ = request(SITE_PORT, "GET", "/slow.php?sec=10", timeout=60)
        elapsed = time.time() - start
        check("PHP timeout returns 504", status == 504 and elapsed < 20,
              f"status={status} {elapsed:.1f}s")
        time.sleep(2)
        status, _, data = request(SITE_PORT, "GET", "/probe.php")
        check("worker recovered after timeout kill", status == 200
              and json.loads(data)["engine"] == "fastcgi")
        save_settings(admin, php_timeout="30")
        time.sleep(2)

        # Recycle after 1 request: repeated requests keep working.
        save_settings(admin, php_recycle="1")
        time.sleep(2)
        oks = []
        for _ in range(6):
            s, _, d = request(SITE_PORT, "GET", "/probe.php")
            oks.append(s == 200 and json.loads(d)["engine"] == "fastcgi")
        check("recycle=1 keeps serving", all(oks), str(oks))
        save_settings(admin, php_recycle="500")
        time.sleep(2)

        # Cert import: invalid rejected, valid accepted.
        status, _, _ = admin.upload(
            "/settings/cert/import",
            {"cert_pem": "not a pem", "key_pem": "also not"}, [])
        check("invalid cert import rejected", status == 400, f"status={status}")
        cert_pem = tmp / "import-cert.pem"
        key_pem = tmp / "import-key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(key_pem), "-out", str(cert_pem), "-days", "365",
             "-subj", "/CN=example.test/O=SabaOS Test"],
            check=True, capture_output=True)
        # Mismatched key first.
        other_key = tmp / "other-key.pem"
        subprocess.run(["openssl", "genrsa", "-out", str(other_key), "2048"],
                       check=True, capture_output=True)
        status, _, _ = admin.upload(
            "/settings/cert/import",
            {"cert_pem": cert_pem.read_text(),
             "key_pem": other_key.read_text()}, [])
        check("mismatched key import rejected", status == 400, f"status={status}")
        status, _, _ = admin.upload(
            "/settings/cert/import",
            {"cert_pem": cert_pem.read_text(),
             "key_pem": key_pem.read_text()}, [])
        check("valid cert import accepted", status in (200, 303), f"status={status}")
        time.sleep(1)
        fp2 = cert_fingerprint()
        _, settings_html = admin.refresh_csrf()
        check("imported cert served + shown", fp2 != fp1 and fp2 in settings_html
              and "example.test" in settings_html, fp2)

        # Regenerate self-signed.
        status, _, _ = admin.post_form("/settings/cert/regenerate", {})
        check("self-signed regenerate saved", status in (200, 303), f"status={status}")
        time.sleep(1)
        fp3 = cert_fingerprint()
        _, settings_html = admin.refresh_csrf()
        check("regenerated cert served + shown", fp3 != fp2 and fp3 in settings_html
              and "自己署名" in settings_html, fp3)

        # HTTP port change is restart-required; verify after reboot.
        status, hdrs, _ = save_settings(admin, http_port="8088")
        loc = urllib.parse.unquote(hdrs.get("location", ""))
        check("HTTP port change saved with restart note",
              status in (200, 303) and "再起動" in loc, f"status={status} loc={loc}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()

    # Boot 2: persistence of settings + certificate + new HTTP port.
    serial2 = tmp / "serial2.log"
    serial2.touch()
    proc = boot(image, vars_file, serial2)
    try:
        status, data = wait_site(ALT_SITE_PORT, proc, serial2)
        check("boot2 site on new HTTP port 8088", status == 200
              and "fastcgi" in data.decode("utf-8", "replace"), f"status={status}")
        try:
            request(SITE_PORT, "GET", "/", timeout=8)
            old_port_dead = False
        except OSError:
            old_port_dead = True
        check("boot2 old HTTP port 80 closed", old_port_dead)
        pin = read_pin(serial2)
        admin = Admin()
        admin.login(pin)
        _, settings_html = admin.refresh_csrf()
        check("settings persist across reboot (http_port 8088)",
              'name="http_port" value="8088"' in settings_html)
        fp4 = cert_fingerprint()
        check("certificate persists across reboot", fp4 == fp3, fp4)
        check("cert fingerprint still in admin display", fp4 in settings_html)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()

    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\n{passed}/{len(results)} checks passed")
    print(f"BENCH-SUMMARY fastcgi_median_ms={fcgi_median:.1f} cgi_median_ms={cgi_median:.1f} "
          f"fastcgi_seq_rps={fcgi_seq:.2f} cgi_seq_rps={cgi_seq:.2f} "
          f"fastcgi_par8_rps={fcgi_par:.2f} cgi_par8_rps={cgi_par:.2f}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
