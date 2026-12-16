#!/usr/bin/env python3
"""Boot SabaOS in QEMU and verify the web admin (HTTPS since v0.6.0) end to end.

Two boots of the SAME disk image copy:
  boot 1: PIN from serial log, unauthenticated access blocked, wrong
          PIN rejected, correct PIN -> session cookie, CSRF-less POST
          blocked, upload/edit/mkdir/rename/delete/download, zip
          deploy merge + wrapper-folder + replace-all with backup,
          rollback, zip-slip + traversal blocked, admin/site port
          separation, logout, login rate limit.
  boot 2: deployed page and backups persist, PIN changed, old
          session invalid.

Usage: python3 scripts/test-admin.py [--site-port 18082]
       [--admin-port 18083] [--image build/sabaos-v0.7.0.img]
       [--save-html docs/admin.html]
"""

import http.client
import io
import re
import shutil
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


SITE_PORT = int(arg("--site-port", "18082"))
ADMIN_PORT = int(arg("--admin-port", "18083"))
IMAGE = Path(arg("--image", str(ROOT / "build/sabaos-v0.7.0.img")))
SAVE_HTML = arg("--save-html", "")

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))


def request(port, method, path, body=None, headers=None, https=False):
    if https:
        conn = http.client.HTTPSConnection(
            "127.0.0.1", port, timeout=20,
            context=ssl._create_unverified_context())
    else:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, hdrs, data


def site(path):
    return request(SITE_PORT, "GET", path)


class Admin:
    """Admin client. HTTPS by default since v0.6.0; flips scheme
    automatically if the server disagrees (preset switching)."""

    def __init__(self):
        self.cookie = None
        self.csrf = None
        self.https = True

    def req(self, method, path, body=None, headers=None, cookie=True):
        h = dict(headers or {})
        if cookie and self.cookie:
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
            {"Content-Type": "application/x-www-form-urlencoded"}, cookie=False)
        sc = hdrs.get("set-cookie", "")
        if sc:
            self.cookie = sc.split(";")[0]
        return status, hdrs, data

    def refresh_csrf(self):
        status, _, data = self.req("GET", "/")
        m = re.search(rb'name="_csrf" value="([0-9a-f]+)"', data)
        self.csrf = m.group(1).decode() if m else None
        return status, data

    def post_form(self, path, fields, csrf=True):
        if csrf and self.csrf:
            fields = {"_csrf": self.csrf, **fields}
        return self.req("POST", path, urllib.parse.urlencode(fields).encode(),
                        {"Content-Type": "application/x-www-form-urlencoded"})

    def upload(self, path, fields, files, csrf=True):
        boundary = "----sabaostest7f3a"
        out = io.BytesIO()
        if csrf and self.csrf:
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


def make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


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
            "qemu-system-x86_64", "-machine", "pc", "-m", "512", "-smp", "2",
            "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
            "-drive", f"if=pflash,format=raw,file={vars_file}",
            "-drive", f"file={image},format=raw,if=virtio",
            "-netdev", f"user,id=net0,hostfwd=tcp::{SITE_PORT}-:80,"
                       f"hostfwd=tcp::{ADMIN_PORT}-:8080",
            "-device", "virtio-net-pci,netdev=net0",
            "-device", "virtio-rng-pci",
            "-serial", f"file:{serial}",
            "-display", "none", "-monitor", "none",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def wait_pin(qemu, serial: Path, timeout=120) -> str | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if qemu.poll() is not None:
            return None
        if serial.exists():
            m = re.search(r"PIN: (\d{6})", serial.read_text(errors="replace"))
            if m:
                try:
                    status, _, _ = request(ADMIN_PORT, "GET", "/")
                    s_status, _, _ = request(SITE_PORT, "GET", "/style.css")
                    if status in (200, 301, 403) and s_status == 200:  # 301 = admin HTTPS redirect
                        return m.group(1)
                except OSError:
                    pass
        time.sleep(0.5)
    return None


def power_cut(qemu) -> None:
    qemu.terminate()
    try:
        qemu.wait(timeout=5)
    except subprocess.TimeoutExpired:
        qemu.kill()
        qemu.wait(timeout=5)


def main() -> int:
    if not IMAGE.exists():
        raise SystemExit(f"disk image not found: {IMAGE} (run build.py first)")
    print(f"image: {IMAGE} ({IMAGE.stat().st_size:,} bytes) "
          f"site={SITE_PORT} admin={ADMIN_PORT}")
    work = Path(tempfile.mkdtemp(prefix="test-admin-", dir=ROOT / "build"))
    image = work / "disk.img"
    subprocess.run(["cp", "--sparse=always", str(IMAGE), str(image)], check=True)
    _, vars_template = find_ovmf()
    vars_file = work / "OVMF_VARS.fd"
    shutil.copy(vars_template, vars_file)

    # ---------------- boot 1 ----------------
    serial1 = work / "serial1.log"
    qemu = boot(image, vars_file, serial1)
    try:
        pin = wait_pin(qemu, serial1)
        check("PIN printed to serial console", pin is not None, pin or "none")
        if not pin:
            print(serial1.read_text(errors="replace")[-3000:])
            return 1
        admin = Admin()

        status, _, data = admin.req("GET", "/", cookie=False)
        check("unauthenticated GET shows login, not file list",
              status == 200 and b'name="pin"' in data and b"index.php" not in data)
        status, _, _ = admin.upload("/upload", {"dir": ""},
                                     [("files", "x.txt", b"x")], csrf=False)
        # upload() sends no cookie only if admin.cookie is None (it is)
        check("unauthenticated upload blocked", status in (401, 403), str(status))

        wrong = "000000" if pin != "000000" else "111111"
        status, hdrs, _ = admin.login(wrong)
        check("wrong PIN rejected, no session cookie",
              "set-cookie" not in hdrs and admin.cookie is None, str(status))

        status, hdrs, _ = admin.login(pin)
        sc = hdrs.get("set-cookie", "")
        check("correct PIN logs in (redirect + cookie)",
              status in (302, 303) and admin.cookie is not None, str(status))
        check("cookie is HttpOnly + SameSite=Strict",
              "HttpOnly" in sc and "SameSite=Strict" in sc, sc.split("; ",1)[1] if "; " in sc else sc)

        status, data = admin.refresh_csrf()
        check("file manager lists index.php with CSRF token",
              status == 200 and b"index.php" in data and admin.csrf is not None)
        if SAVE_HTML:
            redacted = re.sub(rb'(name="_csrf" value=")[0-9a-f]+(")',
                              rb"\1REDACTED\2", data)
            redacted = re.sub(rb"(fd\.append\('_csrf',')[0-9a-f]+(')",
                              rb"\1REDACTED\2", redacted)
            Path(SAVE_HTML).write_bytes(redacted)
            print(f"saved admin HTML (CSRF redacted) to {SAVE_HTML}")

        status, _, _ = admin.post_form("/mkdir", {"dir": "", "name": "nocsrf"},
                                       csrf=False)
        check("CSRF-less POST blocked", status == 403, str(status))

        # Upload a new index.php -> immediately live, PHP executed.
        php = b"<?php echo 'ADMIN-UPLOAD-OK php=' . PHP_VERSION; ?>"
        status, _, _ = admin.upload("/upload", {"dir": ""},
                                     [("files", "index.php", php)])
        s_status, _, s_data = site("/")
        check("uploaded index.php live immediately (PHP executed)",
              b"ADMIN-UPLOAD-OK php=8." in s_data, f"admin={status} site={s_status}")

        # Editor: load + save.
        status, _, data = admin.req("GET", "/edit?path=index.php")
        check("editor loads file content",
              status == 200 and b"ADMIN-UPLOAD-OK" in data)
        status, _, _ = admin.post_form(
            "/save", {"path": "index.php",
                      "content": "<?php echo 'ADMIN-EDIT-OK'; ?>"})
        _, _, s_data = site("/")
        check("editor save reflected on site", b"ADMIN-EDIT-OK" in s_data)

        # Folder + upload into it + rename + download + delete.
        admin.post_form("/mkdir", {"dir": "", "name": "sub"})
        payload = bytes(range(256)) * 4
        admin.upload("/upload", {"dir": "sub"},
                     [("files", "data.bin", payload)])
        s_status, _, s_data = site("/sub/data.bin")
        check("mkdir + upload into folder served",
              s_status == 200 and s_data == payload)
        admin.post_form("/rename", {"path": "sub/data.bin",
                                    "new_name": "renamed.bin"})
        old_status, _, _ = site("/sub/data.bin")
        new_status, _, _ = site("/sub/renamed.bin")
        check("rename moves file", old_status == 404 and new_status == 200)
        status, _, data = admin.req("GET", "/download?path=sub/renamed.bin")
        check("download matches bytes", status == 200 and data == payload)
        admin.post_form("/delete", {"path": "sub/renamed.bin"})
        s_status, _, _ = site("/sub/renamed.bin")
        check("delete removes file", s_status == 404)

        # Traversal attempts.
        status, _, _ = admin.post_form("/delete", {"path": "../data/admin.conf"})
        check("traversal delete blocked", status in (400, 403), str(status))
        admin.upload("/upload", {"dir": ""},
                     [("files", "../evil.txt", b"EVIL")])
        _, _, listing = admin.req("GET", "/")
        check("traversal upload name reduced to basename inside www",
              b"evil.txt" in listing)
        admin.post_form("/delete", {"path": "evil.txt"})

        # Port separation.
        status, _, data = admin.req("GET", "/index.php")
        check("admin port does not serve site files",
              status == 404 and b"ADMIN-EDIT-OK" not in data, str(status))
        s_status, _, s_data = site("/login")
        check("site port does not serve admin",
              s_status == 404 and b'name="pin"' not in s_data, str(s_status))

        # Zip merge deploy.
        z = make_zip({"merged.txt": b"MERGED",
                      "sub/page.html": b"<p>ZIPPAGE</p>"})
        status, _, _ = admin.upload("/deploy", {"mode": "merge"},
                                     [("zipfile", "site.zip", z)])
        _, _, d1 = site("/merged.txt")
        _, _, d2 = site("/sub/page.html")
        _, _, d3 = site("/")
        check("zip merge deploy (index kept)",
              d1 == b"MERGED" and b"ZIPPAGE" in d2 and b"ADMIN-EDIT-OK" in d3,
              str(status))

        # Wrapper-folder zip.
        z = make_zip({"mysite/index.php": b"<?php echo 'WRAPPER-OK'; ?>",
                      "mysite/a.txt": b"A"})
        admin.upload("/deploy", {"mode": "merge"}, [("zipfile", "w.zip", z)])
        _, _, d1 = site("/")
        a_status, _, _ = site("/a.txt")
        m_status, _, _ = site("/mysite/a.txt")
        check("wrapper folder stripped on deploy",
              b"WRAPPER-OK" in d1 and a_status == 200 and m_status == 404)

        # Replace-all with automatic backup.
        z = make_zip({"index.php": b"<?php echo 'REPLACED-OK'; ?>"})
        admin.upload("/deploy", {"mode": "replace"}, [("zipfile", "r.zip", z)])
        _, _, d1 = site("/")
        m_status, _, _ = site("/merged.txt")
        _, _, listing = admin.req("GET", "/")
        backups = re.findall(rb"backup-[0-9\-a-z]+\.zip", listing)
        check("zip replace-all swaps site and creates backup",
              b"REPLACED-OK" in d1 and m_status == 404 and len(backups) >= 1,
              backups[0].decode() if backups else "no backup")

        # Rollback to that backup.
        admin.post_form("/backup/restore", {"name": backups[0].decode()})
        _, _, d1 = site("/")
        m_status, _, _ = site("/merged.txt")
        check("rollback restores previous site",
              b"WRAPPER-OK" in d1 and m_status == 200)

        # Zip-slip blocked, site untouched.
        z = make_zip({"../slip.txt": b"SLIP",
                      "index.php": b"<?php echo 'SLIP-OK'; ?>"})
        status, _, _ = admin.upload("/deploy", {"mode": "merge"},
                                     [("zipfile", "slip.zip", z)])
        _, _, d1 = site("/")
        s_status, _, _ = site("/slip.txt")
        check("zip-slip deploy rejected, site untouched",
              status in (400, 403) and b"WRAPPER-OK" in d1 and s_status == 404,
              str(status))

        # Download www as zip + manual backup create/delete.
        status, _, data = admin.req("GET", "/backup/download")
        names = []
        if status == 200:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = zf.namelist()
        check("download www as zip", "index.php" in names, ",".join(names[:5]))
        admin.post_form("/backup/create", {})
        _, _, listing = admin.req("GET", "/")
        backups2 = sorted(set(re.findall(rb"backup-[0-9\-a-z]+\.zip", listing)))
        check("manual backup created", len(backups2) >= 2, str(len(backups2)))
        admin.post_form("/backup/delete", {"name": backups2[-1].decode()})
        _, _, listing = admin.req("GET", "/")
        check("backup delete works",
              backups2[-1] not in listing)

        old_cookie = admin.cookie
        admin.post_form("/logout", {})
        status, _, data = admin.req("GET", "/")
        check("logout returns to login",
              b'name="pin"' in data and b"index.php" not in data)

        # Rate limit: 5 wrong, then even the correct PIN is refused.
        for _ in range(5):
            admin.login(wrong)
        status, hdrs, _ = admin.login(pin)
        check("login rate-limited after repeated failures",
              status == 429 and "set-cookie" not in hdrs, str(status))
    finally:
        power_cut(qemu)

    # ---------------- boot 2 (same image) ----------------
    serial2 = work / "serial2.log"
    qemu = boot(image, vars_file, serial2)
    try:
        pin2 = wait_pin(qemu, serial2)
        check("boot 2 PIN printed", pin2 is not None)
        check("PIN changes every boot", pin2 != pin, f"{pin} -> {pin2}")
        d1 = b""
        for _ in range(60):
            try:
                _, _, d1 = site("/")
                break
            except OSError:
                time.sleep(0.5)
        check("deployed page persists across reboot", b"WRAPPER-OK" in d1)
        admin2 = Admin()
        admin2.cookie = old_cookie
        status, _, data = admin2.req("GET", "/")
        check("old session invalid after reboot", b'name="pin"' in data)
        admin2.cookie = None
        admin2.login(pin2)
        _, _, listing = admin2.req("GET", "/")
        check("backups persist across reboot",
              b"backup-" in listing and b".zip" in listing)
        log = serial2.read_text(errors="replace")
        check("www/data disk-backed (not RAM fallback)",
              "persistence: www=disk data=disk" in log)
    finally:
        power_cut(qemu)

    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\n{passed}/{len(results)} checks passed")
    shutil.rmtree(work, ignore_errors=True)
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
