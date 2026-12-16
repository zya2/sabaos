#!/usr/bin/env python3
"""Boot SabaOS in QEMU (UEFI, from the disk image) and verify it.

v0.3.2 checks, over two boots of the SAME disk image copy:
  boot 1: the 14 HTTP checks from v0.1.x (PHP execution + version, $_GET,
          POST form, static CSS, 404, traversal blocked, .php executed
          not leaked, flat-file counter increments)
  boot 2: after a hard power cut (QEMU terminated), the access counter
          CONTINUES from boot 1 instead of resetting (ext4 /data
          persistence), a file added to the FAT32 www partition before
          boot 1 is still served, and the console reports disk-backed
          www/data (not the RAM fallback).

Usage: python3 scripts/test-qemu.py [--port 18080] [--nic e1000]
       [--storage virtio|sata|usb|ide] [--machine pc|q35]
       [--entry default|fallback] [--image build/sabaos-v0.7.0.img]
Defaults match the shipped Windows starter (UEFI, -machine pc, virtio
disk + virtio-net, normal boot entry without noapic).
Requires the disk image (run build.py first), qemu-system-x86_64,
OVMF firmware and mtools on PATH.
"""

import http.client
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def arg(name: str, default: str) -> str:
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


PORT = int(arg("--port", "18080"))
NIC = arg("--nic", "virtio-net-pci")
STORAGE = arg("--storage", "virtio")
MACHINE = arg("--machine", "pc")
ENTRY = arg("--entry", "default")
IMAGE = Path(arg("--image", str(ROOT / "build/sabaos-v0.7.0.img")))

# Partition offsets in the disk image (mirror build.py layout).
ESP_OFFSET = 1 * 1024 * 1024
WWW_OFFSET = (1 + 128) * 1024 * 1024

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))


def request(method: str, path: str, body: bytes | None = None, headers: dict | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=15)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, hdrs, data.decode("utf-8", "replace")


def counter_of(body: str) -> int | None:
    m = re.search(r"アクセスカウンタ</th><td>(\d+)", body)
    return int(m.group(1)) if m else None


def find_ovmf() -> tuple[Path, Path]:
    for code, vars_template in [
        (Path("/usr/share/OVMF/OVMF_CODE_4M.fd"), Path("/usr/share/OVMF/OVMF_VARS_4M.fd")),
        (Path.home() / "workspace/.tools-root/usr/share/OVMF/OVMF_CODE_4M.fd",
         Path.home() / "workspace/.tools-root/usr/share/OVMF/OVMF_VARS_4M.fd"),
        (Path("/usr/share/OVMF/OVMF_CODE.fd"), Path("/usr/share/OVMF/OVMF_VARS.fd")),
    ]:
        if code.exists() and vars_template.exists():
            return code, vars_template
    raise SystemExit("OVMF firmware not found (install the ovmf package)")


def boot(image: Path, vars_file: Path, serial: Path) -> subprocess.Popen:
    code, _ = find_ovmf()
    storage_args = {
        "virtio": ["-drive", f"file={image},format=raw,if=virtio"],
        "ide": ["-drive", f"file={image},format=raw,if=ide"],
        "sata": [
            "-device", "ich9-ahci,id=ahci",
            "-drive", f"file={image},format=raw,if=none,id=disk",
            "-device", "ide-hd,drive=disk,bus=ahci.0",
        ],
        "usb": [
            "-device", "qemu-xhci,id=xhci",
            "-drive", f"file={image},format=raw,if=none,id=disk",
            "-device", "usb-storage,drive=disk,bus=xhci.0,bootindex=1",
        ],
    }[STORAGE]
    return subprocess.Popen(
        [
            "qemu-system-x86_64",
            "-machine", MACHINE,
            "-m", "512",
            "-smp", "2",
            "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
            "-drive", f"if=pflash,format=raw,file={vars_file}",
            *storage_args,
            "-netdev", f"user,id=net0,hostfwd=tcp::{PORT}-:80",
            "-device", f"{NIC},netdev=net0",
            "-device", "virtio-rng-pci",
            "-serial", f"file:{serial}",
            "-display", "none",
            "-monitor", "none",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def wait_http(qemu: subprocess.Popen, timeout: float = 120) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if qemu.poll() is not None:
            return False
        try:
            status, _, _ = request("GET", "/style.css")
            if status == 200:
                return True
        except OSError:
            time.sleep(0.5)
    return False


def power_cut(qemu: subprocess.Popen) -> None:
    """Terminate QEMU abruptly: the guest gets no shutdown, like pulling
    the plug. Persistence must survive this."""
    qemu.terminate()
    try:
        qemu.wait(timeout=5)
    except subprocess.TimeoutExpired:
        qemu.kill()
        qemu.wait(timeout=5)


def main() -> int:
    if not IMAGE.exists():
        raise SystemExit(f"disk image not found: {IMAGE} (run build.py first)")
    print(f"config: machine={MACHINE} storage={STORAGE} nic={NIC} entry={ENTRY} port={PORT}")
    print(f"image:  {IMAGE} ({IMAGE.stat().st_size:,} bytes)")

    # Work under build/ (the disk image copy is ~770 MiB; /tmp may be a
    # small tmpfs). The copy is sparse where the filesystem allows.
    work = Path(tempfile.mkdtemp(prefix="test-", dir=ROOT / "build"))
    image = work / "disk.img"
    if shutil.which("cp"):
        subprocess.run(["cp", "--sparse=always", str(IMAGE), str(image)], check=True)
    else:
        shutil.copyfile(IMAGE, image)
    _, vars_template = find_ovmf()
    vars_file = work / "OVMF_VARS.fd"
    shutil.copyfile(vars_template, vars_file)

    env = dict(os.environ, MTOOLS_SKIP_CHECK="1")
    # A file placed on the www partition before first boot (as Hiromu
    # would from Windows) must be served on both boots.
    marker = work / "persist-test.txt"
    marker.write_text("www-persistence-ok\n")
    subprocess.run(
        ["mcopy", "-i", f"{image}@@{WWW_OFFSET}", str(marker), "::/persist-test.txt"],
        check=True, env=env,
    )
    if ENTRY == "fallback":
        conf = work / "loader.conf"
        conf.write_text("timeout 3\ndefault sabaos-fallback.conf\nconsole-mode keep\n")
        subprocess.run(
            ["mcopy", "-o", "-i", f"{image}@@{ESP_OFFSET}", str(conf),
             "::/loader/loader.conf"],
            check=True, env=env,
        )

    serial1 = work / "serial-boot1.log"
    serial2 = work / "serial-boot2.log"
    counter_boot1 = None

    # ---------------------------------------------------------- boot 1 --
    qemu = boot(image, vars_file, serial1)
    try:
        up = wait_http(qemu)
        check("boots via UEFI from disk image, serves HTTP", up)
        if not up:
            print(serial1.read_text(errors="replace"))
            return 1

        status, _, body = request("GET", "/")
        check("GET / executes index.php", status == 200 and "SabaOS" in body,
              f"status={status}")
        m = re.search(r"PHPバージョン</th><td>([0-9.]+)", body)
        check("real PHP version reported", bool(m),
              f"phpversion={m.group(1) if m else '?'}")
        check("mbstring extension works", "有効" in body)
        counter1 = counter_of(body)

        status, _, body = request("GET", "/?" + urllib.parse.urlencode({"name": "ひろむ"}))
        check("$_GET reflected (UTF-8)", status == 200 and "ひろむ" in body,
              f"status={status}")

        form = urllib.parse.urlencode({"message": "テスト投稿123"}).encode()
        status, _, body = request(
            "POST", "/", body=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        check("POST form works", status == 200 and "テスト投稿123" in body,
              f"status={status}")
        counter2 = counter_of(body)
        check(
            "flat-file counter increments",
            counter1 is not None and counter2 is not None and counter2 > counter1,
            f"{counter1} -> {counter2}",
        )

        status, hdrs, _ = request("GET", "/style.css")
        check(
            "static CSS + content type",
            status == 200 and hdrs.get("content-type", "").startswith("text/css"),
            f"status={status} content-type={hdrs.get('content-type')}",
        )

        status, _, _ = request("GET", "/no-such-page.html")
        check("404 for missing file", status == 404, f"status={status}")

        status, _, body = request("GET", "/../etc/passwd")
        check("traversal /../ blocked", status in (403, 404) and "root:" not in body,
              f"status={status}")
        status, _, body = request("GET", "/%2e%2e/%2e%2e/etc/passwd")
        check("encoded traversal blocked", status in (403, 404) and "root:" not in body,
              f"status={status}")

        status, _, body = request("GET", "/index.php")
        check(
            "direct .php executes, source not leaked",
            status == 200 and "<?php" not in body and "counterFile" not in body,
            f"status={status}",
        )

        status, _, body = request("HEAD", "/style.css")
        check("HEAD works, empty body", status == 200 and body == "", f"status={status}")

        status, _, _ = request("DELETE", "/style.css")
        check("unsupported method rejected", status == 405, f"status={status}")

        # Final counter value of boot 1, then pull the plug.
        _, _, body = request("GET", "/")
        counter_boot1 = counter_of(body)
    finally:
        power_cut(qemu)

    # ---------------------------------------------------------- boot 2 --
    qemu = boot(image, vars_file, serial2)
    try:
        up = wait_http(qemu)
        check("reboots from same image after power cut", up)
        if not up:
            print(serial2.read_text(errors="replace"))
            return 1
        _, _, body = request("GET", "/")
        counter_boot2 = counter_of(body)
        check(
            "counter persists across reboot (not reset)",
            counter_boot1 is not None and counter_boot2 is not None
            and counter_boot2 > counter_boot1,
            f"boot1 last={counter_boot1} boot2 first={counter_boot2}",
        )
        status, _, body = request("GET", "/persist-test.txt")
        check(
            "www partition file persists and is served",
            status == 200 and "www-persistence-ok" in body,
            f"status={status}",
        )
    finally:
        power_cut(qemu)

    console = serial1.read_text(errors="replace") + serial2.read_text(errors="replace")
    check(
        "console reports disk-backed www+data (no RAM fallback)",
        console.count("persistence: www=disk data=disk") >= 2,
    )

    for label, serial in (("boot 1", serial1), ("boot 2", serial2)):
        print(f"\n--- guest console ({label}, last 40 lines) ---")
        lines = serial.read_text(errors="replace").strip().splitlines()
        print("\n".join(lines[-40:]))

    failed = [name for name, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed "
          f"(machine={MACHINE} storage={STORAGE} nic={NIC} entry={ENTRY})")
    print(f"test work dir: {work}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
