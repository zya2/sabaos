#!/usr/bin/env python3
"""Boot SabaOS in QEMU and verify the GUI dashboard and controls.

Checks: GUI renders (screendump analysis: retro RTOS/HMI face — beige
gray panel, navy title bar, LED green; not indigo, not green-on-black),
HTTP requests appear, keyboard confirm dialog
open/cancel, mouse click on the Shutdown button opens the confirm
dialog (cancelled with N), keyboard S->Y really powers off, and the
every menu/button actually works (dropdown menus, log clear, info
dialogs, DHCP renew, screen dim, minimize/restore, maximize toggle,
close-button confirm, keyboard menu navigation), and the nogui boot
entry serves HTTP with the text console only.

Saves the dashboard screenshot to docs/gui-screen.png.

Usage: python3 scripts/test-gui.py [--port 18081]
       [--image build/sabaos-v0.7.0.img]
Requires the disk image, qemu-system-x86_64, OVMF, mtools, Pillow.
"""

import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def arg(name: str, default: str) -> str:
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


PORT = int(arg("--port", "18081"))
IMAGE = Path(arg("--image", str(ROOT / "build/sabaos-v0.7.0.img")))
ESP_OFFSET = 1 * 1024 * 1024

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))


def request(method: str, path: str, body: bytes | None = None, headers: dict | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=15)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp.status, data.decode("utf-8", "replace")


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


class Monitor:
    def __init__(self, path: Path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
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
        self.cmd(f"screendump {path}")
        for _ in range(50):
            if path.exists() and path.stat().st_size > 0:
                return
            time.sleep(0.1)
        raise RuntimeError(f"screendump did not produce {path}")


class Qmp:
    """Minimal QMP client for absolute mouse events (0..32767 axes).

    HMP mouse_move scaling does not match the guest framebuffer size
    with -display none, so the click test uses QMP input-send-event,
    which is also how a real host cursor reaches the USB tablet.
    """

    def __init__(self, path: Path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
        self.sock.connect(str(path))
        self.file = self.sock.makefile("rwb")
        self.file.readline()  # greeting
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

    def mouse_move(self, x: int, y: int, w: int, h: int) -> None:
        ax = round(x * 32767 / w)
        ay = round(y * 32767 / h)
        self.execute("input-send-event", {"events": [
            {"type": "abs", "data": {"axis": "x", "value": ax}},
            {"type": "abs", "data": {"axis": "y", "value": ay}},
        ]})
        time.sleep(0.5)

    def mouse_click(self, x: int, y: int, w: int, h: int) -> None:
        ax = round(x * 32767 / w)
        ay = round(y * 32767 / h)
        self.execute("input-send-event", {"events": [
            {"type": "abs", "data": {"axis": "x", "value": ax}},
            {"type": "abs", "data": {"axis": "y", "value": ay}},
        ]})
        time.sleep(0.5)
        self.execute("input-send-event", {"events": [
            {"type": "btn", "data": {"button": "left", "down": True}},
        ]})
        time.sleep(0.3)
        self.execute("input-send-event", {"events": [
            {"type": "btn", "data": {"button": "left", "down": False}},
        ]})

    def mouse_move_fast(self, x: int, y: int, w: int, h: int) -> None:
        """Absolute move with no settle sleep (cursor-motion test)."""
        ax = round(x * 32767 / w)
        ay = round(y * 32767 / h)
        self.execute("input-send-event", {"events": [
            {"type": "abs", "data": {"axis": "x", "value": ax}},
            {"type": "abs", "data": {"axis": "y", "value": ay}},
        ]})

    def mouse_click_fast(self, x: int, y: int, w: int, h: int) -> None:
        self.mouse_move_fast(x, y, w, h)
        self.execute("input-send-event", {"events": [
            {"type": "btn", "data": {"button": "left", "down": True}},
        ]})
        time.sleep(0.15)
        self.execute("input-send-event", {"events": [
            {"type": "btn", "data": {"button": "left", "down": False}},
        ]})

    def double_click(self, x: int, y: int, w: int, h: int) -> None:
        self.mouse_move(x, y, w, h)
        for _ in range(2):
            self.execute("input-send-event", {"events": [
                {"type": "btn", "data": {"button": "left", "down": True}},
            ]})
            time.sleep(0.12)
            self.execute("input-send-event", {"events": [
                {"type": "btn", "data": {"button": "left", "down": False}},
            ]})
            time.sleep(0.12)


def boot(image: Path, vars_file: Path, serial: Path, monitor_path: Path,
         gui_devices: bool = True, qmp_path: Path | None = None) -> subprocess.Popen:
    code, _ = find_ovmf()
    devices = []
    if gui_devices:
        devices = [
            "-device", "qemu-xhci,id=xhci",
            "-device", "usb-tablet,bus=xhci.0",
            "-device", "usb-kbd,bus=xhci.0",
        ]
    return subprocess.Popen(
        [
            "qemu-system-x86_64",
            "-machine", "pc",
            "-m", "512",
            "-smp", "2",
            "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
            "-drive", f"if=pflash,format=raw,file={vars_file}",
            "-drive", f"file={image},format=raw,if=virtio",
            "-netdev", f"user,id=net0,hostfwd=tcp::{PORT}-:80",
            "-device", "virtio-net-pci,netdev=net0",
            "-device", "virtio-rng-pci",
            "-vga", "std",
            *devices,
            "-serial", f"file:{serial}",
            "-display", "none",
            "-monitor", f"unix:{monitor_path},server,nowait",
            *(["-qmp", f"unix:{qmp_path},server,nowait"] if qmp_path else []),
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
            status, _ = request("GET", "/style.css")
            if status == 200:
                return True
        except OSError:
            time.sleep(0.5)
    return False


def analyse(path: Path) -> dict:
    from PIL import Image

    img = Image.open(path).convert("RGB")
    w, h = img.size
    px = list(img.getdata())
    n = len(px)
    mean = tuple(sum(c[i] for c in px) / n for i in range(3))
    # Beige equipment gray (#D4D0C8 family): bright, near-neutral.
    beige = sum(1 for r, g, b in px
                if r > 170 and g > 165 and b > 150 and abs(r - b) < 45)
    # Navy title bar (#000080 -> #1084D0 gradient).
    navy = sum(1 for r, g, b in px if b > 90 and b > r + 50 and r < 80)
    # LED green lamps / segmented meters / graph bars.
    led_green = sum(1 for r, g, b in px if g > 120 and g > r + 60 and g > b + 60)
    # Black text on the light panel.
    dark = sum(1 for r, g, b in px if r < 60 and g < 60 and b < 60)
    return {
        "size": (w, h),
        "mean": mean,
        "beige_frac": beige / n,
        "navy_px": navy,
        "led_green_px": led_green,
        "dark_px": dark,
    }


def diff_frac(a: Path, b: Path) -> float:
    from PIL import Image, ImageChops

    ia = Image.open(a).convert("RGB")
    ib = Image.open(b).convert("RGB")
    if ia.size != ib.size:
        return 1.0
    diff = ImageChops.difference(ia, ib).convert("L")
    changed = sum(1 for v in diff.getdata() if v > 24)
    return changed / (ia.size[0] * ia.size[1])


def region_stats(path: Path, box: tuple[int, int, int, int]) -> dict:
    """Pixel stats inside a screen region (x0, y0, x1, y1)."""
    from PIL import Image

    img = Image.open(path).convert("RGB").crop(box)
    px = list(img.getdata())
    n = max(len(px), 1)
    return {
        "mean": tuple(sum(c[i] for c in px) / n for i in range(3)),
        "navy": sum(1 for r, g, b in px if b > 90 and b > r + 50 and r < 80),
        "teal": sum(1 for r, g, b in px if r < 40 and 90 < g < 170 and 90 < b < 170),
        "dark": sum(1 for r, g, b in px if r < 60 and g < 60 and b < 60),
        "beige": sum(1 for r, g, b in px
                     if r > 170 and g > 165 and b > 150 and abs(r - b) < 45),
    }


# Menu/title geometry mirrored from src/gui.rs at 1280x800 maximized.
MENU_X = {"file": 72, "view": 170, "tools": 260, "help": 358}  # title centres
MENU_Y = 51
TITLE_BTN = {"min": (1206, 20), "max": (1232, 20), "close": (1258, 20)}
TASK_BTN = (278, 780)
START_BTN = (63, 780)


def layout_buttons(w: int, h: int):
    """Overview-page reboot/shutdown rects at 1280x800 (src/gui.rs
    page_buttons): page x=280 w=984, buttons right-aligned, y=678."""
    shutdown = (1086, 678, 178, 38)
    reboot = (926, 678, 150, 38)
    return reboot, shutdown


def main() -> int:
    if not IMAGE.exists():
        raise SystemExit(f"disk image not found: {IMAGE} (run build.py first)")
    print(f"image: {IMAGE} ({IMAGE.stat().st_size:,} bytes) port={PORT}")
    work = Path(tempfile.mkdtemp(prefix="test-gui-", dir=ROOT / "build"))
    image = work / "disk.img"
    if shutil.which("cp"):
        subprocess.run(["cp", "--sparse=always", str(IMAGE), str(image)], check=True)
    else:
        shutil.copyfile(IMAGE, image)
    _, vars_template = find_ovmf()
    vars_file = work / "OVMF_VARS.fd"
    shutil.copyfile(vars_template, vars_file)
    serial = work / "serial.log"
    monitor_path = work / "monitor.sock"
    qmp_path = work / "qmp.sock"

    # ------------------------------------------------ GUI boot ---------
    qemu = boot(image, vars_file, serial, monitor_path, qmp_path=qmp_path)
    try:
        up = wait_http(qemu)
        check("boots and serves HTTP with GUI active", up)
        if not up:
            print(serial.read_text(errors="replace"))
            return 1
        mon = Monitor(monitor_path)

        for _ in range(3):
            request("GET", "/")
        request("GET", "/?" + urllib.parse.urlencode({"name": "ひろむ"}))
        request("POST", "/", body=urllib.parse.urlencode({"message": "gui"}).encode(),
                headers={"Content-Type": "application/x-www-form-urlencoded"})
        request("GET", "/no-such-page.html")
        time.sleep(1.5)  # let the dashboard redraw with the log/graph

        shot = work / "gui.ppm"
        mon.screendump(shot)
        info = analyse(shot)
        w, h = info["size"]
        check("screenshot has a real framebuffer size", w >= 800 and h >= 600, f"{w}x{h}")
        check(
            "dashboard face is beige HMI gray (light panel)",
            info["beige_frac"] > 0.35 and info["mean"][0] > 140,
            f"beige={info['beige_frac']:.2f} mean RGB="
            f"{info['mean'][0]:.0f},{info['mean'][1]:.0f},{info['mean'][2]:.0f}",
        )
        check("navy title bar present", info["navy_px"] > 5000, f"{info['navy_px']} px")
        check("LED green lamps/meters present", info["led_green_px"] > 200,
              f"{info['led_green_px']} px")
        check("dark text on light panel present", info["dark_px"] > 500,
              f"{info['dark_px']} px")

        from PIL import Image

        docs = ROOT / "docs"
        docs.mkdir(exist_ok=True)
        Image.open(shot).convert("RGB").save(docs / "gui-screen.png")
        print(f"  screenshot saved: {docs / 'gui-screen.png'}")

        # Keyboard: R opens the reboot confirm dialog, Esc cancels.
        mon.cmd("sendkey r")
        time.sleep(0.8)
        confirm = work / "confirm.ppm"
        mon.screendump(confirm)
        d = diff_frac(shot, confirm)
        check("R key opens confirm dialog", d > 0.02, f"changed {d:.1%} of pixels")
        mon.cmd("sendkey esc")
        time.sleep(0.8)
        back = work / "back.ppm"
        mon.screendump(back)
        d = diff_frac(confirm, back)
        check("Esc cancels confirm dialog", d > 0.02, f"changed {d:.1%} of pixels")
        status, _ = request("GET", "/style.css")
        check("server still serving after cancel", status == 200)

        # Mouse: click the Shutdown button, cancel with N.
        _reboot, shutdown = layout_buttons(w, h)
        cx, cy = shutdown[0] + shutdown[2] // 2, shutdown[1] + shutdown[3] // 2
        Qmp(qmp_path).mouse_click(cx, cy, w, h)
        time.sleep(0.8)
        clicked = work / "clicked.ppm"
        mon.screendump(clicked)
        d = diff_frac(back, clicked)
        check("mouse click on Shutdown opens confirm dialog", d > 0.02,
              f"button centre {cx},{cy} changed {d:.1%}")
        mon.cmd("sendkey n")
        time.sleep(0.8)
        status, _ = request("GET", "/style.css")
        check("N cancels, server still serving", status == 200)

        # ---- Menus: every item wired (v0.3.2) -------------------
        qmp = Qmp(qmp_path)
        log_box = (720, 490, 1240, 650)
        log_before = region_stats(back, log_box)["dark"]

        # 表示 menu opens (popup + navy selection row), screenshot it.
        qmp.mouse_click(MENU_X["view"], MENU_Y, w, h)
        time.sleep(0.8)
        menu_shot = work / "menu-view.ppm"
        mon.screendump(menu_shot)
        popup = region_stats(menu_shot, (130, 62, 410, 200))
        check("View menu dropdown opens", popup["navy"] > 1000,
              f"navy highlight {popup['navy']} px")
        Image.open(menu_shot).convert("RGB").save(docs / "gui-menu.png")
        print(f"  menu screenshot saved: {docs / 'gui-menu.png'}")

        # Hover switches to the Tools menu while open, back to View.
        qmp.mouse_move(MENU_X["tools"], MENU_Y, w, h)
        time.sleep(0.8)
        hover_shot = work / "menu-hover.ppm"
        mon.screendump(hover_shot)
        popup = region_stats(hover_shot, (212, 62, 492, 170))
        check("hover switches open menu", popup["navy"] > 1000,
              f"tools popup navy {popup['navy']} px")
        qmp.mouse_move(MENU_X["view"], MENU_Y, w, h)
        time.sleep(0.8)

        # 表示 > アクセスログをクリア empties the log list box.
        qmp.mouse_click(270, 78, w, h)
        time.sleep(0.8)
        cleared = work / "log-cleared.ppm"
        mon.screendump(cleared)
        log_after = region_stats(cleared, log_box)["dark"]
        check("View > clear access log empties list box",
              log_after < log_before * 0.6,
              f"dark px {log_before} -> {log_after}")
        status, _ = request("GET", "/style.css")
        check("server serving after log clear", status == 200)
        time.sleep(0.8)

        # ツール > ネットワーク情報 dialog, OK button closes it.
        qmp.mouse_click(MENU_X["tools"], MENU_Y, w, h)
        time.sleep(0.8)
        qmp.mouse_click(350, 114, w, h)  # ネットワーク情報 item
        time.sleep(0.8)
        netinfo = work / "netinfo.ppm"
        mon.screendump(netinfo)
        d = diff_frac(cleared, netinfo)
        check("Tools > network info dialog opens", d > 0.02, f"changed {d:.1%}")
        Image.open(netinfo).convert("RGB").save(work / "gui-netinfo.png")
        qmp.mouse_click(640, 594, w, h)  # OK button (net-info dialog grew in v0.5.0)
        time.sleep(0.8)
        after_ok = work / "after-ok.ppm"
        mon.screendump(after_ok)
        d = diff_frac(netinfo, after_ok)
        check("OK button closes info dialog", d > 0.02, f"changed {d:.1%}")

        # ヘルプ > バージョン情報 dialog, Esc closes it.
        qmp.mouse_click(MENU_X["help"], MENU_Y, w, h)
        time.sleep(0.8)
        qmp.mouse_click(450, 78, w, h)  # バージョン情報 item
        time.sleep(0.8)
        about = work / "about.ppm"
        mon.screendump(about)
        d = diff_frac(after_ok, about)
        check("Help > about dialog opens", d > 0.02, f"changed {d:.1%}")
        mon.cmd("sendkey esc")
        time.sleep(0.8)
        after_esc = work / "after-esc.ppm"
        mon.screendump(after_esc)
        d = diff_frac(about, after_esc)
        check("Esc closes about dialog", d > 0.02, f"changed {d:.1%}")

        # ファイル menu opens, Esc closes without action.
        qmp.mouse_click(MENU_X["file"], MENU_Y, w, h)
        time.sleep(0.8)
        file_menu = work / "menu-file.ppm"
        mon.screendump(file_menu)
        popup = region_stats(file_menu, (16, 62, 296, 130))
        check("File menu dropdown opens", popup["navy"] > 1000,
              f"navy highlight {popup['navy']} px")
        mon.cmd("sendkey esc")
        time.sleep(0.8)
        status, _ = request("GET", "/style.css")
        check("Esc closes File menu, server alive", status == 200)

        # Keyboard menu path: Alt+H, Down, Enter -> キーボード操作 dialog.
        mon.cmd("sendkey alt-h")
        time.sleep(0.8)
        kb_menu = work / "menu-kb.ppm"
        mon.screendump(kb_menu)
        popup = region_stats(kb_menu, (310, 62, 590, 130))
        check("Alt+H opens Help menu", popup["navy"] > 1000,
              f"navy highlight {popup['navy']} px")
        mon.cmd("sendkey down")
        time.sleep(0.5)
        mon.cmd("sendkey ret")
        time.sleep(0.8)
        keys_dlg = work / "keys-dialog.ppm"
        mon.screendump(keys_dlg)
        d = diff_frac(kb_menu, keys_dlg)
        check("arrow+Enter opens keyboard-help dialog", d > 0.02, f"changed {d:.1%}")
        mon.cmd("sendkey esc")
        time.sleep(0.8)

        # ツール > DHCP再取得: real renew, server keeps serving.
        qmp.mouse_click(MENU_X["tools"], MENU_Y, w, h)
        time.sleep(0.8)
        qmp.mouse_click(350, 78, w, h)  # DHCP再取得 item
        deadline = time.time() + 20
        dhcp_ok = False
        while time.time() < deadline:
            if "DHCP再取得完了" in serial.read_text(errors="replace"):
                dhcp_ok = True
                break
            time.sleep(0.5)
        check("Tools > DHCP renew completes", dhcp_ok)
        status, _ = request("GET", "/")
        check("HTTP still responds after DHCP renew", status == 200)

        # 表示 > 画面を減光 dims, next key wakes.
        qmp.mouse_click(MENU_X["view"], MENU_Y, w, h)
        time.sleep(0.8)
        bright = work / "before-dim.ppm"
        mon.screendump(bright)
        qmp.mouse_click(270, 141, w, h)  # 画面を減光 item
        time.sleep(0.8)
        dimmed = work / "dimmed.ppm"
        mon.screendump(dimmed)
        mb = region_stats(bright, (0, 0, w, h))["mean"][0]
        md = region_stats(dimmed, (0, 0, w, h))["mean"][0]
        check("View > dim screen darkens display", md < mb * 0.6,
              f"mean R {mb:.0f} -> {md:.0f}")
        mon.cmd("sendkey a")
        time.sleep(0.8)
        woken = work / "woken.ppm"
        mon.screendump(woken)
        mw = region_stats(woken, (0, 0, w, h))["mean"][0]
        check("input wakes dimmed screen", mw > mb * 0.85, f"mean R {mw:.0f}")

        # ---- Start menu / tree / toolbar (Windows Server face) ---
        # Toolbar ログクリア actually clears (make a log entry first).
        request("GET", "/style.css")
        time.sleep(0.8)
        tb_before = work / "toolbar-before.ppm"
        mon.screendump(tb_before)
        log_dark_before = region_stats(tb_before, log_box)["dark"]
        qmp.mouse_click(184, 87, w, h)  # toolbar ログクリア
        time.sleep(0.8)
        tb_after = work / "toolbar-after.ppm"
        mon.screendump(tb_after)
        log_dark_after = region_stats(tb_after, log_box)["dark"]
        check("toolbar clear-log button works",
              log_dark_after < log_dark_before * 0.6,
              f"dark px {log_dark_before} -> {log_dark_after}")
        request("GET", "/")
        time.sleep(0.8)

        # Tree node click switches page (ネットワーク), screenshot it.
        qmp.mouse_click(120, 353, w, h)  # ネットワーク (tree grew in v0.7.0)
        time.sleep(0.8)
        page_shot = work / "page-network.ppm"
        mon.screendump(page_shot)
        d = diff_frac(tb_after, page_shot)
        check("tree node switches to Network page", d > 0.02, f"changed {d:.1%}")
        Image.open(page_shot).convert("RGB").save(docs / "gui-page.png")
        print(f"  page screenshot saved: {docs / 'gui-page.png'}")
        # Tree parent toggles expand/collapse.
        qmp.mouse_click(120, 326, w, h)  # 構成 collapse
        time.sleep(0.8)
        collapsed = work / "tree-collapsed.ppm"
        mon.screendump(collapsed)
        d = diff_frac(page_shot, collapsed)
        check("tree parent collapses children", d > 0.001, f"changed {d:.2%}")
        qmp.mouse_click(120, 326, w, h)  # expand again
        time.sleep(0.8)
        qmp.mouse_click(120, 137, w, h)  # 概要 back
        time.sleep(0.8)
        back_overview = work / "back-overview.ppm"
        mon.screendump(back_overview)
        d = diff_frac(page_shot, back_overview)
        check("tree node switches back to Overview", d > 0.02, f"changed {d:.1%}")

        # Settings page (v0.5.0): tree node, production/development
        # preset buttons really switch HTTP behaviour.
        qmp.mouse_click(120, 434, w, h)  # 設定 (v0.7.0 tree)
        time.sleep(0.8)
        settings_shot = work / "page-settings.ppm"
        mon.screendump(settings_shot)
        d = diff_frac(back_overview, settings_shot)
        check("tree node switches to Settings page", d > 0.02, f"changed {d:.1%}")
        Image.open(settings_shot).convert("RGB").save(docs / "gui-settings.png")
        print(f"  settings screenshot saved: {docs / 'gui-settings.png'}")
        qmp.mouse_click(655, 697, w, h)  # 本番モード button
        time.sleep(1.0)
        status, _ = request("GET", "/")
        check("GUI production mode -> HTTP 301 redirect", status == 301,
              f"status={status}")
        qmp.mouse_click(815, 697, w, h)  # 開発モード button
        time.sleep(1.0)
        status, _ = request("GET", "/")
        check("GUI development mode -> HTTP 200 again", status == 200,
              f"status={status}")
        qmp.mouse_click(120, 137, w, h)  # back to 概要
        time.sleep(0.8)

        # Start menu opens (banner + items), item opens dialog.
        qmp.mouse_click(*START_BTN, w, h)
        time.sleep(0.8)
        start_shot = work / "start-menu.ppm"
        mon.screendump(start_shot)
        banner = region_stats(start_shot, (4, 392, 38, 755))
        check("Start menu opens with banner", banner["navy"] > 3000,
              f"banner navy {banner['navy']} px")
        Image.open(start_shot).convert("RGB").save(docs / "gui-start.png")
        print(f"  start screenshot saved: {docs / 'gui-start.png'}")
        qmp.mouse_click(190, 369, w, h)  # ネットワーク情報 (start menu grew in v0.7.0)
        time.sleep(0.8)
        start_dlg = work / "start-netinfo.ppm"
        mon.screendump(start_dlg)
        d = diff_frac(start_shot, start_dlg)
        check("Start item opens network dialog", d > 0.02, f"changed {d:.1%}")
        mon.cmd("sendkey esc")
        time.sleep(0.8)
        # Start toggles closed with Esc too.
        qmp.mouse_click(*START_BTN, w, h)
        time.sleep(0.8)
        mon.cmd("sendkey esc")
        time.sleep(0.8)
        status, _ = request("GET", "/style.css")
        check("Start menu Esc closes, server alive", status == 200)
        time.sleep(0.8)

        # ---- Title-bar buttons -----------------------------------
        # Minimize -> teal desktop + taskbar; task button restores.
        qmp.mouse_click(*TITLE_BTN["min"], w, h)
        time.sleep(0.8)
        minimized = work / "minimized.ppm"
        mon.screendump(minimized)
        teal = region_stats(minimized, (0, 0, w, h - 40))["teal"]
        check("minimize shows teal desktop", teal > w * h * 0.5,
              f"teal {teal} px")
        Image.open(minimized).convert("RGB").save(work / "gui-minimized.png")
        status, _ = request("GET", "/style.css")
        check("server serving while minimized", status == 200)
        # Desktop icon double-click restores to the Network page.
        qmp.double_click(56, 138, w, h)  # ネットワーク icon
        time.sleep(0.8)
        icon_open = work / "icon-open.ppm"
        mon.screendump(icon_open)
        info_i = analyse(icon_open)
        check("desktop icon double-click opens Network page",
              info_i["beige_frac"] > 0.35, f"beige={info_i['beige_frac']:.2f}")
        qmp.mouse_click(120, 137, w, h)  # tree 概要
        time.sleep(0.8)
        qmp.mouse_click(*TITLE_BTN["min"], w, h)
        time.sleep(0.8)
        qmp.mouse_click(*TASK_BTN, w, h)
        time.sleep(0.8)
        restored = work / "restored.ppm"
        mon.screendump(restored)
        info_r = analyse(restored)
        check("task button restores window", info_r["beige_frac"] > 0.35,
              f"beige={info_r['beige_frac']:.2f}")

        # Maximize toggle -> windowed (teal corners), toggle back.
        qmp.mouse_click(*TITLE_BTN["max"], w, h)
        time.sleep(0.8)
        windowed = work / "windowed.ppm"
        mon.screendump(windowed)
        corner = region_stats(windowed, (1210, 0, 1280, 30))["teal"]
        check("maximize toggle -> windowed with desktop visible",
              corner > 70 * 30 * 0.8, f"corner teal {corner} px")
        Image.open(windowed).convert("RGB").save(work / "gui-windowed.png")
        # Windowed max button: win=(80,36,1120,708), btn centre (1152,56).
        qmp.mouse_click(1152, 56, w, h)
        time.sleep(0.8)
        remax = work / "remaximized.ppm"
        mon.screendump(remax)
        corner = region_stats(remax, (1210, 0, 1280, 30))["teal"]
        check("toggle back to maximized", corner < 100, f"corner teal {corner} px")

        # Close (x) -> shutdown confirm, いいえ cancels.
        qmp.mouse_click(*TITLE_BTN["close"], w, h)
        time.sleep(0.8)
        close_confirm = work / "close-confirm.ppm"
        mon.screendump(close_confirm)
        d = diff_frac(remax, close_confirm)
        check("close button opens shutdown confirm", d > 0.02, f"changed {d:.1%}")
        qmp.mouse_click(720, 464, w, h)  # いいえ button
        time.sleep(0.8)
        status, _ = request("GET", "/style.css")
        check("cancel close confirm, server alive", status == 200)

        # ---- Cursor layer: fast motion, no trails (v0.3.3) -------
        # Baseline, then a burst of fast absolute moves across the
        # screen ending over a beige panel area. The cursor must be
        # at the final position and leave no trail along the path
        # (scene re-render per move would also pass this, so the
        # perf-log check below asserts the cursor-layer timing).
        before_moves = work / "cursor-before.ppm"
        mon.screendump(before_moves)
        path = [(350, 180), (100, 650), (1150, 180), (1200, 700),
                (200, 750), (1100, 300), (640, 500), (500, 240)]
        for (mx, my) in path:
            qmp.mouse_move_fast(mx, my, w, h)
            time.sleep(0.03)
        time.sleep(0.8)
        after_moves = work / "cursor-after.ppm"
        mon.screendump(after_moves)
        Image.open(after_moves).convert("RGB").save(work / "gui-cursor.png")
        cursor_box = region_stats(after_moves, (500, 240, 509, 256))
        check("cursor drawn at final position after fast moves",
              cursor_box["dark"] > 8,
              f"dark outline px {cursor_box['dark']}")
        trail = 0.0
        for (mx, my) in path[:-1]:
            box = (mx, my, mx + 9, my + 16)
            ia = Image.open(before_moves).convert("RGB").crop(box)
            ib = Image.open(after_moves).convert("RGB").crop(box)
            changed = sum(1 for a, b in zip(ia.getdata(), ib.getdata())
                          if max(abs(a[i] - b[i]) for i in range(3)) > 24)
            trail = max(trail, changed / (9 * 16))
        check("no cursor trails along fast-move path", trail < 0.05,
              f"max changed {trail:.1%} in a 9x16 path box")
        # A click immediately after fast moves still lands correctly.
        _reboot, shutdown = layout_buttons(w, h)
        cx, cy = shutdown[0] + shutdown[2] // 2, shutdown[1] + shutdown[3] // 2
        for (mx, my) in [(100, 100), (1200, 100), (100, 700), (cx, cy)]:
            qmp.mouse_move_fast(mx, my, w, h)
            time.sleep(0.03)
        qmp.mouse_click_fast(cx, cy, w, h)
        time.sleep(0.8)
        fast_click = work / "cursor-fast-click.ppm"
        mon.screendump(fast_click)
        d = diff_frac(after_moves, fast_click)
        check("click after fast moves opens shutdown confirm", d > 0.02,
              f"changed {d:.1%}")
        mon.cmd("sendkey n")
        time.sleep(0.8)
        status, _ = request("GET", "/style.css")
        check("cancel after fast-move click, server alive", status == 200)

        # Keyboard S -> Y really powers off.
        mon.cmd("sendkey s")
        time.sleep(0.8)
        mon.cmd("sendkey y")
        try:
            rc = qemu.wait(timeout=30)
            check("S then Y powers off the guest", True, f"qemu exit {rc}")
        except subprocess.TimeoutExpired:
            check("S then Y powers off the guest", False, "QEMU still running after 30s")
            qemu.kill()
            qemu.wait(timeout=5)
    finally:
        if qemu.poll() is None:
            qemu.terminate()
            try:
                qemu.wait(timeout=5)
            except subprocess.TimeoutExpired:
                qemu.kill()

    console = serial.read_text(errors="replace")
    check("console log reports GUI dashboard running", "[gui] dashboard running" in console)
    check("console log reports GUI shutdown request", "Shutdown requested from GUI" in console)
    check("console log reports menu actions",
          "アクセスログをクリアしました" in console and "DHCP再取得完了" in console)
    check("console log reports minimize/restore",
          "minimized" in console and "restored from taskbar" in console)
    perf = re.findall(
        r"\[gui\] perf: scene render\+blit avg (\d+) us \((\d+) frames\), "
        r"cursor update avg (\d+) us \((\d+) updates\)", console)
    check("console log reports cursor-layer perf (cursor << scene)",
          bool(perf) and int(perf[-1][2]) * 4 < int(perf[-1][0]),
          f"scene {perf[-1][0]} us vs cursor {perf[-1][2]} us" if perf else "no perf line")
    check("console log reports start/tree/icon actions",
          "start menu opened" in console and "tree -> page" in console
          and "desktop icon" in console)

    # ------------------------------------------------ nogui boot -------
    env = dict(os.environ, MTOOLS_SKIP_CHECK="1")
    conf = work / "loader.conf"
    conf.write_text("timeout 3\ndefault sabaos-nogui.conf\nconsole-mode keep\n")
    subprocess.run(
        ["mcopy", "-o", "-i", f"{image}@@{ESP_OFFSET}", str(conf), "::/loader/loader.conf"],
        check=True, env=env,
    )
    serial2 = work / "serial-nogui.log"
    monitor2 = work / "monitor2.sock"
    # Same device set as boot 1: removing USB devices changes OVMF
    # boot paths and it falls through to PXE.
    qemu = boot(image, vars_file, serial2, monitor2, gui_devices=True)
    try:
        up = wait_http(qemu)
        check("nogui entry boots and serves HTTP", up)
        if up:
            status, body = request("GET", "/")
            check("nogui entry executes PHP", status == 200 and "SabaOS" in body)
    finally:
        if qemu.poll() is None:
            qemu.terminate()
            try:
                qemu.wait(timeout=5)
            except subprocess.TimeoutExpired:
                qemu.kill()
                qemu.wait(timeout=5)
    console2 = serial2.read_text(errors="replace")
    check(
        "nogui entry logs GUI disabled, text console only",
        "[gui] disabled by kernel cmdline" in console2,
    )

    failed = [name for name, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} GUI checks passed")
    print(f"test work dir: {work}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
