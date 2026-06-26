"""
CyberReporting Node Launcher
Mercy University STEM Ready SRI 2026
"""

import ctypes, sys
from pathlib import Path

def _ensure_admin():
    try:
        if ctypes.windll.shell32.IsUserAnAdmin():
            return
        # PyInstaller frozen EXE vs 스크립트 실행 분기
        if getattr(sys, 'frozen', False):
            # EXE로 패키징된 경우: EXE 자체를 runas로 재실행
            ret = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, None, None, 1
            )
        else:
            # 스크립트 직접 실행의 경우
            script = str(Path(__file__).resolve())
            ret = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable,
                f'"{script}"', None, 1
            )
        if ret > 32:
            sys.exit(0)
        print("[!] Admin elevation failed. "
              "IP change will not work.")
    except Exception as e:
        print(f"[!] UAC check failed: {e}")

if sys.platform == "win32":
    _ensure_admin()

import sys
import io
import queue
import threading
import webbrowser
import datetime
import tkinter as tk
from tkinter import messagebox

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))

LOG_Q      = queue.Queue()
_stop_evt  = threading.Event()

# ── IP evasion support ──────────────────────────────────────────────────────
import ipaddress
import socket as _sock


def _server_running_locally() -> bool:
    for _p in (5000, 5001, 9999):
        with _sock.socket() as _s:
            _s.settimeout(0.15)
            if _s.connect_ex(('127.0.0.1', _p)) == 0:
                return True
    return False


CAN_CHANGE_IP: bool = not _server_running_locally()


def _get_net_info():
    """현재 IP, 서브넷, 게이트웨이, 인터페이스명 반환"""
    import subprocess, re
    # 현재 IP 취득
    with _sock.socket(_sock.AF_INET, _sock.SOCK_DGRAM) as s:
        try:
            s.connect(('8.8.8.8', 80))
            cur_ip = s.getsockname()[0]
        except Exception:
            return None, None, None, None

    # 게이트웨이 취득
    gw = None
    r = subprocess.run(['route', 'print', '0.0.0.0'],
                       capture_output=True, text=True,
                       creationflags=subprocess.CREATE_NO_WINDOW)
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == '0.0.0.0':
            try:
                _sock.inet_aton(parts[2])
                gw = parts[2]
                break
            except Exception:
                pass

    # 서브넷 / 인터페이스명 취득
    subnet = '255.255.255.0'
    iface  = None
    r2 = subprocess.run(
        ['netsh', 'interface', 'ip', 'show', 'addresses'],
        capture_output=True, text=True,
        creationflags=subprocess.CREATE_NO_WINDOW)
    lines = r2.stdout.splitlines()
    for i, ln in enumerate(lines):
        if cur_ip in ln:
            for j in range(i, -1, -1):
                if 'Configuration for interface' in lines[j]:
                    m = re.search(r'"(.+)"', lines[j])
                    if m:
                        iface = m.group(1)
                    break
            # 서브넷 파싱 (Subnet Prefix 행)
            for k in range(i, min(i+5, len(lines))):
                if 'Subnet Prefix' in lines[k]:
                    m2 = re.search(r'/(\d+)', lines[k])
                    if m2:
                        prefix = int(m2.group(1))
                        subnet = str(
                            ipaddress.IPv4Network(
                                f'0.0.0.0/{prefix}'
                            ).netmask)
                    break
            break
    return cur_ip, subnet, gw, iface


def _find_available_ip(cur_ip, subnet='255.255.255.0'):
    import subprocess, threading
    try:
        net = ipaddress.IPv4Network(f'{cur_ip}/{subnet}',
                                     strict=False)
    except Exception:
        return None

    found   = [None]
    lock    = threading.Lock()
    threads = []

    def _check(ip_str):
        if found[0]:
            return
        r = subprocess.run(
            ['ping', '-n', '1', '-w', '200', ip_str],
            capture_output=True,
            creationflags=subprocess.CREATE_NO_WINDOW)
        if r.returncode != 0:
            with lock:
                if not found[0]:
                    found[0] = ip_str

    for host in list(net.hosts())[:80]:
        s = str(host)
        if s == cur_ip:
            continue
        t = threading.Thread(target=_check, args=(s,), daemon=True)
        threads.append(t)
        t.start()

    for t in threads:
        t.join(timeout=0.4)

    return found[0]


def _apply_ip_change(iface, new_ip, subnet, gw):
    import subprocess
    r = subprocess.run(
        ['netsh', 'interface', 'ip', 'set', 'address',
         iface, 'static', new_ip, subnet, gw],
        capture_output=True, text=True,
        creationflags=subprocess.CREATE_NO_WINDOW)
    return r.returncode == 0


def do_change_ip(status_callback=None):
    """UI 버튼에서 호출: 자동으로 가용 IP 찾아 변경"""
    if not CAN_CHANGE_IP:
        if status_callback:
            status_callback("Server mode: IP change disabled")
        return
    if status_callback:
        status_callback("Scanning for available IP...")
    cur, subnet, gw, iface = _get_net_info()
    if not all([cur, subnet, gw, iface]):
        if status_callback:
            status_callback("ERROR: Cannot read network config")
        return
    new_ip = _find_available_ip(cur, subnet)
    if not new_ip:
        if status_callback:
            status_callback("No available IP found in subnet")
        return
    ok = _apply_ip_change(iface, new_ip, subnet, gw)
    msg = f"IP changed: {cur} -> {new_ip}" if ok \
          else "ERROR: IP change failed (admin required?)"
    if status_callback:
        status_callback(msg)


class _QueueWriter(io.TextIOBase):
    def write(self, text):
        if text and text.strip():
            LOG_Q.put(text.rstrip())
        return len(text)

    def flush(self):
        pass


def _redirect_output():
    writer = _QueueWriter()
    sys.stdout = writer
    sys.stderr = writer


def _check_npcap(log_fn):
    if sys.platform != "win32":
        return
    try:
        import winreg
        winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Npcap")
        log_fn("Npcap driver found.")
        return
    except FileNotFoundError:
        pass
    except Exception as e:
        log_fn(f"WARNING: Registry check failed: {e}")
        return

    candidates = [
        Path(getattr(sys, "_MEIPASS", ROOT)) / "npcap" / "npcap-installer.exe",
        ROOT / "build" / "npcap-installer.exe",
    ]
    for path in candidates:
        if path.exists():
            import subprocess
            log_fn("Installing Npcap driver...")
            subprocess.run([str(path), "/S"], timeout=120)
            log_fn("Npcap installed.")
            return

    log_fn("WARNING: Npcap not found. Packet capture may fail.")


def _run_detection_server():
    try:
        import detection.detection_server as ds
        ds.main()
    except Exception as e:
        print(f"[!] Detection server error: {e}")


def _run_c2_client():
    try:
        from c2 import client as c2_client
        c2_client.discover_and_connect()
    except Exception as e:
        print(f"[!] C2 client error: {e}")


class App(tk.Tk):
    BG   = "#0f1117"
    CARD = "#1e293b"
    FG   = "#e2e8f0"
    DIM  = "#64748b"

    def __init__(self):
        super().__init__()
        self.title("SentinelArc — Node")
        self.geometry("440x380")
        self.resizable(False, False)
        self.configure(bg=self.BG)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        result = messagebox.askyesno(
            "Consent Required",
            "This software is for authorized research use only.\n\n"
            "By clicking Yes, you confirm you have permission to\n"
            "participate in the Mercy University STEM Ready SRI 2026\n"
            "research project.",
            icon="warning",
        )
        if not result:
            self.destroy()
            return

        self._status_labels = {}
        self._host_label    = None
        self._log_widget    = None
        self._ds_thread     = None
        self._c2_thread     = None

        self._build_ui()
        self._start_services()

    # ── UI ────────────────────────────────────────────────────────────────────

    def _build_ui(self):
        tk.Label(self, text="SentinelArc Node",
                 bg=self.BG, fg=self.FG,
                 font=("Segoe UI", 16, "bold")).pack(pady=(14, 6))

        grid = tk.Frame(self, bg=self.CARD, bd=0,
                        highlightthickness=1, highlightbackground="#334155")
        grid.pack(fill="x", padx=16, pady=(0, 6))

        rows = [
            ("Detection Server", "ds",   "STARTING", "#f59e0b"),
            ("C2 Connection",    "c2",   "SEARCHING", "#f59e0b"),
            ("Block Sync",       "sync", "ACTIVE",    "#22c55e"),
        ]
        for i, (label, key, val, col) in enumerate(rows):
            tk.Label(grid, text=label, bg=self.CARD, fg=self.DIM,
                     font=("Segoe UI", 10), anchor="w",
                     width=20).grid(row=i, column=0, padx=10, pady=4, sticky="w")
            lbl = tk.Label(grid, text=f"● {val}", bg=self.CARD, fg=col,
                           font=("Courier New", 10, "bold"), anchor="w")
            lbl.grid(row=i, column=1, padx=4, pady=4, sticky="w")
            self._status_labels[key] = lbl

        info = tk.Frame(self, bg=self.BG)
        info.pack(fill="x", padx=16, pady=(0, 4))
        tk.Label(info, text="C2 Host:", bg=self.BG, fg=self.DIM,
                 font=("Segoe UI", 10)).pack(side="left")
        self._host_label = tk.Label(info, text="—", bg=self.BG, fg=self.FG,
                                    font=("Courier New", 10))
        self._host_label.pack(side="left", padx=6)

        tk.Frame(self, bg="#334155", height=1).pack(fill="x", padx=16, pady=4)

        log_frame = tk.Frame(self, bg=self.BG)
        log_frame.pack(fill="both", expand=True, padx=16, pady=(0, 8))

        self._log_widget = tk.Text(
            log_frame, bg="#0f172a", fg="#94a3b8",
            font=("Courier New", 9), state="disabled",
            relief="flat", bd=0, wrap="word")
        sb = tk.Scrollbar(log_frame, command=self._log_widget.yview,
                          bg=self.CARD, troughcolor=self.BG)
        self._log_widget.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self._log_widget.pack(side="left", fill="both", expand=True)

        ip_row = tk.Frame(self, bg=self.BG)
        ip_row.pack(pady=(0, 2))
        self._ip_status = tk.Label(
            ip_row,
            text=("" if CAN_CHANGE_IP else "Disabled: server components detected"),
            bg=self.BG, fg=self.DIM, font=("Consolas", 9))
        change_ip_btn = tk.Button(
            ip_row,
            text="Change IP (Evade)",
            command=lambda: threading.Thread(
                target=do_change_ip,
                args=(lambda msg: self._ip_status.config(text=msg),),
                daemon=True
            ).start(),
            bg="#1a2a1a" if CAN_CHANGE_IP else "#1a1a2a",
            fg="#42c896" if CAN_CHANGE_IP else "#3a5a78",
            font=("Consolas", 10, "bold"),
            state=tk.NORMAL if CAN_CHANGE_IP else tk.DISABLED,
            relief="flat", padx=8, pady=4
        )
        change_ip_btn.pack(side="left", padx=6)
        self._ip_status.pack(side="left", padx=6)

        btn_row = tk.Frame(self, bg=self.BG)
        btn_row.pack(pady=(0, 12))
        tk.Button(btn_row, text="Open Dashboard",
                  bg=self.CARD, fg=self.FG, relief="flat",
                  font=("Segoe UI", 10), padx=14, pady=6, cursor="hand2",
                  command=self._open_dashboard).pack(side="left", padx=6)
        tk.Button(btn_row, text="Exit",
                  bg="#7f1d1d", fg="#fecaca", relief="flat",
                  font=("Segoe UI", 10), padx=14, pady=6, cursor="hand2",
                  command=self._on_close).pack(side="left", padx=6)

    # ── Services ──────────────────────────────────────────────────────────────

    def _start_services(self):
        _redirect_output()
        _check_npcap(self._log_append)

        self._ds_thread = threading.Thread(
            target=_run_detection_server, daemon=True, name="DetectionServer")
        self._ds_thread.start()

        self._c2_thread = threading.Thread(
            target=_run_c2_client, daemon=True, name="C2Client")
        self._c2_thread.start()

        threading.Timer(3.0, self._open_dashboard).start()

        self._poll_log()
        self._poll_status()

    # ── Polling ───────────────────────────────────────────────────────────────

    def _poll_log(self):
        try:
            while True:
                msg = LOG_Q.get_nowait()
                self._log_append(msg)
        except queue.Empty:
            pass
        if not _stop_evt.is_set():
            self.after(200, self._poll_log)

    def _poll_status(self):
        if _stop_evt.is_set():
            return

        ds_alive = bool(self._ds_thread and self._ds_thread.is_alive())
        self._set_status(
            "ds",
            ("RUNNING",  "#22c55e") if ds_alive else ("STARTING", "#f59e0b"),
        )

        host = "—"
        try:
            from c2 import client as c2_client
            endpoint = getattr(c2_client, "REPORTER_ENDPOINT", None)
            status   = getattr(c2_client, "STATUS", "SEARCHING")
            if endpoint:
                host = endpoint.split("//")[1].split(":")[0]
            color  = {"CONNECTED": "#22c55e", "DISCONNECTED": "#ef4444"}.get(status, "#f59e0b")
            symbol = {"CONNECTED": "●", "DISCONNECTED": "x"}.get(status, "o")
            self._status_labels["c2"].config(text=f"{symbol} {status}", fg=color)
        except Exception:
            self._status_labels["c2"].config(text="o SEARCHING", fg="#f59e0b")

        self._host_label.config(text=host)
        self.after(1000, self._poll_status)

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _log_append(self, msg: str):
        ts   = datetime.datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {msg}\n"
        w    = self._log_widget
        w.configure(state="normal")
        w.insert("end", line)
        lines = int(w.index("end-1c").split(".")[0])
        if lines > 300:
            w.delete("1.0", f"{lines - 300}.0")
        w.see("end")
        w.configure(state="disabled")

    def _set_status(self, key: str, info: tuple):
        text, color = info
        sym = "●" if color == "#22c55e" else "o"
        self._status_labels[key].config(text=f"{sym} {text}", fg=color)

    def _open_dashboard(self):
        html = ROOT / "detection" / "sentinelarc.html"
        webbrowser.open(html.as_uri())

    def _on_close(self):
        _stop_evt.set()
        for t in (self._ds_thread, self._c2_thread):
            if t:
                t.join(timeout=2)
        self.destroy()


if __name__ == "__main__":
    app = App()
    try:
        app.mainloop()
    except Exception:
        pass
