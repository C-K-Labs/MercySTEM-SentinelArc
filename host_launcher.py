"""
SentinelArc Host Launcher
Mercy University STEM Ready SRI 2026
Requires: pip install PyQt5
"""

import sys
import os
import json
import socket
import subprocess
import webbrowser
import urllib.request
import ctypes
from pathlib import Path

from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QTextEdit, QFrame,
)
from PyQt5.QtCore import Qt, QTimer, pyqtSignal, QThread
from PyQt5.QtGui import QPalette, QColor, QFont


def _ensure_admin():
    try:
        if ctypes.windll.shell32.IsUserAnAdmin():
            return
        script = str(Path(__file__).resolve())
        ret = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable,
            f'"{script}"', None, 1
        )
        if ret > 32:
            sys.exit(0)
        print("[!] Admin elevation failed. "
              "Firewall blocking will not work.")
    except Exception:
        pass

ROOT = Path(__file__).parent

SERVICES = [
    {
        "name":       "IncidentReporter",
        "port_label": ":5001",
        "cmd":        ["dotnet", "run"],
        "cwd":        str(ROOT / "IncidentReporter"),
    },
    {
        "name":       "Detection Server",
        "port_label": ":5000",
        "cmd":        [sys.executable, str(ROOT / "detection" / "detection_server.py")],
        "cwd":        str(ROOT / "detection"),
    },
    {
        "name":       "C2 Server",
        "port_label": ":9999",
        "cmd":        [sys.executable, str(ROOT / "c2" / "server.py")],
        "cwd":        str(ROOT / "c2"),
    },
    {
        "name":       "C2 Client",
        "port_label": "auto",
        "cmd":        [sys.executable, str(ROOT / "c2" / "client.py")],
        "cwd":        str(ROOT / "c2"),
    },
    {
        "name":       "ScrubGate",
        "port_label": ":8080",
        "cmd":        [sys.executable, str(ROOT / "scrubgate" / "gate.py")],
        "cwd":        str(ROOT / "scrubgate"),
    },
    {
        "name":       "Diversion Agent",
        "port_label": ":9994",
        "cmd":        [sys.executable, str(ROOT / "scrubgate" / "agent.py")],
        "cwd":        str(ROOT / "scrubgate"),
    },
]

_POPEN_FLAGS = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0


def _dot_style(alive: bool) -> str:
    color = "#42c896" if alive else "#e05a5a"
    return (
        f"background:{color}; border-radius:4px;"
        " min-width:8px; max-width:8px; min-height:8px; max-height:8px;"
    )


def _port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


class LogThread(QThread):
    line_ready = pyqtSignal(str, str)

    def __init__(self, proc, name):
        super().__init__()
        self.proc = proc
        self.name = name

    def run(self):
        try:
            for raw in self.proc.stdout:
                line = raw.decode(errors="replace").rstrip()
                if line:
                    self.line_ready.emit(self.name, line)
        except Exception:
            pass


class C2MonitorWindow(QWidget):
    def __init__(self):
        super().__init__(None, Qt.Window)
        screen = QApplication.primaryScreen()
        screen_rect = screen.availableGeometry()
        dpi = screen.logicalDotsPerInch()
        scale = dpi / 96.0

        w = int(min(540 * scale, screen_rect.width()  * 0.35))
        h = int(min(520 * scale, screen_rect.height() * 0.60))
        self.setMinimumSize(w, h)
        self.resize(w, h)

        self.setWindowTitle("SentinelArc — C2 Monitor")
        self.setStyleSheet("background:#07101e;")

        self._procs = {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 12)
        layout.setSpacing(8)

        layout.addLayout(self._build_status_row())
        layout.addWidget(self._build_nodes_panel())
        layout.addWidget(self._build_c2_log())
        layout.addWidget(self._build_close_btn())

        self._status_timer = QTimer()
        self._status_timer.timeout.connect(self._refresh_status)
        self._status_timer.start(3000)

        self._nodes_timer = QTimer()
        self._nodes_timer.timeout.connect(self._refresh_nodes)
        self._nodes_timer.start(5000)

    def _build_status_row(self):
        row = QHBoxLayout()
        row.setSpacing(8)

        self._c2s_dot = QLabel()
        self._c2s_dot.setFixedSize(8, 8)
        self._c2s_dot.setStyleSheet(_dot_style(False))

        self._c2c_dot = QLabel()
        self._c2c_dot.setFixedSize(8, 8)
        self._c2c_dot.setStyleSheet(_dot_style(False))

        c2s_lbl = QLabel("C2 Server :9999")
        c2s_lbl.setFont(QFont("Consolas", 12))
        c2s_lbl.setStyleSheet("color:#cce5f8; background:transparent;")

        c2c_lbl = QLabel("C2 Client")
        c2c_lbl.setFont(QFont("Consolas", 12))
        c2c_lbl.setStyleSheet("color:#cce5f8; background:transparent;")

        row.addWidget(self._c2s_dot)
        row.addWidget(c2s_lbl)
        row.addSpacing(20)
        row.addWidget(self._c2c_dot)
        row.addWidget(c2c_lbl)
        row.addStretch()
        return row

    def _build_nodes_panel(self):
        frame = QFrame()
        frame.setStyleSheet(
            "QFrame { background:#0b1624; border:1px solid rgba(110,165,210,0.12); border-radius:6px; }"
        )
        fl = QVBoxLayout(frame)
        fl.setContentsMargins(10, 8, 10, 8)
        fl.setSpacing(4)

        title = QLabel("CONNECTED NODES")
        title.setFont(QFont("Consolas", 10))
        title.setStyleSheet("color:#3a5a78; background:transparent; border:none;")
        fl.addWidget(title)

        self._nodes_inner = QVBoxLayout()
        fl.addLayout(self._nodes_inner)

        placeholder = QLabel("No nodes connected")
        placeholder.setFont(QFont("Consolas", 12))
        placeholder.setStyleSheet("color:#2e5270; background:transparent; border:none;")
        self._nodes_inner.addWidget(placeholder)

        return frame

    def _build_c2_log(self):
        self._c2_log = QTextEdit()
        self._c2_log.setReadOnly(True)
        self._c2_log.setFixedHeight(220)
        self._c2_log.setFont(QFont("Consolas", 12))
        self._c2_log.setStyleSheet(
            "QTextEdit { background:#060d18; color:#3a5a78;"
            " border:1px solid rgba(110,165,210,0.12); border-radius:4px; }"
        )
        return self._c2_log

    def _build_close_btn(self):
        btn = QPushButton("Close Monitor")
        btn.setFixedHeight(36)
        btn.setStyleSheet(
            "QPushButton { background:#0b1624; border:1px solid rgba(110,165,210,0.15);"
            " color:#3a5a78; font-size:12px; border-radius:4px; }"
        )
        btn.clicked.connect(self.hide)
        return btn

    def set_procs(self, procs: dict):
        self._procs = procs

    def append_c2_log(self, name: str, line: str):
        MONITOR_SKIP = [
            "show connected clients", "start attack", "stop attack",
            "select:", "[menu]", "4. exit", "3. stop", "2. start",
            "1. show",
            "auto-whitelisted client: 127.0.0.1",
            "whitelist auto-added: 127.0.0.1",
            "whitelist auto-removed: 127.0.0.1",
            "auto-removed from whitelist: 127.0.0.1",
            "connected: ('127.0.0.1'",
            "get /whitelist http",
            "get /status http",
            "get /blocks http",
            "get /nodes http",
            "get /block-history http",
            "get /alerts http",
            "get /pending-count http",
            "from \"apiddosattack\"",
            "post /counter-attack http",
        ]
        if any(kw in line.lower() for kw in MONITOR_SKIP):
            return
        self._c2_log.append(
            f'<span style="color:#3a5a78">[{name}] {line}</span>')
        sb = self._c2_log.verticalScrollBar()
        sb.setValue(sb.maximum())

    def _refresh_status(self):
        c2s = self._procs.get("C2 Server")
        c2c = self._procs.get("C2 Client")
        self._c2s_dot.setStyleSheet(_dot_style(c2s is not None and c2s.poll() is None))
        self._c2c_dot.setStyleSheet(_dot_style(c2c is not None and c2c.poll() is None))

    def _refresh_nodes(self):
        try:
            with urllib.request.urlopen("http://localhost:5000/nodes", timeout=2) as resp:
                nodes = json.loads(resp.read())
        except Exception:
            nodes = []

        while self._nodes_inner.count():
            item = self._nodes_inner.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        if not nodes:
            lbl = QLabel("No nodes connected")
            lbl.setFont(QFont("Consolas", 12))
            lbl.setStyleSheet("color:#2e5270; background:transparent; border:none;")
            self._nodes_inner.addWidget(lbl)
        else:
            for node in nodes:
                row_w = QWidget()
                row_w.setStyleSheet("background:transparent;")
                row_l = QHBoxLayout(row_w)
                row_l.setContentsMargins(0, 0, 0, 0)
                row_l.setSpacing(6)

                dot = QLabel()
                dot.setFixedSize(8, 8)
                dot.setStyleSheet(_dot_style(True))

                ip_lbl = QLabel(f"{node.get('ip', '')}  {node.get('connected_since', '')}")
                ip_lbl.setFont(QFont("Consolas", 12))
                ip_lbl.setStyleSheet("color:#8ab8d8; background:transparent; border:none;")

                row_l.addWidget(dot)
                row_l.addWidget(ip_lbl)
                row_l.addStretch()
                self._nodes_inner.addWidget(row_w)


class MainLauncher(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("SentinelArc")
        self._center()
        self._apply_palette()
        self.setStyleSheet("QMainWindow, QWidget#central { background:#07101e; }")

        self._procs = {}
        self._log_threads = {}
        self._c2_monitor = None

        central = QWidget()
        central.setObjectName("central")
        self.setCentralWidget(central)

        layout = QVBoxLayout(central)
        layout.setContentsMargins(16, 14, 16, 12)
        layout.setSpacing(10)

        layout.addLayout(self._build_header())
        layout.addWidget(self._build_status_panel())
        layout.addLayout(self._build_action_buttons())
        layout.addLayout(self._build_nav_buttons())
        layout.addWidget(self._build_log_strip())

        self._status_timer = QTimer()
        self._status_timer.timeout.connect(self._refresh_dots)
        self._status_timer.start(3000)

    def _build_header(self):
        vl = QVBoxLayout()
        vl.setSpacing(2)

        wordmark = QLabel()
        wordmark.setText(
            "<span style='color:#cce5f8;font-size:22px;font-weight:600'>Sentinel</span>"
            "<span style='color:#5ba8d9;font-size:22px;font-weight:600'>Arc</span>"
        )
        wordmark.setTextFormat(Qt.RichText)
        wordmark.setAlignment(Qt.AlignCenter)

        subtitle = QLabel("CYBER DEFENSE OPERATIONS")
        subtitle.setFont(QFont("Consolas", 10))
        subtitle.setAlignment(Qt.AlignCenter)
        subtitle.setStyleSheet("color:#2e5270; letter-spacing:2px; background:transparent;")

        vl.addWidget(wordmark)
        vl.addWidget(subtitle)
        return vl

    def _build_status_panel(self):
        panel = QFrame()
        panel.setStyleSheet(
            "QFrame { background:#0b1624; border:1px solid rgba(110,165,210,0.16); border-radius:8px; }"
        )
        pl = QVBoxLayout(panel)
        pl.setContentsMargins(12, 10, 12, 10)
        pl.setSpacing(8)

        self._dot_labels = []
        self._status_labels = []
        self._svc_buttons = []

        for svc in SERVICES:
            row = QHBoxLayout()
            row.setSpacing(8)

            dot = QLabel()
            dot.setFixedSize(8, 8)
            dot.setStyleSheet(_dot_style(False))
            self._dot_labels.append(dot)

            name_lbl = QLabel(svc["name"])
            name_lbl.setFont(QFont("Consolas", 13))
            name_lbl.setStyleSheet("color:#cce5f8; background:transparent; border:none;")

            port_lbl = QLabel(svc["port_label"])
            port_lbl.setFont(QFont("Consolas", 12))
            port_lbl.setStyleSheet("color:#3a5a78; background:transparent; border:none;")

            status_lbl = QLabel("stopped")
            status_lbl.setFont(QFont("Consolas", 11))
            status_lbl.setStyleSheet("color:#e05a5a; background:transparent; border:none;")
            self._status_labels.append(status_lbl)

            svc_btn = QPushButton("Start")
            svc_btn.setFixedSize(60, 26)
            svc_btn.setStyleSheet(
                "QPushButton { background:#0b1624; border:1px solid rgba(66,200,150,0.4);"
                " color:#42c896; font-size:11px; border-radius:3px; }"
                "QPushButton:hover { border-color:#42c896; }"
            )
            svc_btn.clicked.connect(lambda checked, n=svc["name"],
                c=svc["cmd"], d=svc["cwd"]: self._toggle_service(n, c, d))
            self._svc_buttons.append(svc_btn)

            row.addWidget(dot)
            row.addWidget(name_lbl)
            row.addStretch()
            row.addWidget(port_lbl)
            row.addSpacing(8)
            row.addWidget(status_lbl)
            row.addSpacing(8)
            row.addWidget(svc_btn)
            pl.addLayout(row)

        return panel

    def _build_action_buttons(self):
        vl = QVBoxLayout()
        vl.setSpacing(6)

        launch_btn = QPushButton("LAUNCH ALL")
        launch_btn.setFixedHeight(44)
        launch_btn.setStyleSheet(
            "QPushButton { background:rgba(66,200,150,0.12); border:1px solid #42c896;"
            " color:#42c896; font-size:13px; font-weight:600; border-radius:5px; }"
        )
        launch_btn.clicked.connect(self._launch_all)

        stop_btn = QPushButton("STOP ALL")
        stop_btn.setFixedHeight(44)
        stop_btn.setStyleSheet(
            "QPushButton { background:rgba(224,90,90,0.10); border:1px solid #e05a5a;"
            " color:#e05a5a; font-size:13px; font-weight:600; border-radius:5px; }"
        )
        stop_btn.clicked.connect(self._stop_all)

        vl.addWidget(launch_btn)
        vl.addWidget(stop_btn)
        return vl

    def _build_nav_buttons(self):
        hl = QHBoxLayout()
        hl.setSpacing(6)

        nav_style = (
            "QPushButton { background:#0b1624; border:1px solid rgba(110,165,210,0.2);"
            " color:#8ec8ee; font-size:12px; border-radius:4px; }"
            "QPushButton:hover { border-color:#5ba8d9; background:rgba(91,168,217,0.08); }"
        )

        dash_btn = QPushButton("Open Dashboard")
        dash_btn.setFixedHeight(40)
        dash_btn.setStyleSheet(nav_style)
        dash_btn.clicked.connect(self._open_dashboard)

        c2_btn = QPushButton("C2 Monitor")
        c2_btn.setFixedHeight(40)
        c2_btn.setStyleSheet(nav_style)
        c2_btn.clicked.connect(self._open_c2_monitor)

        ir_btn = QPushButton("Incident Reporter")
        ir_btn.setFixedHeight(40)
        ir_btn.setStyleSheet(nav_style)
        ir_btn.clicked.connect(lambda: webbrowser.open("http://localhost:5001/DdosAttacks"))

        hl.addWidget(dash_btn)
        hl.addWidget(c2_btn)
        hl.addWidget(ir_btn)
        return hl

    def _build_log_strip(self):
        self._log = QTextEdit()
        self._log.setReadOnly(True)
        self._log.setFixedHeight(90)
        self._log.setFont(QFont("Consolas", 11))
        self._log.setStyleSheet(
            "QTextEdit { background:#060d18; color:#3a5a78;"
            " border:1px solid rgba(110,165,210,0.12); border-radius:4px; }"
        )
        return self._log

    def _launch_all(self):
        steps = [
            ("IncidentReporter",
             ["dotnet", "run"],
             str(ROOT / "IncidentReporter")),
            ("Detection Server",
             [sys.executable, str(ROOT / "detection" / "detection_server.py")],
             str(ROOT / "detection")),
            ("C2 Server",
             [sys.executable, str(ROOT / "c2" / "server.py")],
             str(ROOT / "c2")),
            ("C2 Client",
             [sys.executable, str(ROOT / "c2" / "client.py")],
             str(ROOT / "c2")),
            ("ScrubGate",
             [sys.executable, str(ROOT / "scrubgate" / "gate.py")],
             str(ROOT / "scrubgate")),
            ("Diversion Agent",
             [sys.executable, str(ROOT / "scrubgate" / "agent.py")],
             str(ROOT / "scrubgate")),
        ]
        delays = [0, 4000, 6000, 7500, 8500, 9000]
        for i, (name, cmd, cwd) in enumerate(steps):
            QTimer.singleShot(delays[i], lambda n=name, c=cmd, d=cwd: self._launch_one(n, c, d))
        QTimer.singleShot(11000, lambda: webbrowser.open("http://localhost:5000/sentinelarc.html"))

    def _launch_one(self, name: str, cmd: list, cwd: str):
        if name in self._procs and self._procs[name].poll() is None:
            self._log_append(name, "Already running.")
            return
        if name == "IncidentReporter":
            import shutil
            if not shutil.which("dotnet"):
                self._log_append(name, "ERROR: dotnet not found in PATH. Start manually.")
                return
            if _port_in_use(5001):
                self._log_append(name, "Already running on :5001")
                return
        if name in ("C2 Server", "C2 Client"):
            import copy
            env = copy.copy(os.environ)
            env["SENTINELARC_HEADLESS"] = "1"
        else:
            env = None
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=cwd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                creationflags=_POPEN_FLAGS,
                env=env,
            )
            self._procs[name] = proc
            self._log_append(name, f"Started (PID {proc.pid})")
            t = LogThread(proc, name)
            t.line_ready.connect(self._log_append)
            t.start()
            self._log_threads[name] = t
            if name == "C2 Server" and self._c2_monitor is not None:
                t.line_ready.connect(self._c2_monitor.append_c2_log)
        except Exception as exc:
            self._log_append(name, f"ERROR: {exc}")

    def _kill_proc(self, name: str, proc):
        try:
            if sys.platform == "win32":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    creationflags=subprocess.CREATE_NO_WINDOW,
                    capture_output=True,
                )
            else:
                proc.terminate()
            self._log_append(name, "Stopped.")
        except Exception as exc:
            self._log_append(name, f"Stop error: {exc}")

    def _kill_port(self, port: int):
        if sys.platform != "win32":
            return
        try:
            result = subprocess.run(
                ["netstat", "-ano"],
                capture_output=True, text=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            for line in result.stdout.splitlines():
                if f":{port} " in line and (
                    "LISTENING" in line or "ESTABLISHED" in line
                ):
                    pid = line.split()[-1]
                    if pid.isdigit() and int(pid) > 4:
                        subprocess.run(
                            ["taskkill", "/F", "/PID", pid],
                            capture_output=True,
                            creationflags=subprocess.CREATE_NO_WINDOW,
                        )
        except Exception:
            pass

    def _toggle_service(self, name: str, cmd: list, cwd: str):
        proc = self._procs.get(name)
        if proc is not None and proc.poll() is None:
            try:
                if sys.platform == "win32":
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                        capture_output=True,
                        creationflags=subprocess.CREATE_NO_WINDOW,
                    )
                else:
                    proc.terminate()
                self._log_append(name, "Stopped.")
            except Exception as exc:
                self._log_append(name, f"Stop error: {exc}")
            self._procs.pop(name, None)
        else:
            self._launch_one(name, cmd, cwd)

    def _stop_all(self):
        for name, proc in list(self._procs.items()):
            try:
                if sys.platform == "win32":
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                        capture_output=True,
                        creationflags=subprocess.CREATE_NO_WINDOW,
                    )
                else:
                    proc.terminate()
                self._log_append(name, "Stopped.")
            except Exception as exc:
                self._log_append(name, f"Stop error: {exc}")
        self._procs.clear()

        for port in [5001, 5000, 9999, 8080]:
            self._kill_port(port)

        self._log_append("System", "All services stopped. Clean state.")

    def _open_dashboard(self):
        url = "http://localhost:5000/sentinelarc.html"
        try:
            subprocess.Popen(
                ["cmd", "/c", "start", "", url],
                creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NO_WINDOW,
                close_fds=True,
            )
        except Exception:
            webbrowser.open(url)

    def _open_c2_monitor(self):
        if self._c2_monitor is not None and self._c2_monitor.isVisible():
            self._c2_monitor.activateWindow()
            return
        self._c2_monitor = C2MonitorWindow()
        self._c2_monitor.set_procs(self._procs)
        c2_thread = self._log_threads.get("C2 Server")
        if c2_thread is not None:
            c2_thread.line_ready.connect(self._c2_monitor.append_c2_log)
        geo = self.geometry()
        screen_rect = QApplication.primaryScreen().availableGeometry()
        cx = geo.x() + geo.width() + 12
        if cx + self._c2_monitor.width() > screen_rect.right():
            cx = geo.x() - self._c2_monitor.width() - 12
        self._c2_monitor.move(cx, geo.y())
        self._c2_monitor.show()

    def _refresh_dots(self):
        for i, svc in enumerate(SERVICES):
            name = svc["name"]
            proc = self._procs.get(name)
            alive = proc is not None and proc.poll() is None
            self._dot_labels[i].setStyleSheet(_dot_style(alive))
            if alive:
                self._status_labels[i].setText("running")
                self._status_labels[i].setStyleSheet("color:#42c896; background:transparent; border:none;")
                self._svc_buttons[i].setText("Stop")
                self._svc_buttons[i].setStyleSheet(
                    "QPushButton { background:#0b1624; border:1px solid rgba(224,90,90,0.4);"
                    " color:#e05a5a; font-size:11px; border-radius:3px; }"
                    "QPushButton:hover { border-color:#e05a5a; }"
                )
            else:
                self._status_labels[i].setText("stopped")
                self._status_labels[i].setStyleSheet("color:#e05a5a; background:transparent; border:none;")
                self._svc_buttons[i].setText("Start")
                self._svc_buttons[i].setStyleSheet(
                    "QPushButton { background:#0b1624; border:1px solid rgba(66,200,150,0.4);"
                    " color:#42c896; font-size:11px; border-radius:3px; }"
                    "QPushButton:hover { border-color:#42c896; }"
                )

    def _log_append(self, name: str, line: str):
        SHOW_KEYWORDS = [
            "started", "stopped", "error", "pid",
            "listening", "running", "connected", "blocked",
            "whitelist", "counter", "failed", "exception",
            "now listening on",
        ]
        SKIP_KEYWORDS = [
            "proceeding", "permission", "research use",
            "confirm", "consent", "authorized",
            "entityframeworkcore", "dbcommand", "sqlite",
            "hosting", "microsoft.",
            "show connected clients",
            "start attack",
            "stop attack",
            "select:",
            "[menu]",
            "4. exit",
            "auto-whitelisted client: 127.0.0.1",
            "whitelist auto-added: 127.0.0.1",
            "whitelist auto-removed: 127.0.0.1",
            "auto-removed from whitelist: 127.0.0.1",
            "connected: ('127.0.0.1'",
            "get /whitelist http",
            "get /status http",
            "get /blocks http",
            "get /nodes http",
            "get /block-history http",
            "get /alerts http",
            "get /pending-count http",
            "from \"apiddosattack\"",
            "post /counter-attack http",
        ]
        lower = line.lower()
        if any(kw in lower for kw in SKIP_KEYWORDS):
            return
        if not any(kw in lower for kw in SHOW_KEYWORDS):
            if not (line.strip().startswith("[!]") or
                    line.strip().startswith("[*]") or
                    "error" in lower):
                return
        self._log.append(f'<span style="color:#3a5a78">[{name}] {line}</span>')
        sb = self._log.verticalScrollBar()
        sb.setValue(sb.maximum())

    def _center(self):
        screen = QApplication.primaryScreen()
        screen_rect = screen.availableGeometry()
        dpi = screen.logicalDotsPerInch()
        scale = dpi / 96.0

        w = int(min(460 * scale, screen_rect.width()  * 0.30))
        h = int(min(620 * scale, screen_rect.height() * 0.65))

        self.setMinimumSize(w, h)
        self.resize(w, h)
        self.move(
            screen_rect.x() + (screen_rect.width()  - w) // 2,
            screen_rect.y() + (screen_rect.height() - h) // 2,
        )

    def _apply_palette(self):
        p = QPalette()
        p.setColor(QPalette.Window,          QColor("#07101e"))
        p.setColor(QPalette.WindowText,      QColor("#cce5f8"))
        p.setColor(QPalette.Base,            QColor("#0b1624"))
        p.setColor(QPalette.AlternateBase,   QColor("#090f1c"))
        p.setColor(QPalette.Text,            QColor("#cce5f8"))
        p.setColor(QPalette.Button,          QColor("#0b1624"))
        p.setColor(QPalette.ButtonText,      QColor("#cce5f8"))
        p.setColor(QPalette.Highlight,       QColor("#5ba8d9"))
        p.setColor(QPalette.HighlightedText, QColor("#07101e"))
        p.setColor(QPalette.ToolTipBase,     QColor("#0b1624"))
        p.setColor(QPalette.ToolTipText,     QColor("#cce5f8"))
        self.setPalette(p)

    def closeEvent(self, event):
        self._stop_all()
        for t in self._log_threads.values():
            t.quit()
            t.wait(500)
        event.accept()


if __name__ == "__main__":
    _ensure_admin()
    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    p = QPalette()
    p.setColor(QPalette.Window,          QColor("#07101e"))
    p.setColor(QPalette.WindowText,      QColor("#cce5f8"))
    p.setColor(QPalette.Base,            QColor("#0b1624"))
    p.setColor(QPalette.AlternateBase,   QColor("#090f1c"))
    p.setColor(QPalette.Text,            QColor("#cce5f8"))
    p.setColor(QPalette.Button,          QColor("#0b1624"))
    p.setColor(QPalette.ButtonText,      QColor("#cce5f8"))
    p.setColor(QPalette.Highlight,       QColor("#5ba8d9"))
    p.setColor(QPalette.HighlightedText, QColor("#07101e"))
    p.setColor(QPalette.ToolTipBase,     QColor("#0b1624"))
    p.setColor(QPalette.ToolTipText,     QColor("#cce5f8"))
    app.setPalette(p)
    window = MainLauncher()
    window.show()
    sys.exit(app.exec_())
