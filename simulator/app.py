"""
SentinelArc Cyber Range Simulator - native window launcher.

Renders simulator.html inside a native desktop window using pywebview
(backed by the Windows WebView2 runtime). No browser, no network access,
no admin rights required. Packaged to a single .exe with PyInstaller.
"""
import os
import sys

import webview


def resource_path(relative: str) -> str:
    """Resolve a bundled resource path for both source and PyInstaller runs."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, relative)


def main() -> None:
    html_path = resource_path("simulator.html")
    webview.create_window(
        title="SentinelArc Cyber Range Simulator",
        url=html_path,
        width=1500,
        height=900,
        min_size=(1100, 700),
        background_color="#05080f",
    )
    # gui=None lets pywebview auto-pick the best backend (EdgeChromium / WebView2).
    webview.start()


if __name__ == "__main__":
    main()
