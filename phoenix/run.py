"""PHOENIX APK WORKBENCH - Desktop & CLI Entrypoint."""

from __future__ import annotations

import argparse
import threading
import webbrowser

from phoenix.server.app import start_server


def main() -> None:
    parser = argparse.ArgumentParser(description="PHOENIX APK WORKBENCH")
    parser.add_argument("--port", type=int, default=0, help="Local HTTP port (0 = auto)")
    parser.add_argument("--browser", action="store_true", help="Open in default web browser instead of pywebview")
    parser.add_argument("--headless", action="store_true", help="Run server only without opening a window")
    args = parser.parse_args()

    server, port = start_server("127.0.0.1", args.port)
    url = f"http://127.0.0.1:{port}/"
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    print(f"PHOENIX APK WORKBENCH running at {url}")

    if args.headless:
        try:
            t.join()
        except KeyboardInterrupt:
            server.shutdown()
        return

    if not args.browser:
        try:
            import webview  # type: ignore

            webview.create_window(
                "PHOENIX APK WORKBENCH",
                url,
                width=1400,
                height=900,
                min_size=(1024, 680),
                background_color="#0b0f17",
            )
            webview.start()
            server.shutdown()
            return
        except Exception as exc:
            print(f"pywebview unavailable ({exc}), falling back to browser.")

    webbrowser.open(url)
    try:
        t.join()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
