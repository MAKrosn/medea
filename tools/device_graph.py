#!/usr/bin/env python3
"""Serve the live device graph using counter samples from Medea on stdin."""

import argparse
from collections import deque
import errno
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading

WINDOW_MS = 5000
DEFAULT_PORT = 8765
PAGE = Path(__file__).with_suffix(".html")
EMPTY = {"links": [], "accessPoints": [], "devices": [], "ssids": {}}


def read_samples(publish):
    history = deque()
    view = EMPTY
    try:
        for line in sys.stdin:
            sample = json.loads(line)
            now = sample["ms"]
            counters = {tuple(sorted((a, b))): (frames, data)
                        for a, b, frames, data in sample["links"]}
            if history and now <= history[-1][0]:
                history.clear()
            while len(history) > 1 and history[1][0] <= now - WINDOW_MS:
                history.popleft()
            earlier, previous = history[0] if history else (now, counters)
            seconds = max(1, (now - earlier) / 1000)
            links = []
            for (a, b), (frames, data) in counters.items():
                old_frames, old_data = previous.get((a, b), (0, 0))
                links.append({"a": a, "b": b, "bytes": max(0, data - old_data) / seconds,
                              "frames": max(0, frames - old_frames) / seconds})
            history.append((now, counters))
            links.sort(key=lambda link: (-link["bytes"], -link["frames"], link["a"], link["b"]))
            devices = dict.fromkeys(sample["accessPoints"] + sample.get("devices", []))
            for pair in counters:
                devices.update(dict.fromkeys(pair))
            view = {
                "links": links, "accessPoints": sample["accessPoints"],
                "count": len(links), "deviceCount": len(devices),
                "devices": list(devices),
                "ssids": {ap: bytes.fromhex(ssid).decode("utf-8", errors="replace")
                          for ap, ssid in sample.get("ssidHex", {}).items()},
                "received": sample.get("received"), "decoded": sample.get("decoded"),
                "rejected": sample.get("rejected"),
            }
            publish({**view, "state": "live"})
    except (ValueError, KeyError, TypeError) as error:
        print(f"Invalid Medea stream: {error}", file=sys.stderr)
        state = "Invalid capture stream"
    else:
        state = "Capture ended"
    publish({**view, "state": state,
             "links": [{**link, "bytes": 0, "frames": 0} for link in view["links"]]})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT,
                        help=f"Local port (default: {DEFAULT_PORT})")
    parser.add_argument("--exit-on-eof", action="store_true", help="Stop serving when capture ends")
    args = parser.parse_args()
    page = PAGE.read_bytes()
    latest = json.dumps({**EMPTY, "state": "Waiting for capture"}).encode()

    def publish(sample):
        nonlocal latest
        latest = json.dumps(sample, separators=(",", ":")).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}":
                self.send_error(403)
                return
            if self.path == "/":
                body, content_type = page, "text/html; charset=utf-8"
            elif self.path == "/sample":
                body, content_type = latest, "application/json"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    except OSError as error:
        if error.errno == errno.EADDRINUSE:
            parser.exit(1, f"Port {args.port} is already in use. Stop the previous viewer.\n")
        raise
    with server:
        print(f"Open http://127.0.0.1:{server.server_port}/ for the live device map.", flush=True)

        def watch_capture():
            read_samples(publish)
            if args.exit_on_eof:
                server.shutdown()

        threading.Thread(target=watch_capture, daemon=True).start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
