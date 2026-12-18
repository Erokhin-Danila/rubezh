#!/usr/bin/env python3
"""Снимки веб-интерфейса через geckodriver (WebDriver) без сторонних модулей.

    python3 tools/webshot.py OUT_DIR URL#раздел [URL#раздел …]

Firefox --screenshot снимает страницу до отработки JS, поэтому здесь страница
открывается в безоконном Firefox, снимок делается после ожидания отрисовки.
"""
import base64
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

W, H = 1500, 1000


def call(base, method, path, body=None):
    req = urllib.request.Request(base + path, method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read() or b"{}").get("value")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main(out, urls):
    os.makedirs(out, exist_ok=True)
    port = free_port()
    drv = subprocess.Popen(["geckodriver", "--port", str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                call(base, "GET", "/status")
                break
            except OSError:
                time.sleep(0.1)
        caps = {"capabilities": {"alwaysMatch": {"moz:firefoxOptions": {"args": ["-headless", f"--width={W}", f"--height={H}"]}}}}
        sid = call(base, "POST", "/session", caps)["sessionId"]
        try:
            call(base, "POST", f"/session/{sid}/window/rect", {"width": W, "height": H})
            for url in urls:
                try:
                    call(base, "POST", f"/session/{sid}/url", {"url": url})
                except urllib.error.HTTPError as e:   # страница ошибки (соединение сброшено) — тоже снимаем
                    print(url, "— ошибка перехода:", json.loads(e.read() or b"{}").get("value", {}).get("message", e))
                time.sleep(2.5)                         # демо-данные приходят через setTimeout, затем перерисовка
                name = "web-" + (url.rsplit("#", 1)[-1] or "overview") + ".png"
                png = base64.b64decode(call(base, "GET", f"/session/{sid}/screenshot"))
                with open(os.path.join(out, name), "wb") as f:
                    f.write(png)
                print(name, len(png))
        finally:
            call(base, "DELETE", f"/session/{sid}")
    finally:
        drv.terminate()


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2:])
