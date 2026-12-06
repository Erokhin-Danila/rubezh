"""Выполнить PowerShell-скрипт (из stdin) на Windows-ноутбуке по SSH.
Хост: RZ_WHOST (по умолчанию 192.168.0.16), пароль: RZ_WPASS."""
import base64
import os
import sys

import paramiko

host = os.environ.get("RZ_WHOST", "192.168.0.16")
script = sys.stdin.buffer.read().decode("utf-8-sig")
script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; " + script
enc = base64.b64encode(script.encode("utf-16-le")).decode()

c = paramiko.SSHClient()
c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect(host, username="danila", password=os.environ["RZ_WPASS"], timeout=20,
          allow_agent=False, look_for_keys=False)
i, o, e = c.exec_command("powershell -NoProfile -NonInteractive -EncodedCommand " + enc)
out = o.read()
err = e.read()
rc = o.channel.recv_exit_status()
sys.stdout.buffer.write(out)
if err.strip():
    sys.stdout.buffer.write(b"\n[stderr]\n" + err)
c.close()
sys.exit(rc)
