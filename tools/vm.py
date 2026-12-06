"""Мост Windows -> ВМ Rubezh-FW для разработки.

Использование (из папки rubezh):
  python -I tools/vm.py sync                 # скопировать проект в ~/rubezh на ВМ
  python -I tools/vm.py run "make -C ~/rubezh test"   # выполнить команду (bash) в ВМ
  python -I tools/vm.py sync-run "cmd"       # sync, затем run
  python -I tools/vm.py get <путь в ВМ> <локальный путь>

Пароль берётся из переменной окружения RZ_PASS (в файлы не записывается).
Внутри команды доступна функция S: `S <команда>` выполняет её через sudo.
Код возврата команды становится кодом возврата скрипта.
"""
import os
import posixpath
import stat
import sys

import paramiko

HOST = os.environ.get("RZ_HOST", "192.168.56.102")
USER = os.environ.get("RZ_USER", "danila")
REMOTE_ROOT = "/home/%s/rubezh" % USER
LOCAL_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "build", "node_modules", "__pycache__", ".cache", "dist"}
SKIP_SUFFIX = (".o", ".pyc")


def connect():
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, username=USER, password=os.environ["RZ_PASS"], timeout=20,
              allow_agent=False, look_for_keys=False)
    return c


def sync(c):
    sftp = c.open_sftp()
    sent = 0

    def ensure_dir(p):
        try:
            sftp.stat(p)
        except IOError:
            sftp.mkdir(p)

    ensure_dir(REMOTE_ROOT)
    for root, dirs, files in os.walk(LOCAL_ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        rel = os.path.relpath(root, LOCAL_ROOT)
        rdir = REMOTE_ROOT if rel == "." else posixpath.join(REMOTE_ROOT, *rel.split(os.sep))
        ensure_dir(rdir)
        for f in files:
            if f.endswith(SKIP_SUFFIX):
                continue
            lp = os.path.join(root, f)
            rp = posixpath.join(rdir, f)
            lst = os.stat(lp)
            try:
                rst = sftp.stat(rp)
                if rst.st_size == lst.st_size and int(rst.st_mtime) >= int(lst.st_mtime):
                    continue
            except IOError:
                pass
            sftp.put(lp, rp)
            sftp.utime(rp, (lst.st_atime, lst.st_mtime))
            if f.endswith((".sh", ".py")):
                sftp.chmod(rp, 0o755)
            sent += 1
    sftp.close()
    print("[sync] отправлено файлов: %d" % sent, file=sys.stderr)


def run(c, cmd):
    prelude = 'S(){ printf "%s\\n" "$RZ_PASS" | sudo -S -p "" "$@"; }; export -f S; '
    prelude += 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin; cd ' + REMOTE_ROOT + ' 2>/dev/null; '
    full = "read -r RZ_PASS; export RZ_PASS; " + "bash -c " + shquote(prelude + cmd)
    stdin, stdout, stderr = c.exec_command(full, get_pty=False)
    stdin.write(os.environ["RZ_PASS"] + "\n")
    stdin.channel.shutdown_write()
    out = sys.stdout.buffer
    ch = stdout.channel
    while True:
        if ch.recv_ready():
            out.write(ch.recv(65536)); out.flush()
        elif ch.recv_stderr_ready():
            out.write(ch.recv_stderr(65536)); out.flush()
        elif ch.exit_status_ready() and not ch.recv_ready() and not ch.recv_stderr_ready():
            break
        else:
            ch.status_event.wait(0.1)
    return ch.recv_exit_status()


def shquote(s):
    return "'" + s.replace("'", "'\\''") + "'"


def get(c, remote, local):
    sftp = c.open_sftp()
    sftp.get(remote, local)
    sftp.close()


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    op = sys.argv[1]
    if len(sys.argv) > 2 and sys.argv[2] == "-":  # команда из stdin (удобно из PowerShell)
        sys.argv[2] = sys.stdin.buffer.read().decode("utf-8-sig").replace("\r\n", "\n")
    c = connect()
    try:
        if op == "sync":
            sync(c)
            return 0
        if op == "run":
            return run(c, sys.argv[2])
        if op == "sync-run":
            sync(c)
            return run(c, sys.argv[2])
        if op == "get":
            get(c, sys.argv[2], sys.argv[3])
            return 0
        print("неизвестная операция: " + op)
        return 2
    finally:
        c.close()


if __name__ == "__main__":
    sys.exit(main())
