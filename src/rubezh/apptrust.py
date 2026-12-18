"""Программы, выходящие в сеть (этап 17): учёт, происхождение, доверие.

Учёт. Программа cgroup на каждый connect()/sendmsg() пишет в карту `app_seen` (LRU) запись
«программа (устройство + inode) · пользователь · адрес и порт назначения» со счётчиками. Служба раз в
5 с забирает записи (чтение + удаление) и сводит их в БД: таблица `apps` (путь, пользователи, первое и
последнее появление, число подключений) и `app_dests` (куда подключалась). Когда фильтр программ
(cgroup) выключен, тот же учёт ведётся опросом сокетов (`ss`): кратковременные соединения могут
быть пропущены.

Происхождение. Путь → пакет по спискам dpkg (/var/lib/dpkg/info/*.list), файл сверяется с контрольной
суммой из *.md5sums: «из пакета (проверена)», «из пакета, но изменена» (тревога), «не из пакета»;
/snap/… — «snap» (образ только для чтения). Результат кэшируется в БД по (устройство, inode, размер,
время изменения) и перепроверяется после обновления пакетов (изменилось время /var/lib/dpkg/status).

Доверие (фильтр программ включён). Программы из пакетов (проверены) и snap — разрешены, изменённые —
запрещены: служба пишет эти решения в карту `ask_dec` по ключу (устройство, inode). Остальные программы
«незнакомые»: их обрабатывает неявное правило `app unknown ask` в конце цепочки @app (Manager.compile), то
есть ОБЩИЙ РЕЖИМ РАБОТЫ: обучение — пропустить и записать, интерактивный — спросить оператора, строгий —
запретить. Исключения администратора (программа, пакет, папка) важнее происхождения. Обновлённая программа
из того же пакета получает новый inode, проходит проверку по новым md5sums и снова разрешается.
"""
from __future__ import annotations

import glob
import hashlib
import ipaddress
import json
import os
import re
import struct
import subprocess
import threading
import time

from . import events
from .lang.compiler import kernel_dev
from .prompts import ASK_DEC, ASK_KEY, V_ACCEPT, V_DROP

SEEN_KEY = struct.Struct("<QII16sHBB4x")    # struct rz_seen_key (bpf/cgroup_app.c), 40 байт
SEEN_VAL = struct.Struct("<QQQI4x16s")      # struct rz_seen_val, 48 байт
PROTOS = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmpv6"}

ORIGIN_RU = {"verified": "из пакета (проверена)", "modified": "из пакета, но изменена",
             "foreign": "не из пакета", "snap": "snap-пакет", "missing": "файла нет", "unknown": "—"}
ACTION_RU = {"allow": "разрешить", "deny": "запретить", "ask": "по режиму работы"}
SCOPES = ("path", "package", "folder")

DPKG_INFO = "/var/lib/dpkg/info"
DPKG_STATUS = "/var/lib/dpkg/status"
_ALIAS = ("/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/")    # usrmerge: /bin → /usr/bin
_EXEC_ANY = ("/usr/bin/", "/usr/sbin/", "/usr/games/")
_EXEC_NODOT = ("/usr/lib/", "/usr/libexec/", "/usr/lib64/")
MAX_FOLDER_FILES = 5000
# где искать короткоживущую программу по имени команды (сначала — типичные места для «чужих» программ)
SEARCH_DIRS = ("/tmp", "/var/tmp", "/dev/shm", "/opt", "/usr/local", "/root", "/home", "/srv", "/snap", "/usr/bin",
               "/usr/sbin", "/usr/libexec", "/usr/lib")


def app_key(dev: int, ino: int) -> str:
    """Ключ карты ask_dec для программы (как prompts.ask_key для хука connect), hex."""
    return ASK_KEY.pack(2, 0, 0, dev, ino, bytes(16)).hex()


def file_key(path: str) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return kernel_dev(st.st_dev), st.st_ino


# ---------------------------------------------------------------- dpkg
class Dpkg:
    """Индекс dpkg: файл → пакет, версии пакетов, контрольные суммы. root — для тестов."""

    def __init__(self, root: str = ""):
        self.root = root
        self.stamp: int | None = None
        self.owner: dict[str, str] = {}
        self.stem: dict[str, str] = {}      # пакет → имя файла в info (с архитектурой)
        self.ver: dict[str, str] = {}
        self._md5: dict[str, dict[str, str]] = {}
        self.indexed_at = 0.0

    @staticmethod
    def norm(p: str) -> str:
        for a in _ALIAS:
            if p.startswith(a):
                return "/usr" + p
        return p

    def _stamp(self) -> int:
        try:
            return os.stat(self.root + DPKG_STATUS).st_mtime_ns
        except OSError:
            return 0

    def refresh(self) -> bool:
        """Перечитать индекс, если dpkg что-то устанавливал или обновлял. True — индекс обновлён."""
        st = self._stamp()
        if st == self.stamp:
            return False
        owner: dict[str, str] = {}
        stem: dict[str, str] = {}
        for f in sorted(glob.glob(os.path.join(self.root + DPKG_INFO, "*.list"))):
            s = os.path.basename(f)[:-5]
            pkg = s.split(":", 1)[0]
            stem[pkg] = s
            try:
                with open(f, encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        p = line.rstrip("\n")
                        if p and p != "/.":
                            owner.setdefault(self.norm(p), pkg)
            except OSError:
                continue
        ver: dict[str, str] = {}
        try:
            with open(self.root + DPKG_STATUS, encoding="utf-8", errors="replace") as fh:
                pkg = ""
                for line in fh:
                    if line.startswith("Package: "):
                        pkg = line[9:].strip()
                    elif line.startswith("Version: ") and pkg:
                        ver[pkg] = line[9:].strip()
        except OSError:
            pass
        self.owner, self.stem, self.ver, self.stamp = owner, stem, ver, st
        self._md5.clear()
        self.indexed_at = time.time()
        return True

    def package(self, path: str) -> str | None:
        return self.owner.get(self.norm(path))

    def md5(self, pkg: str, path: str) -> str | None:
        if pkg not in self._md5:
            sums: dict[str, str] = {}
            try:
                with open(os.path.join(self.root + DPKG_INFO, self.stem.get(pkg, pkg) + ".md5sums"),
                          encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        parts = line.rstrip("\n").split(None, 1)
                        if len(parts) == 2:
                            sums[self.norm("/" + parts[1].lstrip("/"))] = parts[0]
            except OSError:
                pass
            self._md5[pkg] = sums
        return self._md5[pkg].get(self.norm(path))

    def executables(self) -> list[str]:
        """Кандидаты в исполняемые файлы из пакетов (дальше — проверка stat и заголовка ELF)."""
        out = []
        for p in self.owner:
            if p.startswith(_EXEC_ANY):
                out.append(p)
            elif p.startswith(_EXEC_NODOT) and "." not in os.path.basename(p) and p.count("/") <= 5:
                out.append(p)
        return out


def is_elf_exec(path: str) -> bool:
    try:
        st = os.stat(path)
        if not (os.path.isfile(path) and st.st_mode & 0o111):
            return False
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def md5_file(path: str) -> str:
    h = hashlib.md5(usedforsecurity=False)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- доверие
class AppTrust:
    def __init__(self, store, open_maps, dpkg: Dpkg | None = None, cgroup_on=lambda: False):
        self.store, self.open_maps = store, open_maps
        self.dpkg = dpkg or Dpkg()
        self.cgroup_on = cgroup_on
        self.lock = threading.RLock()
        self.ino_path: dict[tuple[int, int], str] = {}     # (dev, ino) → путь
        self._ss_prev: set = set()
        self._indexed: int | None = None
        self.reconciled_stamp: int | None = None     # отпечаток dpkg/status, по которому сделана перепроверка
        self._miss: dict[tuple[int, int], float] = {}
        self.last_reconcile: dict = {}

    @property
    def db(self):
        return self.store.db

    # ---------- исключения ----------
    def exceptions(self) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM app_trust ORDER BY scope, value")]

    def set_exception(self, scope: str, value: str, action: str, who: str) -> dict:
        if scope not in SCOPES:
            raise ValueError("область исключения: path, package или folder")
        if action not in ACTION_RU:
            raise ValueError("действие: allow, deny или ask")
        value = str(value).strip()
        if not value or len(value) > 4096 or "\n" in value:
            raise ValueError("пустое или слишком длинное значение")
        if scope in ("path", "folder") and not value.startswith("/"):
            raise ValueError("путь должен быть абсолютным")
        if scope == "folder":
            value = value.rstrip("/") + "/"
        with self.store.lock:
            self.db.execute("INSERT INTO app_trust (scope, value, action, who, created) VALUES (?,?,?,?,?) "
                            "ON CONFLICT(scope, value) DO UPDATE SET action = excluded.action, who = excluded.who, "
                            "created = excluded.created", (scope, value, action, who, time.time()))
        what = {"path": "программа", "package": "пакет", "folder": "папка"}[scope]
        self.store.audit(who, "доверие программам: исключение", f"{what} {value}: {ACTION_RU[action]}")
        self.reconcile()
        return {"scope": scope, "value": value, "action": action}

    def del_exception(self, eid: int, who: str) -> dict:
        r = self.db.execute("SELECT * FROM app_trust WHERE id = ?", (eid,)).fetchone()
        if r is None:
            raise KeyError(f"нет исключения {eid}")
        with self.store.lock:
            self.db.execute("DELETE FROM app_trust WHERE id = ?", (eid,))
        self.store.audit(who, "доверие программам: исключение удалено", f"{r['scope']} {r['value']}")
        self.reconcile()
        return {"deleted": eid}

    def resolve(self, path: str, origin: dict) -> tuple[str | None, str]:
        """Действие для программы: allow / deny или None — «незнакомая», решает режим работы (обучение,
        интерактивный, строгий). Исключение «ask» снимает доверие: программа тоже идёт по режиму."""
        ex = {(r["scope"], r["value"]): r["action"] for r in self.exceptions()}
        if ("path", path) in ex:
            return ex[("path", path)], "исключение для программы"
        st = origin.get("status")
        if st == "modified":
            return "deny", "файл изменён после установки пакета"
        pkg = origin.get("pkg")
        if pkg and st == "verified" and ("package", pkg) in ex:
            return ex[("package", pkg)], f"исключение для пакета {pkg}"
        folders = sorted((v for s, v in ex if s == "folder" and path.startswith(v)), key=len, reverse=True)
        if folders:
            return ex[("folder", folders[0])], f"исключение для папки {folders[0]}"
        if st in ("verified", "snap"):
            return "allow", ORIGIN_RU[st]
        return None, "незнакомая программа — по режиму работы"

    # ---------- происхождение ----------
    def origin(self, path: str) -> dict:
        """{status, pkg, ver}; с кэшем в БД. Изменённый пакетный файл — запись в журнал аудита (тревога)."""
        if not path.startswith("/"):
            return {"status": "unknown", "pkg": "", "ver": ""}
        if path.startswith("/snap/"):
            parts = path.split("/")
            return {"status": "snap", "pkg": parts[2] if len(parts) > 2 else "",
                    "ver": parts[3] if len(parts) > 3 else ""}
        try:
            st = os.stat(path)
        except OSError:
            return {"status": "missing", "pkg": "", "ver": ""}
        with self.lock:
            if self.dpkg.stamp is None:
                self.dpkg.refresh()
            sig = (kernel_dev(st.st_dev), st.st_ino, st.st_size, st.st_mtime_ns)
            row = self.db.execute("SELECT * FROM app_origin WHERE path = ?", (path,)).fetchone()
            if row and (row["dev"], row["ino"], row["size"], row["mtime"]) == sig \
                    and row["checked"] >= self.dpkg.indexed_at:
                return {"status": row["status"], "pkg": row["pkg"], "ver": row["ver"]}
            pkg = self.dpkg.package(path)
            if not pkg:
                res = {"status": "foreign", "pkg": "", "ver": ""}
            else:
                want = self.dpkg.md5(pkg, path)
                try:
                    ok = want is None or md5_file(path) == want
                except OSError:
                    ok = False
                res = {"status": "verified" if ok else "modified", "pkg": pkg, "ver": self.dpkg.ver.get(pkg, "")}
            with self.store.lock:
                self.db.execute("INSERT OR REPLACE INTO app_origin (path, dev, ino, size, mtime, status, pkg, ver, "
                                "checked) VALUES (?,?,?,?,?,?,?,?,?)", (path, *sig, res["status"], res["pkg"],
                                                                         res["ver"], time.time()))
            if res["status"] == "modified" and (row is None or row["status"] != "modified" or
                                                (row["ino"], row["mtime"]) != (sig[1], sig[3])):
                self.store.audit("rubezhd", "ТРЕВОГА: программа изменена",
                                 f"{path} (пакет {pkg} {res['ver']}): содержимое не совпадает с контрольной "
                                 f"суммой пакета — подключения запрещены")
            self.ino_path[sig[:2]] = path
            return res

    # ---------- решения в ядре ----------
    def _write_map(self, akey: str, verdict: str | None) -> None:
        with self.open_maps() as m:
            t = m.need("ask_dec")
            if verdict is None:
                try:
                    t.delete(bytes.fromhex(akey))
                except OSError:
                    pass
            else:
                t.update(bytes.fromhex(akey), ASK_DEC.pack(0, V_ACCEPT if verdict == "accept" else V_DROP, 0))

    def _candidates(self) -> list[str]:
        paths: list[str] = []
        paths += [p for p in self.dpkg.executables() if is_elf_exec(p)]
        paths += [r[0] for r in self.db.execute("SELECT path FROM apps WHERE path LIKE '/%'")]
        for r in self.db.execute("SELECT scope, value FROM app_trust WHERE scope IN ('path', 'folder')"):
            if r["scope"] == "path":
                paths.append(r["value"])
                continue
            n = 0
            for d, _, files in os.walk(r["value"]):
                for f in files:
                    p = os.path.join(d, f)
                    if is_elf_exec(p):
                        paths.append(p)
                    n += 1
                if n > MAX_FOLDER_FILES:
                    break
        return list(dict.fromkeys(paths))

    def reconcile(self) -> dict:
        """Привести решения доверия в ask_dec к происхождению и исключениям. Решения оператора по запросам не
        трогаются (они важнее)."""
        with self.lock:
            self.dpkg.refresh()
            self.reconciled_stamp = self.dpkg.stamp
            operator = {r[0] for r in self.db.execute("SELECT akey FROM decisions")}
            want: dict[str, tuple[str, str]] = {}
            for p in self._candidates():
                fk = file_key(p)
                if fk is None:
                    continue
                self.ino_path[fk] = p
                action, _ = self.resolve(p, self.origin(p))
                if action in ("allow", "deny"):
                    k = app_key(*fk)
                    if k not in operator:
                        want[k] = ("accept" if action == "allow" else "drop", p)
            have = {r["akey"]: (r["verdict"], r["path"]) for r in self.db.execute("SELECT * FROM app_seed")}
            added = removed = 0
            try:
                for k in have.keys() - want.keys():
                    if k not in operator:
                        self._write_map(k, None)
                    removed += 1
                for k, (v, _) in want.items():
                    if have.get(k, ("",))[0] != v:
                        self._write_map(k, v)
                        added += 1
            except (OSError, RuntimeError):
                pass                                    # карт нет (фильтр выключен) — запишем в следующий раз
            with self.store.lock:
                self.db.execute("DELETE FROM app_seed")
                self.db.executemany("INSERT INTO app_seed (akey, verdict, path) VALUES (?,?,?)",
                                    [(k, v, p) for k, (v, p) in want.items()])
            self.last_reconcile = {"ts": time.time(), "allow": sum(v == "accept" for v, _ in want.values()),
                                   "deny": sum(v == "drop" for v, _ in want.values()),
                                   "added": added, "removed": removed}
            return self.last_reconcile

    def dpkg_changed(self) -> bool:
        """Пакеты устанавливались или обновлялись после последней перепроверки (индекс dpkg перечитывается и
        при поиске пути программы — поэтому сравнивается свой отпечаток, а не результат refresh())."""
        with self.lock:
            self.dpkg.refresh()
            return self.dpkg.stamp != self.reconciled_stamp

    def restore(self) -> int:
        """Старт службы: решения доверия из БД → ask_dec."""
        n = 0
        for r in self.db.execute("SELECT * FROM app_seed").fetchall():
            try:
                self._write_map(r["akey"], r["verdict"])
                n += 1
            except (OSError, RuntimeError):
                break
        return n

    def on_ask(self, ev, path: str) -> tuple[str, str] | None:
        """Запрос от программы (app unknown ask, интерактивный режим): решить без оператора, если программа из
        пакета, изменена или для неё есть исключение. Возврат (accept|drop, причина) или None — спросить."""
        if not path:
            return None
        action, why = self.resolve(path, self.origin(path))
        if action not in ("allow", "deny"):
            return None
        verdict = "accept" if action == "allow" else "drop"
        k = app_key(ev.app_dev, ev.app_ino)
        self._write_map(k, verdict)
        with self.store.lock:
            self.db.execute("INSERT OR REPLACE INTO app_seed (akey, verdict, path) VALUES (?,?,?)", (k, verdict, path))
        return verdict, why

    # ---------- путь программы по (устройство, inode) ----------
    def _index_dpkg(self) -> None:
        """Пакетные исполняемые файлы → кэш inode → путь (только stat, без контрольных сумм)."""
        self.dpkg.refresh()
        if self._indexed == self.dpkg.stamp:
            return
        for p in self.dpkg.executables():
            fk = file_key(p)
            if fk:
                self.ino_path.setdefault(fk, p)
        self._indexed = self.dpkg.stamp

    def _find_by_name(self, dev: int, ino: int, comm: str, budget: float = 2.0) -> str:
        """Короткоживущая программа (процесс завершился раньше, чем служба прочла /proc/PID/exe): поиск файла
        с именем, начинающимся с comm, в типичных каталогах; ограничение по времени. Сначала — пакетные
        программы с таким именем (подменённый /usr/bin/… находится одной проверкой stat, до обхода каталогов)."""
        end = time.monotonic() + budget
        if comm:
            for p in self.dpkg.executables():
                if os.path.basename(p).startswith(comm) and file_key(p) == (dev, ino):
                    return p
        for root in SEARCH_DIRS:
            for d, dirs, files in os.walk(root):
                dirs[:] = [x for x in dirs if not x.startswith(".git") and x != "node_modules"]
                for f in files:
                    if f.startswith(comm):
                        p = os.path.join(d, f)
                        if file_key(p) == (dev, ino):
                            return p
                if time.monotonic() > end:
                    return ""
        return ""

    def path_of(self, dev: int, ino: int, pid: int = 0, comm: str = "") -> str:
        """Путь исполняемого файла: /proc/PID/exe → кэш → пакетные программы → живые процессы → поиск по
        имени команды. "" — не найден (неудачный поиск повторяется не чаще раза в минуту)."""
        key = (dev, ino)
        p = events.exe_of(pid) if pid else ""
        if p.endswith(" (deleted)"):
            p = p[:-10]
        if p and file_key(p) == key:
            self.ino_path[key] = p
            return p
        if key in self.ino_path:
            return self.ino_path[key]
        with self.lock:
            self._index_dpkg()
        if key in self.ino_path:
            return self.ino_path[key]
        for d in os.listdir("/proc"):
            if d.isdigit():
                try:
                    st = os.stat(f"/proc/{d}/exe")
                except OSError:
                    continue
                if (kernel_dev(st.st_dev), st.st_ino) == key:
                    q = events.exe_of(int(d))
                    if q and not q.endswith(" (deleted)"):
                        self.ino_path[key] = q
                        return q
        if comm and time.time() - self._miss.get(key, 0) > 60:
            q = self._find_by_name(dev, ino, comm)
            if q:
                self.ino_path[key] = q
                return q
            self._miss[key] = time.time()
        return ""

    # ---------- учёт ----------
    def _path_of(self, dev: int, ino: int, pid: int, comm: str = "") -> str:
        return self.path_of(dev, ino, pid, comm)

    def poll(self) -> int:
        """Забрать накопленное из app_seen (или опросить сокеты, если cgroup выключен) → БД. Возврат: записей."""
        rows = []
        if self.cgroup_on():
            try:
                with self.open_maps() as m:
                    t = m.need("app_seen")
                    for k, v in list(t.items()):
                        try:
                            t.delete(k)
                        except OSError:
                            pass
                        rows.append((k, v))
            except (OSError, RuntimeError):
                rows = []
            items = []
            for k, v in rows:
                ino, dev, uid, daddr, dport, proto, fam = SEEN_KEY.unpack(k[:SEEN_KEY.size])
                n, denied, _last, pid, comm = SEEN_VAL.unpack(v[:SEEN_VAL.size])
                comm_s = comm.split(b"\0", 1)[0].decode(errors="replace")
                path = self._path_of(dev, ino, pid, comm_s) or f"[{comm_s}]"
                dst = str(ipaddress.ip_address(daddr[:4] if fam == 4 else daddr))
                items.append((path, comm_s, uid, dst, dport, PROTOS.get(proto, str(proto)), n, denied))
        else:
            items = self._poll_ss()
        self.record(items)
        if self.cgroup_on():
            self.seed_new({it[0] for it in items})
        return len(items)

    def seed_new(self, paths) -> int:
        """Программы, впервые замеченные учётом (snap, пакетные вне стандартных каталогов, обновлённые до
        перепроверки), получают решение доверия сразу. Нужно для обучения и строгого режима: там ядро запросов
        не присылает, и on_ask не вызывается. Возврат: записано решений."""
        n = 0
        have = {r[0] for r in self.db.execute("SELECT akey FROM app_seed")} | \
            {r[0] for r in self.db.execute("SELECT akey FROM decisions")}
        for p in sorted(x for x in paths if x.startswith("/"))[:50]:
            fk = file_key(p)
            if not fk or app_key(*fk) in have:
                continue
            action, _ = self.resolve(p, self.origin(p))
            if action not in ("allow", "deny"):
                continue
            k, verdict = app_key(*fk), "accept" if action == "allow" else "drop"
            try:
                self._write_map(k, verdict)
            except (OSError, RuntimeError):
                break
            with self.store.lock:
                self.db.execute("INSERT OR REPLACE INTO app_seed (akey, verdict, path) VALUES (?,?,?)", (k, verdict, p))
            n += 1
        return n

    def record(self, items, now: float | None = None) -> None:
        """items: (путь, comm, uid, адрес, порт, протокол, попыток, отказов)."""
        now = now or time.time()
        with self.store.lock:
            for path, comm, uid, dst, dport, proto, n, denied in items:
                if n <= 0:
                    continue
                user = events.user_of(uid)
                r = self.db.execute("SELECT users FROM apps WHERE path = ?", (path,)).fetchone()
                if r is None:
                    self.db.execute("INSERT INTO apps (path, comm, users, first, last, conns, denied) "
                                    "VALUES (?,?,?,?,?,?,?)", (path, comm, json.dumps([user]), now, now, n, denied))
                else:
                    users = json.loads(r["users"] or "[]")
                    if user not in users:
                        users.append(user)
                    self.db.execute("UPDATE apps SET comm = ?, users = ?, last = ?, conns = conns + ?, "
                                    "denied = denied + ? WHERE path = ?",
                                    (comm, json.dumps(users[:20]), now, n, denied, path))
                self.db.execute("INSERT INTO app_dests (path, dst, dport, proto, n, last) VALUES (?,?,?,?,?,?) "
                                "ON CONFLICT(path, dst, dport, proto) DO UPDATE SET n = n + excluded.n, "
                                "last = excluded.last", (path, dst, dport, proto, n, now))

    def _poll_ss(self) -> list:
        """Опрос сокетов: новые исходящие соединения (локальный порт из временного диапазона)."""
        try:
            out = subprocess.run(["ss", "-tunpH"], capture_output=True, text=True, timeout=3).stdout
        except (OSError, subprocess.SubprocessError):
            return []
        cur, items = set(), []
        for line in out.splitlines():
            f = line.split()
            if len(f) < 7 or "pid=" not in line:
                continue
            proto, local, peer = f[0], f[4], f[5]
            try:
                lport = int(local.rsplit(":", 1)[1])
                paddr, pport = peer.rsplit(":", 1)
                pport = int(pport)
            except (ValueError, IndexError):
                continue
            if lport < 32768:
                continue                                    # входящее к службе — не «выход в сеть»
            m = re.search(r'\("([^"]*)",pid=(\d+)', line)
            if not m:
                continue
            pid = int(m.group(2))
            key = (proto, local, peer, pid)
            cur.add(key)
            if key in self._ss_prev:
                continue
            path = events.exe_of(pid)
            if not path:
                continue
            try:
                uid = os.stat(f"/proc/{pid}").st_uid
            except OSError:
                uid = 0
            items.append((path, m.group(1)[:15], uid, paddr.strip("[]").split("%")[0], pport, proto, 1, 0))
        self._ss_prev = cur
        return items

    # ---------- для интерфейса ----------
    def inventory(self, limit: int = 300) -> list[dict]:
        decs = {r["akey"]: r for r in self.db.execute("SELECT akey, verdict, id FROM decisions")}
        seeds = {r["akey"]: r["verdict"] for r in self.db.execute("SELECT akey, verdict FROM app_seed")}
        out = []
        for r in self.db.execute("SELECT * FROM apps ORDER BY last DESC LIMIT ?", (limit,)).fetchall():
            path = r["path"]
            org = self.origin(path)
            action, why = self.resolve(path, org)
            fk = file_key(path) if path.startswith("/") else None
            k = app_key(*fk) if fk else ""
            d = decs.get(k)
            dests = [{"dst": x["dst"], "dport": x["dport"], "proto": x["proto"], "n": x["n"]} for x in self.db.execute(
                "SELECT * FROM app_dests WHERE path = ? ORDER BY n DESC LIMIT 5", (path,))]
            out.append({"path": path, "comm": r["comm"], "users": json.loads(r["users"] or "[]"),
                        "first": r["first"], "last": r["last"], "conns": r["conns"], "denied": r["denied"],
                        "origin": org["status"], "origin_text": ORIGIN_RU.get(org["status"], org["status"]),
                        "pkg": org["pkg"], "ver": org["ver"], "dests": dests,
                        "trust": action, "trust_why": why, "seeded": seeds.get(k),
                        "decision": d["verdict"] if d else None, "decision_id": d["id"] if d else None})
        return out
