"""rbz — клиент «Рубежа» в духе nft (раздел 7.2 архитектуры).

    rbz [-c] [-d] -f файл.rbz [--confirm N] [--comment ТЕКСТ]
                                        применить (-c — только проверить, -d — показать байт-код,
                                        --confirm N — откатить, если нет «rbz confirm» за N секунд)
    rbz check файл.rbz                  то же, что -c -f
    rbz list ruleset [-a]               правила со счётчиками (-a — с номерами handle)
    rbz list chain [inet rubezh] ЦЕПОЧКА [-a]
    rbz add rule [inet rubezh] ЦЕПОЧКА ПРАВИЛО…
    rbz insert rule [inet rubezh] ЦЕПОЧКА [position N] ПРАВИЛО…
    rbz delete rule [inet rubezh] ЦЕПОЧКА handle N
    rbz flush ruleset
    rbz confirm                         подтвердить применённые правила
    rbz rollback [N]                    вернуть предыдущую версию (или версию N)
    rbz history                         история версий
    rbz audit                           журнал аудита
    rbz status                          состояние службы
    rbz prompts                         запросы ask, ждущие решения
    rbz allow N [--for 10m|--always]    разрешить (по умолчанию — один раз, на 60 с)
    rbz deny N [--for 10m] [--blacklist]  запретить (по умолчанию — всегда; --blacklist — адрес источника
                                        в чёрный список: все его пакеты, на любой порт)
    rbz decisions                       действующие решения
    rbz forget N                        отменить решение
    rbz monitor                         события (log и ask)
    rbz ct list                         таблица соединений

Если служба rubezhd запущена, запросы идут через /run/rubezh.sock; иначе rbz работает
с ядром и БД напрямую (кроме --confirm — для автоотката нужна служба).
"""
from __future__ import annotations

import getpass
import os
import sys
from datetime import datetime

from . import api

USAGE = __doc__.split("\n\n", 1)[1].rsplit("\n\n", 1)[0]


def die(msg: str, code: int = 1):
    print("ошибка:", msg, file=sys.stderr)
    sys.exit(code)


def author() -> str:
    return os.environ.get("SUDO_USER") or getpass.getuser()


_direct = None


def request(req: dict) -> dict:
    req.setdefault("author", author())
    if api.available():
        return api.call(req)
    if req["op"] == "apply" and req.get("confirm"):
        die("--confirm требует запущенной службы (rubezhd run): без неё некому выполнить откат")
    global _direct
    if _direct is None:
        from .manager import Manager
        from .store import DB_PATH, Store
        # проверке текста БД и ядро не нужны: работает без службы и без root.
        # RZ_DB — другая БД (стендовые сценарии не должны писать в БД установленной службы)
        _direct = Manager(Store(":memory:"), open_maps=None) if req["op"] == "check" \
            else Manager(Store(os.environ.get("RZ_DB") or DB_PATH))
    return api.handle(_direct, req)


def show_error(r: dict, text: str = "") -> None:
    where = f"{r.get('src') or 'строка'}:{r['line']}:{r['col']}: " if r.get("line") else ""
    print(f"ошибка: {where}{r['error']}", file=sys.stderr)
    if r.get("line") and text:
        lines = text.splitlines()
        if 0 < r["line"] <= len(lines):
            raw = lines[r["line"] - 1]
            col = len(raw[:r["col"] - 1].replace("\t", "    "))
            print(f"    {raw.replace(chr(9), '    ')}\n    {' ' * col}^", file=sys.stderr)


def run(req: dict, text: str = "") -> dict:
    r = request(req)
    if not r.get("ok"):
        show_error(r, text)
        sys.exit(1)
    for w in r.get("warnings", []):
        print(f"предупреждение ({w.split(': ', 1)[0]}): {w.split(': ', 1)[1]}", file=sys.stderr)
    return r


def applied(r: dict) -> str:
    s = f"версия {r['version']}, поколение {r['gen']}, инструкций {r['insns']}"
    if r.get("xdp"):
        s += f"; XDP: чёрный список +{r['xdp']['blacklist']}, SYN-лимит {r['xdp']['syn_rate']}/с"
    if r.get("status") == "pending":
        s += f"\nждёт подтверждения до {datetime.fromtimestamp(r['deadline']):%H:%M:%S} — «rbz confirm», " \
             "иначе автооткат"
    return s


def strip_table(a: list[str]) -> list[str]:
    """Необязательные «inet rubezh» перед именем цепочки."""
    return a[2:] if len(a) >= 2 and a[0] == "inet" else a


def cmd_file(path: str, check: bool, debug: bool, confirm: float, comment: str) -> None:
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except OSError as e:
        die(f"{path}: {e.strerror}")
    if check or debug:
        r = run({"op": "check", "text": text, "src": path, "debug": debug}, text)
        if debug:
            print(r["listing"])
        if check:
            print(f"{path}: синтаксис и семантика в порядке — правил {r['rules']}, "
                  f"предупреждений {len(r['warnings'])}")
            return
    r = run({"op": "apply", "text": text, "src": path, "confirm": confirm, "comment": comment}, text)
    print("применено:", applied(r))


def cmd_rule(verb: str, args: list[str]) -> None:
    if args[:1] != ["rule"]:
        die(f"{verb}: ожидалось «{verb} rule …»")
    a = strip_table(args[1:])
    if not a:
        die(f"{verb} rule: укажите цепочку")
    req = {"op": "edit", "verb": verb, "chain": a[0]}
    rest = a[1:]
    if verb == "delete":
        if len(rest) != 2 or rest[0] != "handle" or not rest[1].isdigit():
            die("delete rule: ожидалось «handle N»")
        req["handle"] = int(rest[1])
    else:
        if verb == "insert" and rest[:1] == ["position"]:
            if len(rest) < 2 or not rest[1].isdigit():
                die("position: ожидалось число (handle)")
            req["position"], rest = int(rest[1]), rest[2:]
        if not rest:
            die(f"{verb} rule: нет текста правила")
        req["rule"] = " ".join(rest)
    r = run(req, req.get("rule", ""))
    print(f"{r['message']} ({applied(r)})")


def cmd_history() -> None:
    r = run({"op": "history"})
    print(f"{'версия':>6}  {'время':<19}  {'автор':<10} {'статус':<12} источник")
    for v in r["versions"]:
        st = {"active": "действует", "pending": "ждёт подтв.", "old": "прежняя",
              "rolled_back": "откатена"}.get(v["status"], v["status"])
        print(f"{v['id']:>6}  {datetime.fromtimestamp(v['created']):%d.%m.%Y %H:%M:%S}  {v['author']:<10} "
              f"{st:<12} {v['source']}" + (f" — {v['comment']}" if v["comment"] else ""))


def cmd_audit() -> None:
    for e in run({"op": "audit"})["audit"]:
        print(f"{datetime.fromtimestamp(e['ts']):%d.%m.%Y %H:%M:%S}  {e['who']:<10} {e['action']:<40} {e['details']}")


def parse_dur(s: str) -> float:
    from .rubezhd import parse_duration
    try:
        return parse_duration(s)
    except Exception:
        die(f"срок «{s}»: ожидается вида 30s, 10m, 2h, 1d")


def cmd_prompts() -> None:
    ps = run({"op": "prompts"})["prompts"]
    if not ps:
        print("запросов нет")
    for p in ps:
        print(f"[{p['id']}] {datetime.fromtimestamp(p['created']):%H:%M:%S}  {p['title']}"
              + (f"  (попыток: {p['hits']})" if p["hits"] > 1 else ""))
    if ps:
        print("решение: rbz allow N [--always | --for 10m] | rbz deny N [--blacklist]")


def cmd_decide(action: str, args: list[str]) -> None:
    if not args or not args[0].isdigit():
        die(f"{action}: укажите номер запроса (rbz prompts)")
    dur = None
    rest = args[1:]
    bl = "--blacklist" in rest
    if bl:
        if action != "deny":
            die("--blacklist — только для rbz deny")
        rest = [x for x in rest if x != "--blacklist"]
    if rest[:1] == ["--always"]:
        dur = 0
    elif rest[:1] == ["--for"] and len(rest) > 1:
        dur = parse_dur(rest[1])
    elif rest:
        die(f"{action}: непонятно «{' '.join(rest)}»")
    r = run({"op": "decide", "id": int(args[0]), "action": action, "duration": dur, "blacklist": bl})
    till = f"до {datetime.fromtimestamp(r['expires']):%H:%M:%S}" if r["expires"] else "бессрочно"
    print(f"запрос {r['prompt']}: {'разрешено' if r['verdict'] == 'accept' else 'запрещено'} {till}"
          + (f"; {r['blacklisted']} — в чёрном списке" if r.get("blacklisted") else "")
          + (f" (видно: {r['where']})" if r.get("where") else ""))


def cmd_decisions() -> None:
    ds = run({"op": "decisions"})["decisions"]
    if not ds:
        print("решений нет")
    for d in ds:
        till = f"до {datetime.fromtimestamp(d['expires']):%d.%m %H:%M:%S}" if d["expires"] else "бессрочно"
        print(f"[{d['id']}] {'разрешено' if d['verdict'] == 'accept' else 'запрещено':<10} {till:<20} "
              f"{d['title']}  ({d['who']})")


def cmd_monitor() -> int:
    """Через службу — события из БД (служба — единственный читатель кольцевого буфера)."""
    import time
    if not api.available():
        from . import rubezhd
        return rubezhd.main(["monitor"])
    after = 0
    try:
        while True:
            for e in run({"op": "events", "after": after})["events"]:
                after = e["id"]
                ports = e["proto"] in ("tcp", "udp")
                src = f"{e['src']}:{e['sport']}" if ports else e["src"]
                dst = f"{e['dst']}:{e['dport']}" if ports else e["dst"]
                head = (f"{datetime.fromtimestamp(e['ts']):%H:%M:%S}  "
                        f"{(e['prefix'] or ('ЗАПРОС' if e['kind'] == 'ask' else '')):<12} "
                        f"{e['hook']:<7} {e['verdict']:<6} {e['proto']:<6} ")
                if e["hook"] == "connect":
                    print(head + f"{e['path'] or e['comm']} (pid {e['pid']}, uid {e['uid']}) → {dst}", flush=True)
                else:
                    print(head + f"{src} → {dst}  if={e['ifname']}", flush=True)
            time.sleep(0.5)
    except KeyboardInterrupt:
        return 0


def cmd_status() -> None:
    r = run({"op": "status"})
    print("служба:", "работает (сокет " + api.SOCK + ")" if api.available() else "не запущена (прямой режим)")
    print("версия правил:", r["version"] or "—", f"({r['status']})" if r["status"] else "")
    if r.get("deadline"):
        print(f"ждёт подтверждения до {datetime.fromtimestamp(r['deadline']):%H:%M:%S}")
    print("XDP:", ", ".join(r["xdp"]) or "—", "| TC:", ", ".join(r["tc"]) or "—",
          "| cgroup:", ", ".join(r.get("cgroup", [])) or "—")
    if r.get("prompts"):
        print(f"запросов, ждущих решения: {r['prompts']} (rbz prompts)")


def main(argv: list[str] | None = None) -> int:
    a = list(sys.argv[1:] if argv is None else argv)
    if not a or a[0] in ("-h", "--help", "help"):
        print(USAGE)
        return 0
    check = debug = False
    path, confirm, comment = None, 0.0, ""
    rest = []
    while a:
        o = a.pop(0)
        if o in ("-c", "--check"):
            check = True
        elif o in ("-d", "--debug"):
            debug = True
        elif o in ("-f", "--file"):
            path = a.pop(0) if a else die("-f: укажите файл")
        elif o == "--confirm":
            try:
                confirm = float(a.pop(0))
            except (IndexError, ValueError):
                die("--confirm: укажите число секунд")
        elif o == "--comment":
            comment = a.pop(0) if a else die("--comment: укажите текст")
        else:
            rest.append(o)
            if not path and o in ("add", "insert", "delete"):   # текст правила — как есть
                rest += a
                break
    try:
        if path:
            cmd_file(path, check, debug, confirm, comment)
            return 0
        if not rest:
            die("нет команды")
        cmd, args = rest[0], rest[1:]
        if cmd == "check":
            cmd_file(args[0] if args else die("check: укажите файл"), True, debug, 0, "")
        elif cmd == "list":
            handles = "-a" in args
            args = [x for x in args if x != "-a"]
            if args[:1] == ["ruleset"]:
                print(run({"op": "list", "handles": handles})["text"], end="")
            elif args[:1] == ["chain"] and strip_table(args[1:]):
                print(run({"op": "list", "chain": strip_table(args[1:])[0], "handles": handles})["text"], end="")
            else:
                die("list: ожидалось ruleset или chain ИМЯ")
        elif cmd in ("add", "insert", "delete"):
            cmd_rule(cmd, args)
        elif cmd == "flush" and args == ["ruleset"]:
            print("правила сняты:", applied(run({"op": "flush"})))
        elif cmd == "confirm":
            print(f"версия {run({'op': 'confirm'})['version']} подтверждена")
        elif cmd == "rollback":
            r = run({"op": "rollback", "version": int(args[0]) if args else None})
            if "rolled_back" in r:
                print(f"версия {r['rolled_back']} откатена, действует версия {r['version']}")
            else:
                print(f"возвращена версия {r['target']} → {applied(r)}")
        elif cmd == "history":
            cmd_history()
        elif cmd == "audit":
            cmd_audit()
        elif cmd == "status":
            cmd_status()
        elif cmd == "prompts":
            cmd_prompts()
        elif cmd in ("allow", "deny"):
            cmd_decide(cmd, args)
        elif cmd == "decisions":
            cmd_decisions()
        elif cmd == "forget":
            r = run({"op": "forget", "id": int(args[0]) if args and args[0].isdigit() else die("forget N")})
            print(f"решение {r['forgot']} отменено")
        elif cmd == "monitor":
            return cmd_monitor()
        elif cmd == "ct":
            from . import rubezhd
            return rubezhd.main(["ct"] + (args or ["list"]))
        else:
            die(f"неизвестная команда «{cmd}»\n{USAGE}")
    except (RuntimeError, OSError, ValueError) as e:
        die(str(e))
    return 0


if __name__ == "__main__":
    sys.exit(main())
