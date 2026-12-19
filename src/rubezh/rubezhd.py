"""rubezhd — служба межсетевого экрана «Рубеж».

`rubezhd run` — служба (этап 6): Unix-сокет для rbz, автооткат, выметание conntrack.
Остальные подкоманды — служебные (XDP, conntrack, чёрный список, счётчики).
"""
from __future__ import annotations

import argparse
import os
import re
import socket
import sys
from datetime import datetime

from . import ct, events, ir, libbpf, loader, netwatch, txn
from .maps import CFG_DROP_BAD, COUNTER_NAMES, boot_now_ns


def parse_duration(s: str) -> float:
    """10s, 5m, 2h, 1d, 1h30m → секунды."""
    parts = re.findall(r"(\d+(?:\.\d+)?)([smhd])", s)
    if not parts or "".join(a + b for a, b in parts) != s:
        raise argparse.ArgumentTypeError(f"срок «{s}»: ожидается вида 30s, 10m, 2h, 1d")
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    return sum(float(a) * mult[b] for a, b in parts)


def cmd_xdp(a) -> None:
    if a.action == "attach":
        mode = loader.attach_xdp(a.iface)
        print(f"xdp_ingress подключена к {a.iface}, режим: {mode}")
    else:
        loader.detach_xdp(a.iface)
        print(f"xdp_ingress снята с {a.iface}")


def cmd_tc(a) -> None:
    if a.action == "attach":
        loader.attach_tc(a.iface)
        print(f"tc_ingress/tc_egress подключены к {a.iface} (tcx)")
    else:
        loader.detach_tc(a.iface)
        print(f"tc_ingress/tc_egress сняты с {a.iface}")


def cmd_cgroup(a) -> None:
    if a.action == "attach":
        loader.attach_cgroup()
        print(f"cg_connect4/6, cg_sendmsg4/6 подключены к {loader.CGROUP_ROOT}")
    else:
        loader.detach_cgroup()
        print("программы cgroup сняты")


def cmd_ct(a) -> None:
    with loader.open_pinned() as m:
        t = m.need("ct_table")
        if a.action == "list":
            now = boot_now_ns()
            conns = [c for c in ct.entries(t) if a.all or not c.expired(now)]
            print(ct.fmt_table(conns, now))
        elif a.action == "gc":
            print("удалено истёкших записей:", ct.gc(t))
        else:
            print("удалено записей:", ct.flush(t))


def cmd_addrs(a) -> None:
    with loader.open_pinned() as m:
        la = m.need("local_addrs")
        if a.sync:
            print("адресов узла:", netwatch.sync_local_addrs(la))
        for addr, idx in netwatch.list_local_addrs(la):
            try:
                name = socket.if_indextoname(idx)
            except OSError:
                name = str(idx)
            print(f"  {addr:<40} {name}")


def demo_ruleset() -> ir.Ruleset:
    """Набор правил стенда (этап 4, до появления языка .rbz):
    wan → ноутбук: только ping (2/с) и HTTP 8080; lan → wan транзитом: только ICMP."""
    lan, wan = socket.if_nametoindex("rz-lan"), socket.if_nametoindex("rz-wan")
    V = ir.Verdict
    rs = ir.Ruleset()
    i = rs.chain("input", "input", "drop")
    i.add(ir.ct_state("established", "related"), V("accept"), text="ct state established,related accept")
    i.add(ir.ct_state("invalid"), V("drop"), text="ct state invalid drop")
    i.add(ir.port("tcp", "dport", 22), V("accept"), text="tcp dport 22 accept")
    i.add(ir.icmp_type("echo-request"), ir.Limit(2), V("accept"),
          text="icmp type echo-request limit rate 2/second accept")
    i.add(ir.port("tcp", "dport", 8080), V("accept"), text="tcp dport 8080 accept")
    i.add(ir.Log("IN-DROP"), V("drop"), text='log prefix "IN-DROP" drop')
    f = rs.chain("forward", "forward", "drop")
    f.add(ir.ct_state("established", "related"), V("accept"), text="ct state established,related accept")
    f.add(ir.iface("iif", lan), ir.iface("oif", wan), ir.proto("icmp"), V("accept"),
          text='iif "rz-lan" oif "rz-wan" ip protocol icmp accept')
    f.add(V("jump", "fwd_audit"), text="jump fwd_audit")
    rs.chain("fwd_audit").add(ir.Log("FWD-DROP"), ir.Counter(), text='log prefix "FWD-DROP" counter')
    rs.chain("output", "output", "accept")
    return rs


def cmd_rules(a) -> None:
    with loader.open_pinned() as m:
        if a.action == "demo":
            prog = txn.apply(m, demo_ruleset(), source="demo")
            print(f"применено: поколение {prog.gen}, инструкций {len(prog.insns)}")
        elif a.action == "flush":
            txn.flush(m)
            print("правила сняты")
        elif a.action == "dump":
            meta = txn.load_meta()
            if not meta:
                raise RuntimeError("правила не применялись")
            print(f"поколение {meta['gen']}, инструкций {meta['insns']}")
            for r in meta["rules"]:
                c = m.counter(64 + r["id"])
                print(f"  {r['chain']:<10} #{r['index']:<3} {c.packets:>8} пак. {c.bytes:>10} байт   {r['text']}")
        else:  # show
            meta = txn.load_meta()
            if not meta:
                raise RuntimeError("правила не применялись")
            hits = {(r["chain"], r["index"]): m.counter(64 + r["id"]).packets for r in meta["rules"]}
            print(f"table inet rubezh {{   # поколение {meta['gen']}, источник: {meta['source']}")
            for name, ch in meta["chains"].items():
                head = f"type filter hook {ch['hook']} priority 0; policy {ch['policy']};" if ch["hook"] else ""
                print(f"  chain {name} {{ {head}")
                for n, text in enumerate(ch["rules"]):
                    print(f"    {text:<60} # пакетов: {hits.get((name, n), 0)}")
                print("  }")
            print("}")


def cmd_monitor(a) -> None:
    import time
    with loader.open_pinned() as m:
        meta = txn.load_meta() or {"logs": {}}
        logs = {int(k): v for k, v in meta["logs"].items()}
        seen = [0]

        def on(raw):
            ev = events.decode(raw)
            print(events.fmt(ev, events.prefix_of(ev, logs) or f"#{ev.log_id}"), flush=True)
            seen[0] += 1
        rb = libbpf.RingBuffer(m.need("events"), on)
        end = time.monotonic() + a.timeout if a.timeout else None
        try:
            while (end is None or time.monotonic() < end) and (not a.count or seen[0] < a.count):
                rb.poll(200)
        except KeyboardInterrupt:
            pass
        finally:
            rb.close()


def log(msg: str) -> None:
    print(f"{datetime.now():%H:%M:%S} {msg}", flush=True)


def event_loop(mgr, stop, exporter=None) -> None:
    """Поток службы: кольцевой буфер events → БД, запросы ask, экспорт. Префиксы log — из active.json."""
    import os
    meta_path = os.path.join(txn.META_DIR, "active.json")
    cache = {"mtime": None, "logs": {}}

    def logs() -> dict:
        try:
            mt = os.stat(meta_path).st_mtime
        except OSError:
            return {}
        if mt != cache["mtime"]:
            meta = txn.load_meta() or {}
            cache.update(mtime=mt, logs={int(k): v for k, v in meta.get("logs", {}).items()})
        return cache["logs"]

    def on(raw):
        ev = events.decode(raw)
        try:
            dom = getattr(mgr, "domains", None)
            if ev.kind in ("domain", "domask") and dom is not None and not dom.on_event(ev):
                return                              # новое имя сайта: только классификация, не журнал
            prefix = events.prefix_of(ev, logs())
            path = mgr.prompts.on_event(ev, prefix)
            if exporter:
                exporter.event(ev, prefix, path or "")
            if ev.kind in ("ask", "domask"):
                log(f"ЗАПРОС: {events.fmt(ev)}")
        except Exception as e:
            log(f"ошибка обработки события: {e}")

    with loader.open_pinned() as m:
        rb = libbpf.RingBuffer(m.need("events"), on)
        try:
            while not stop.is_set():
                rb.poll(200)
        finally:
            rb.close()


def sd_notify(state: str) -> bool:
    """Уведомление systemd (Type=notify, WatchdogSec) без сторонних библиотек: датаграмма в $NOTIFY_SOCKET."""
    import os
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return False
    if addr[0] == "@":                  # абстрактное пространство имён
        addr = "\0" + addr[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC) as s:
            s.connect(addr)
            s.sendall(state.encode())
        return True
    except OSError:
        return False


def attach_missing(cfg: dict, warned: set) -> None:
    """Подключить программы к интерфейсам из настроек; отсутствующий интерфейс — повторить позже."""
    at = loader.attached()
    # связи с интерфейсами, которых больше нет (удалён veth/VPN), — убрать закрепления (карты не трогаем)
    for kind, prefixes in (("tc", ("tcxin_", "tcxout_")), ("xdp", ("xdp_",))):
        for i in at[kind]:
            if not os.path.exists(f"/sys/class/net/{i}"):
                for pfx in prefixes:
                    try:
                        os.unlink(loader._pin(pfx, i))
                    except FileNotFoundError:
                        pass
                log(f"интерфейс {i} исчез — связь {kind} убрана")
    at = loader.attached()
    ifs = cfg["interfaces"]
    for kind, names in (("tc", ifs["tc"]), ("xdp", ifs["xdp"])):
        for i in names:
            if i in at[kind]:
                continue
            if not os.path.exists(f"/sys/class/net/{i}"):
                if (kind, i) not in warned:
                    log(f"интерфейса {i} нет — {kind} подключится, когда он появится")
                    warned.add((kind, i))
                continue
            try:
                if kind == "tc":
                    loader.attach_tc(i)
                    log(f"tc подключены к {i}")
                else:
                    log(f"xdp подключена к {i}, режим {loader.attach_xdp(i)}")
                warned.discard((kind, i))
            except Exception as e:
                if (kind, i, "err") not in warned:
                    log(f"не удалось подключить {kind} к {i}: {e}")
                    warned.add((kind, i, "err"))
    if ifs["cgroup"] and not at["cgroup"]:
        loader.attach_cgroup()
        log(f"программы cgroup подключены к {loader.CGROUP_ROOT} (правила app …)")


def apply_saved_xdp(cfg: dict, st) -> None:
    """Этап 15: выбор интерфейсов для XDP из интерфейса (settings: xdp.ifaces) важнее файла настроек;
    закреплённые с прошлого запуска связи XDP на снятых интерфейсах убираются."""
    import json
    saved = st.get_setting("xdp.ifaces", "")
    if not saved:
        return
    try:
        names = [str(x) for x in json.loads(saved)]
    except (ValueError, TypeError):
        log("xdp.ifaces в БД повреждён — используются интерфейсы из файла настроек")
        return
    cfg["interfaces"]["xdp"][:] = names
    for i in loader.attached()["xdp"]:
        if i not in names:
            try:
                loader.detach_xdp(i)
                log(f"xdp снята с {i} (выключена в настройках приложения)")
            except Exception as e:                  # noqa: BLE001
                log(f"не удалось снять xdp с {i}: {e}")


def mark_self(api_port: int) -> None:
    """«Рубеж» не блокирует сам себя (0.19.1): PID службы и порт веб-API → карта rz_self фильтра программ."""
    try:
        with loader.open_pinned() as m:
            if m.set_self(os.getpid(), api_port):
                log(f"фильтр программ: служба (PID {os.getpid()}) и её API на петле (порт {api_port}) не блокируются")
    except Exception as e:                   # noqa: BLE001 — фильтр не загружен: исключать нечего
        log(f"фильтр программ: исключение для службы не записано ({e})")


def apply_saved_cgroup(cfg: dict, st) -> None:
    """Этап 17: фильтр программ включается/выключается из интерфейса (settings: cgroup.enabled); выбор
    важнее файла настроек. Выключен — закреплённые с прошлого запуска связи cgroup снимаются."""
    saved = st.get_setting("cgroup.enabled", "")
    if saved not in ("0", "1"):
        return
    cfg["interfaces"]["cgroup"] = saved == "1"
    if saved == "0" and loader.attached()["cgroup"]:
        try:
            loader.detach_cgroup()
            log("фильтр программ (cgroup) снят — выключен в настройках приложения")
        except Exception as e:                      # noqa: BLE001
            log(f"не удалось снять cgroup: {e}")


def trust_task(trust, mgr, stop) -> None:
    """Фон: проверка происхождения программ и решения доверия; после обновления пакетов — перепроверка
    и перекомпиляция правил «app path» (у обновлённых файлов новые inode)."""
    import re
    try:
        r = trust.reconcile()
        log(f"доверие программам: из пакетов разрешено {r['allow']}, изменённых запрещено {r['deny']}; "
            f"незнакомые — по режиму работы")
    except Exception as e:                          # noqa: BLE001
        log(f"доверие программам: ошибка проверки: {e}")
    n = 0
    while not stop.wait(5.0):                       # проверка dpkg/status — один stat
        n += 1
        try:
            changed = trust.dpkg_changed()
            if changed or n % 120 == 0:             # пакеты обновились — или раз в 10 минут
                r = trust.reconcile()
                if changed:
                    log(f"пакеты обновлены: программы перепроверены (разрешено {r['allow']}, "
                        f"запрещено {r['deny']})")
                    cur = mgr.store.active()
                    if cur and re.search(r"\bapp\s+path\b", cur["text"]):
                        rc = mgr.recompile("обновление пакетов")
                        if rc:
                            log(f"правила app path перекомпилированы: версия {rc['version']}, поколение {rc['gen']}")
        except Exception as e:                      # noqa: BLE001
            log(f"доверие программам: {e}")


def domains_task(dom, stop) -> None:
    """Фон: фильтр сайтов — списки с диска, сверка карты dom_dec, обновление списков раз в сутки."""
    try:
        r = dom.restore()
        if "error" in r:
            log(f"фильтр сайтов: {r['error']}")
        else:
            log(f"фильтр сайтов: {'включён' if dom.enabled() else 'выключен'}; в списках опасных сайтов "
                f"{r['listed']} имён, других решений {r['other']}")
    except Exception as e:                          # noqa: BLE001
        log(f"фильтр сайтов: ошибка запуска: {e}")
    n = 0
    while not stop.wait(60.0):
        n += 1
        try:
            dom.tick()
            if n % 60 == 0:
                dom.prune()
        except Exception as e:                      # noqa: BLE001
            log(f"фильтр сайтов: {e}")


def initial_rules(mgr, path: str) -> dict | None:
    """Первый запуск (в БД нет версий): применить начальный набор правил из файла."""
    if not path or not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        text = f.read()
    return mgr.apply_text(text, path, "rubezhd", comment="начальный набор правил")


def cmd_run(a) -> None:
    """Служба: настройки → интерфейсы → последняя подтверждённая версия → сокет → периодические задачи."""
    import signal
    import threading
    from . import api, config, export, manager, store
    from .maps import with_mode

    cfg = config.from_args(a)
    svc = cfg["service"]
    st = store.Store(svc["db"])
    apply_saved_xdp(cfg, st)
    apply_saved_cgroup(cfg, st)
    warned: set = set()
    upgraded = True
    try:
        up = loader.upgrade_programs()             # после обновления пакета — новые программы на старых связях
        if up:
            log("программы eBPF обновлены без снятия фильтра: " + ", ".join(up))
    except Exception as e:                          # noqa: BLE001 — служба работает и со старыми программами
        upgraded = False
        log(f"не удалось обновить программы eBPF ({e}); работают прежние — нужен «rubezhd down» и перезапуск")
    attach_missing(cfg, warned)
    if upgraded:
        loader.write_stamp()                        # новые связи созданы из текущих объектов
    ifs = cfg["interfaces"]
    if not ifs["tc"] and not ifs["xdp"] and not ifs["cgroup"]:
        raise RuntimeError("нечего подключать: укажите --tc, --xdp и/или --cgroup (или [interfaces] в настройках)")
    if not any(loader.attached().values()):     # нужны закреплённые карты для правил
        raise RuntimeError("ни один интерфейс из настроек не найден в системе")

    exporter = export.Exporter.from_config(cfg["export"])
    if exporter:
        # включается из интерфейса (Настройки → Экспорт в SIEM); по умолчанию выключен — не копит файлы на диске
        exporter.enabled = st.get_setting("export.enabled", "0") == "1"
        st.audit_listeners.append(exporter.audit)
        log("экспорт: " + "; ".join(exporter.status()["sinks"])
            + ("" if exporter.enabled else " — выключен (включается в настройках приложения)"))
    mgr = manager.Manager(st)
    r = mgr.restore()
    if r is None:
        r0 = initial_rules(mgr, svc["rules"])
        if r0:
            log(f"первый запуск: применён начальный набор {svc['rules']} (версия {r0['version']})")
        else:
            log("в БД нет версий правил — ядро без правил (всё разрешено)")
    elif "rolled_back" in r:
        log(f"неподтверждённая версия {r['rolled_back']} откатена, действует версия {r['version']}")
    else:
        log(f"восстановлена версия {r['version']} (поколение {r['gen']})")
    if mgr.missing_ifaces:
        log(f"в правилах есть интерфейсы, которых пока нет: {', '.join(sorted(mgr.missing_ifaces))} — "
            f"условия с ними не срабатывают до их появления")
    if svc["mode"]:
        with loader.open_pinned() as m:
            c = m.get_config()
            c.flags = with_mode(c.flags, svc["mode"])
            m.set_config(c)
        log(f"режим работы: {svc['mode']}")
    n_dec = mgr.verdicts.restore()
    if n_dec:
        log(f"восстановлено решений (адреса, порты, программы по запросам): {n_dec}")
    rm = mgr.reapply_managed("rubezhd")       # блок решений в действующей версии правил
    if rm and rm.get("version"):
        log(f"блок решений: версия правил {rm['version']}")
    from . import apptrust
    trust = apptrust.AppTrust(st, loader.open_pinned, cgroup_on=lambda: bool(loader.attached()["cgroup"]))
    trust.verdicts = mgr.verdicts            # этап 20: единые решения
    mgr.prompts.auto = trust.on_ask
    mgr.prompts.path_of = trust.path_of
    n_tr = trust.restore()
    if n_tr:
        log(f"восстановлено решений доверия программам: {n_tr}")
    from . import domains
    dom = domains.DomainFilter(st, loader.open_pinned)
    dom.verdicts = mgr.verdicts
    mgr.domains = dom
    mgr.prompts.domain_title = dom.title_of
    srv = api.Server(mgr, svc["sock"])
    srv.start()
    from . import auth, panel, web
    pnl = panel.Panel(mgr)
    pnl.exporter = exporter
    pnl.trust = trust
    pnl.domains = dom
    pnl.tc_ifaces, pnl.xdp_ifaces = ifs["tc"], ifs["xdp"]      # общий список с attach_missing
    websrv = None
    w = cfg["web"]
    if w["listen"]:
        athz = auth.Auth(st)
        if not athz.users():
            log("ВНИМАНИЕ: нет пользователей веб-интерфейса — создайте: rubezhd useradd ЛОГИН --role admin")
        addr = web.parse_addr(w["listen"])
        websrv = web.WebServer(web.App(mgr, athz, pnl), addr, web.tls_context(w["tls_dir"]))
        websrv.start()
        log(f"веб-интерфейс: https://{addr[0]}:{addr[1]}/")
        if web.publish_cert(w["tls_dir"]):
            log(f"сертификат для приложения rubezh-gui: {web.PUBLIC_CERT}")
    api_port = web.parse_addr(w["listen"])[1] if w["listen"] else 0
    mark_self(api_port)                      # 0.19.1: запрет программ не действует на саму службу и её API
    stop = threading.Event()
    threading.Thread(target=event_loop, args=(mgr, stop, exporter), name="events", daemon=True).start()
    threading.Thread(target=trust_task, args=(trust, mgr, stop), name="trust", daemon=True).start()
    threading.Thread(target=domains_task, args=(dom, stop), name="domains", daemon=True).start()
    log(f"служба запущена, сокет {svc['sock']}")
    sd_notify("READY=1\nSTATUS=фильтр работает")

    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    n = 0
    while not stop.wait(1.0):
        n += 1
        sd_notify("WATCHDOG=1")
        try:
            r = mgr.tick()
            if r:
                log(f"АВТООТКАТ: версия {r['rolled_back']} не подтверждена → версия {r['version']}")
            if n % 2 == 0:
                mgr.prompts.expire()            # этап 20: нет решения за 120 с — действие по истечении
            if n % 10 == 0:
                mgr.verdicts.expire()
            if n % int(panel.SERIES_STEP) == 0:
                pnl.sample()
                trust.poll()
                dom.poll()
            if n % 5 == 0:
                attach_missing(cfg, warned)
                rl = mgr.reload_if_ifaces_appeared()
                if rl:
                    log(f"интерфейсы появились ({', '.join(rl['appeared'])}): версия {rl['version']} "
                        f"перекомпилирована, поколение {rl['gen']}")
                with loader.open_pinned() as m:
                    netwatch.sync_local_addrs(m.need("local_addrs"))
                    m.set_self(os.getpid(), api_port)      # фильтр программ могли включить из интерфейса
                    if n % 10 == 0:
                        ct.gc(m.need("ct_table"))
        except Exception as e:      # служба не должна падать из-за одной ошибки
            log(f"ошибка периодической задачи: {e}")
    sd_notify("STOPPING=1")
    srv.stop()
    if websrv:
        websrv.stop()
    if exporter:
        exporter.close()
    st.close()
    log("служба остановлена; программы и правила остаются в ядре")


def cmd_down(a) -> None:
    gone = loader.detach_all()
    print("фильтр снят: " + (", ".join(gone) if gone else "программ не было"))


def _read_password() -> str:
    import getpass
    if sys.stdin.isatty():
        p1 = getpass.getpass("Пароль: ")
        if getpass.getpass("Ещё раз: ") != p1:
            raise RuntimeError("пароли не совпадают")
        return p1
    return sys.stdin.readline().rstrip("\r\n")


def _auth(db: str):
    from . import auth, store
    return auth.Auth(store.Store(db))


def cmd_useradd(a) -> None:
    r = _auth(a.db).useradd(a.login, _read_password(), a.role, who="rubezhd useradd")
    print(f"пользователь {r['login']} создан, роль {r['role']}")


def cmd_passwd(a) -> None:
    _auth(a.db).passwd(a.login, _read_password(), who="rubezhd passwd")
    print(f"пароль {a.login} изменён (работающая служба: войти заново)")


def cmd_userdel(a) -> None:
    _auth(a.db).userdel(a.login, who="rubezhd userdel")
    print(f"пользователь {a.login} удалён")


def cmd_users(a) -> None:
    import time
    for u in _auth(a.db).users():
        lock = f"  заблокирован ещё {int(u['locked_until'] - time.time())} с" if u["locked_until"] else ""
        print(f"{u['login']:<20} {u['role']:<9}{lock}")


def cmd_mode(a) -> None:
    from .maps import mode_of, with_mode
    with loader.open_pinned() as m:
        c = m.get_config()
        if a.mode:
            c.flags = with_mode(c.flags, a.mode)
            m.set_config(c)
        print({"interactive": "интерактивный (ask спрашивает)", "learning": "обучение (ask пропускает и пишет в журнал)",
               "strict": "строгий (ask отбрасывает без запроса)"}[mode_of(c.flags)])


def drop_bad_text(on: bool) -> str:
    return "отбрасываются" if on else "пропускаются"


def cmd_stats(a) -> None:
    with loader.open_pinned() as m:
        at = loader.attached()
        print("XDP:", ", ".join(at["xdp"]) or "—", "| TC:", ", ".join(at["tc"]) or "—",
              "| cgroup:", ", ".join(at["cgroup"]) or "—")
        c = m.get_config()
        syn = f"{c.syn_rate}/с, запас {c.syn_burst}" if c.syn_rate else "выключен"
        print(f"Битые пакеты: {drop_bad_text(bool(c.flags & CFG_DROP_BAD))}; SYN-лимит: {syn}")
        for cid, name in COUNTER_NAMES:
            v = m.counter(cid)
            print(f"  {name:<34} {v.packets:>12} пак. {v.bytes:>14} байт")


def cmd_blacklist(a) -> None:
    with loader.open_pinned() as m:
        if a.action == "add":
            m.blacklist_add(a.net, a.ttl or 0)
            print("добавлено:", a.net)
        elif a.action == "del":
            m.blacklist_del(a.net)
            print("удалено:", a.net)
        else:
            print(f"{'адрес/подсеть':<44} {'действует до':<22} срабатываний")
            for e in m.blacklist_list():
                till = "бессрочно"
                if e.expires:
                    till = e.expires.strftime("%d.%m %H:%M:%S")
                    if e.expires < datetime.now():
                        till += " (истёк)"
                print(f"{str(e.prefix):<44} {till:<22} {e.hits}")


def cmd_synlimit(a) -> None:
    with loader.open_pinned() as m:
        c = m.get_config()
        c.syn_rate = a.rate
        c.syn_burst = a.rate if a.burst is None else a.burst
        m.set_config(c)
        print(f"SYN-лимит: {c.syn_rate}/с, запас {c.syn_burst}")


def cmd_dropbad(a) -> None:
    with loader.open_pinned() as m:
        c = m.get_config()
        c.flags = c.flags | CFG_DROP_BAD if a.state == "on" else c.flags & ~CFG_DROP_BAD
        m.set_config(c)
        print("битые пакеты:", drop_bad_text(a.state == "on"))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="rubezhd", description="Служба межсетевого экрана «Рубеж»")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="команда")

    x = sub.add_parser("xdp", help="подключить/снять xdp_ingress")
    x.add_argument("action", choices=["attach", "detach"])
    x.add_argument("-i", dest="iface", required=True, help="интерфейс")
    x.set_defaults(func=cmd_xdp)

    t = sub.add_parser("tc", help="подключить/снять tc_ingress и tc_egress")
    t.add_argument("action", choices=["attach", "detach"])
    t.add_argument("-i", dest="iface", required=True, help="интерфейс")
    t.set_defaults(func=cmd_tc)

    cg = sub.add_parser("cgroup", help="подключить/снять программы cgroup (правила app …)")
    cg.add_argument("action", choices=["attach", "detach"])
    cg.set_defaults(func=cmd_cgroup)

    c = sub.add_parser("ct", help="таблица соединений")
    c.add_argument("action", choices=["list", "gc", "flush"])
    c.add_argument("--all", action="store_true", help="показывать и истёкшие")
    c.set_defaults(func=cmd_ct)

    ad = sub.add_parser("addrs", help="адреса узла (карта local_addrs)")
    ad.add_argument("--sync", action="store_true", help="перечитать из ядра")
    ad.set_defaults(func=cmd_addrs)

    rn = sub.add_parser("run", help="запустить службу")
    rn.add_argument("--config", help="файл настроек (например /etc/rubezh/rubezhd.toml)")
    rn.add_argument("--tc", help="интерфейсы для tc через запятую")
    rn.add_argument("--xdp", help="интерфейсы для XDP через запятую")
    rn.add_argument("--cgroup", action="store_true", help="подключить программы cgroup (правила app …)")
    rn.add_argument("--db", help="БД (по умолчанию /var/lib/rubezh/rubezh.db)")
    rn.add_argument("--sock", help="сокет для rbz (по умолчанию /run/rubezh.sock)")
    rn.add_argument("--web", metavar="АДРЕС:ПОРТ", help="веб-интерфейс HTTPS, например 127.0.0.1:8443")
    rn.add_argument("--tls-dir", help="сертификат веб-интерфейса (по умолчанию /var/lib/rubezh/tls)")
    rn.set_defaults(func=cmd_run)

    dn = sub.add_parser("down", help="снять все программы из ядра (фильтр выключается полностью)")
    dn.set_defaults(func=cmd_down)

    ua = sub.add_parser("useradd", help="пользователь веб-интерфейса (пароль — со стандартного ввода)")
    ua.add_argument("login")
    ua.add_argument("--role", choices=["admin", "operator", "viewer"], default="viewer")
    ua.add_argument("--db", default="/var/lib/rubezh/rubezh.db")
    ua.set_defaults(func=cmd_useradd)
    up = sub.add_parser("passwd", help="сменить пароль пользователя (со стандартного ввода)")
    up.add_argument("login")
    up.add_argument("--db", default="/var/lib/rubezh/rubezh.db")
    up.set_defaults(func=cmd_passwd)
    ud = sub.add_parser("userdel", help="удалить пользователя")
    ud.add_argument("login")
    ud.add_argument("--db", default="/var/lib/rubezh/rubezh.db")
    ud.set_defaults(func=cmd_userdel)
    ul = sub.add_parser("users", help="список пользователей")
    ul.add_argument("--db", default="/var/lib/rubezh/rubezh.db")
    ul.set_defaults(func=cmd_users)

    md = sub.add_parser("mode", help="режим работы: interactive / learning / strict (без аргумента — показать)")
    md.add_argument("mode", nargs="?", choices=["interactive", "learning", "strict"])
    md.set_defaults(func=cmd_mode)

    r = sub.add_parser("rules", help="правила (этап 4: демонстрационный набор)")
    r.add_argument("action", choices=["show", "dump", "demo", "flush"])
    r.set_defaults(func=cmd_rules)

    mo = sub.add_parser("monitor", help="события правил с log")
    mo.add_argument("--count", type=int, default=0, help="остановиться после N событий")
    mo.add_argument("--timeout", type=float, default=0, help="остановиться через N секунд")
    mo.set_defaults(func=cmd_monitor)

    s = sub.add_parser("stats", help="счётчики, настройки, интерфейсы")
    s.set_defaults(func=cmd_stats)

    b = sub.add_parser("blacklist", help="чёрный список источников")
    bs = b.add_subparsers(dest="action", required=True, metavar="действие")
    ba = bs.add_parser("add", help="добавить адрес/подсеть")
    ba.add_argument("net")
    ba.add_argument("ttl", nargs="?", type=parse_duration, help="срок: 30s, 10m, 2h, 1d")
    bd = bs.add_parser("del", help="удалить")
    bd.add_argument("net")
    bs.add_parser("list", help="показать")
    b.set_defaults(func=cmd_blacklist)

    y = sub.add_parser("synlimit", help="ограничение SYN на источник (0 — выкл.)")
    y.add_argument("rate", type=int)
    y.add_argument("burst", type=int, nargs="?")
    y.set_defaults(func=cmd_synlimit)

    d = sub.add_parser("dropbad", help="отбрасывать битые пакеты")
    d.add_argument("state", choices=["on", "off"])
    d.set_defaults(func=cmd_dropbad)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    try:
        a.func(a)
    except (RuntimeError, OSError, ValueError) as e:
        print("ошибка:", e, file=sys.stderr)
        return 1
    except Exception as e:
        from .auth import AuthError
        if isinstance(e, AuthError):
            print("ошибка:", e.msg, file=sys.stderr)
            return 1
        raise
    return 0


if __name__ == "__main__":
    sys.exit(main())
