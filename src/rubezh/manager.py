"""Управление набором правил (раздел 5.3 и 7 архитектуры): применение текста .rbz,
правка отдельных правил, история версий, подтверждение и откат.

Используется службой rubezhd (через Unix-сокет) и клиентом rbz в прямом режиме.
Каждый метод возвращает словарь, пригодный для JSON; ошибки — исключение RbzError / OpError.
"""
from __future__ import annotations

import ipaddress
import threading
import time
from typing import Callable

from . import codegen, ir, loader, txn
from .lang import RbzError
from .lang.compiler import APP_CHAIN, Compiled, compile_text, default_ifindex
from .lang.optimizer import analyze
from .lang.parser import Parser
from .lang.printer import fmt_chain, fmt_table
from .prompts import Prompts
from .store import Store
from .verdicts import Verdicts

EMPTY = "table inet rubezh {\n}\n"


IF_MISSING = 0xFFFFFFFF      # номер «нет такого интерфейса»: ifindex ядра никогда не бывает таким


APP_DEFAULT_TEXT = "app unknown ask  # неявно: незнакомые программы — по режиму работы"


def add_app_default(c: Compiled) -> None:
    """Этап 17: в конец служебной цепочки @app (хук connect) — неявное «app unknown ask». Программы с решением
    «разрешить» (из пакетов, по запросу, по исключению) «знакомы» и проходят по политике accept; остальные —
    по режиму работы: обучение — пропуск и запись, интерактивный — запрос, строгий — запрет. Действует, только
    когда включён фильтр программ (cgroup): без него цепочка @app не исполняется. Пустой набор правил (flush,
    откат «правил не было») остаётся пустым: правил нет — пропускается всё."""
    if not c.ruleset.chains:
        return
    ch = c.ruleset.chains.get(APP_CHAIN)
    if ch is None:
        ch = c.ruleset.chains[APP_CHAIN] = ir.Chain(APP_CHAIN, "connect", "accept")
    ch.rules.append(ir.Rule([ir.Cmp("appknown", "==", 0), ir.Verdict("ask")], text=APP_DEFAULT_TEXT))


MANAGED_SRC = "решения"


def merge_managed(c: Compiled, m: Compiled) -> None:
    """Этап 20: правила управляемого блока (решения) — в начало цепочек с тем же хуком (запрет по решению важнее
    разрешающих правил пользователя); нет такой цепочки — добавляется. Наборы — с префиксом rzd_. Handle правил
    блока — отрицательные (счётчики срабатываний видны, с handle пользователя не пересекаются)."""
    for name in c.ruleset.sets:
        if name.startswith("rzd_"):
            raise RbzError(f"имя набора @{name} зарезервировано для решений (префикс rzd_)")
    for name, ch in m.table.chains.items():
        for r in ch.rules:
            r.handle = -abs(r.handle)
    c.ruleset.sets.update(m.ruleset.sets)
    by_hook = {ch.hook: ch for ch in c.ruleset.chains.values() if ch.hook}
    for name, ch in m.ruleset.chains.items():
        for r in ch.rules:
            if r.handle is not None:
                r.handle = -abs(r.handle)
        if not ch.hook:
            continue
        dst = by_hook.get(ch.hook)
        if dst is None:
            c.ruleset.chains[name if name not in c.ruleset.chains else f"rzd_{name}"] = ch
        else:
            dst.rules[0:0] = ch.rules


def _iface_exists(resolve: Callable[[str], int], name: str) -> bool:
    try:
        resolve(name)
        return True
    except KeyError:
        return False


class OpError(Exception):
    """Ошибка операции (не синтаксиса): нет службы, нет версии и т. п."""


class Manager:
    def __init__(self, store: Store, open_maps: Callable = loader.open_pinned,
                 meta_dir: str | None = txn.META_DIR, ifindex: Callable[[str], int] = default_ifindex):
        self.store, self.open_maps, self.meta_dir, self.ifindex = store, open_maps, meta_dir, ifindex
        self.lock = threading.RLock()
        self.prompts = Prompts(store, open_maps)
        self.verdicts = Verdicts(store, open_maps)
        self.verdicts.on_change = self.reapply_managed
        self.prompts.verdicts = self.verdicts
        self.missing_ifaces: set[str] = set()   # интерфейсы из действующих правил, которых пока нет
        self.managed_error = ""                 # последняя ошибка сборки блока решений (показывается в «Правилах»)

    # ---------- чёрный список адресов (этап 12, 19, 20) ----------
    # Карта ядра — действующий список; строки verdicts (вид address) — кто, когда, откуда и почему. Записи карты
    # без строки внесены правилами раннего отсева (цепочка early) или командой rubezhd blacklist.
    ORIGIN_OF = {"вручную": "manual", "разрыв соединения": "kill"}

    def blacklist_add(self, net, ttl: float, reason: str, who: str, source: str = "вручную",
                      prompt: int | None = None) -> dict:
        if ttl < 0:
            raise ValueError("срок не может быть отрицательным")
        origin = self.ORIGIN_OF.get(source, "prompt" if prompt else "manual")
        v = self.verdicts.put("address", str(net), "deny", who, origin=origin, prompt=prompt, ttl=ttl,
                              reason=reason, info={"source": source})
        return {"net": v["object"], "source": source, "id": v["id"]}

    def blacklist_del(self, net, who: str) -> dict:
        n = str(ipaddress.ip_network(str(net), strict=False))
        v = self.verdicts.find("address", n)
        if v is not None:
            self.verdicts.remove(v["id"], who, "чёрный список: удалён")
            return {"net": n}
        try:
            with self.open_maps() as m:
                m.blacklist_del(n)
        except OSError:
            raise OpError(f"{n} нет в чёрном списке") from None
        self.store.audit(who, "чёрный список: удалён", n)
        return {"net": n}

    def blacklist_items(self) -> list[dict]:
        meta = {r["net"]: dict(r) for r in self.store.db.execute("SELECT * FROM blacklist")}
        with self.open_maps() as m:
            items = m.blacklist_list()
        out = []
        for e in items:
            net = str(e.prefix)
            d = meta.get(net) or {}
            out.append({"net": net, "expires": e.expires.timestamp() if e.expires else None, "hits": e.hits,
                        "who": d.get("who", ""), "created": d.get("created"), "id": d.get("id"),
                        "source": d.get("source") or ("правила / командная строка" if not d else ""),
                        "reason": d.get("reason", "")})
        return out

    def blacklist_restore(self) -> int:
        """Старт службы: решения → карты ядра (после перезагрузки карты пусты); истёкшие — удалить."""
        return self.verdicts.restore()

    # ---------- блок решений (этап 20) ----------
    def managed_compiled(self, lenient: bool = True) -> Compiled | None:
        text = self.verdicts.managed_text()
        if not text:
            return None
        return compile_text(text, MANAGED_SRC, self._lenient if lenient else self.ifindex)

    def managed_info(self) -> dict:
        """«Правила → Решения»: текст блока (только чтение), решения в нём, ошибка сборки (если была)."""
        text = self.verdicts.managed_text()
        items = [{k: v[k] for k in ("id", "kind", "scope", "label", "origin_text", "who", "created", "expires")}
                 for v in self.verdicts.list(action="deny")]
        err = self.managed_error
        if text and not err:
            try:
                self.managed_compiled()
            except RbzError as e:
                err = str(e)
        return {"text": text, "verdicts": items, "error": err}

    def reapply_managed(self, who: str = "rubezhd") -> dict | None:
        """Решения изменились → новая версия правил с тем же текстом пользователя и новым блоком решений
        (без подтверждения; при ожидающей подтверждения версии — та же версия перекомпилируется)."""
        with self.lock:
            row = self.store.current()
            if row is None:
                return None
            text = self.verdicts.managed_text()
            if row.get("managed", "") == text and not self.managed_error:
                return None
            try:
                c = self.compile(row["text"], f"версия {row['id']}", row["handles"], lenient=True)
            except RbzError as e:
                self.managed_error = str(e)
                self.store.audit(who, "ОШИБКА: блок решений не собран", str(e)[:300])
                return {"error": str(e)}
            if row["status"] == "pending":
                prog = self._to_kernel(c, f"решения: версия {row['id']}", row["id"])
                with self.store.lock:
                    self.store.db.execute("UPDATE ruleset_versions SET managed = ? WHERE id = ?", (text, row["id"]))
                return {"version": row["id"], "gen": prog.gen}
            n = sum(1 for ln in text.splitlines() if "решение №" in ln or "@rzd_" in ln)
            return self._push(c, MANAGED_SRC, who, comment=f"блок решений: правил {n}",
                              next_handle=row["next_handle"])

    # ---------- компиляция ----------
    def _lenient(self, name: str) -> int:
        """Разрешение интерфейса при восстановлении: отсутствующий (ещё не создан при загрузке — VPN, veth,
        USB-адаптер) не ошибка — условие получает номер, которого нет ни у одного интерфейса, а версия
        перекомпилируется, когда интерфейс появится (reload_if_ifaces_appeared)."""
        try:
            return self.ifindex(name)
        except KeyError:
            self.missing_ifaces.add(name)
            return IF_MISSING

    def compile(self, text: str, src: str, handles: dict | None = None, lenient: bool = False) -> Compiled:
        """lenient — для восстановления сохранённых версий; при применении нового текста отсутствующий
        интерфейс — ошибка (как в nft: ловит опечатки)."""
        c = compile_text(text, src, self._lenient if lenient else self.ifindex)
        if handles:
            for name, ch in c.table.chains.items():
                hs = handles.get(name, [])
                for r, h in zip(ch.rules, hs):
                    r.handle = h
                if name in c.ruleset.chains:
                    for r, h in zip(c.ruleset.chains[name].rules, hs):
                        r.handle = h
        c.managed = ""
        try:
            m = self.managed_compiled(lenient=True)
            self.managed_error = ""
        except RbzError as e:            # блок решений не собрался — правила пользователя важнее; ошибка видна
            m, self.managed_error = None, str(e)
        if m is not None:
            merge_managed(c, m)
            c.managed = m.source
        add_app_default(c)
        return c

    @staticmethod
    def warnings(c: Compiled, by_handle: bool = False) -> list[str]:
        """Ошибки в правилах пользователя (строками, для rbz и проверки). Перекрытие решением из блока «Рубежа»
        сюда не входит — это не ошибка, а следствие решения (см. analysis)."""
        out = []
        for w in analyze(c.ruleset):
            if w.by_handle is not None and w.by_handle < 0:
                continue
            where = f"цепочка {w.chain}, handle {w.handle}" if by_handle or not w.line else f"строка {w.line}"
            out.append(f"{where}: {w.text}")
        return out

    def analysis(self, c: Compiled) -> list[dict]:
        """Анализатор для интерфейса (0.19.1): уровень, понятный текст, что можно сделать.
        error — правило никогда не сработает из-за других правил пользователя;
        info — правило сейчас перекрыто решением (чёрный список, запрет порта или программы): пройдёт само,
        когда решение снимут или истечёт его срок."""
        out = []
        for w in analyze(c.ruleset):
            ch = c.ruleset.chains.get(w.chain)
            rule = ch.rules[w.index] if ch and w.index < len(ch.rules) else None
            rtext = rule.text if rule else ""
            item = {"chain": w.chain, "handle": w.handle, "line": w.line, "rule": rtext}
            if w.by_handle is None or w.by_handle >= 0:
                head = "противоречит другому правилу" if w.kind == "contradiction" else "никогда не сработает"
                out.append({**item, "level": "error", "title": f"Правило «{rtext}» {head}",
                            "text": w.text[0].upper() + w.text[1:], "actions": []})
                continue
            vs = self._decisions_for(rtext)
            if vs:
                v = vs[0]
                more = f" (и ещё решений: {len(vs) - 1})" if len(vs) > 1 else ""
                text = f"{self._decision_phrase(v)}{more}, поэтому правило «{rtext}» сейчас не срабатывает."
                actions = [{"action": "verdict_del", "id": v["id"], "label": "Снять запрет"},
                           {"action": "open", "section": "blacklist", "label": "Открыть в чёрном списке"}]
            else:
                text = f"Правило «{rtext}» сейчас перекрыто решением «Рубежа» ({w.by_text})."
                actions = [{"action": "open", "section": "blacklist", "label": "Открыть в чёрном списке"}]
            out.append({**item, "level": "info", "title": "Перекрыто решением из чёрного списка", "text": text,
                        "actions": actions})
        return out

    def _decisions_for(self, rtext: str) -> list[dict]:
        """Решения «запретить», которые касаются адресов/программы из текста правила."""
        import re
        nets = []
        for tok in re.findall(r"[0-9a-fA-F:.]+(?:/\d+)?", rtext):
            try:
                nets.append(ipaddress.ip_network(tok, strict=False))
            except ValueError:
                pass
        paths = re.findall(r'app path "([^"]+)"', rtext)
        res = []
        for v in self.verdicts.list(action="deny"):
            try:
                if v["kind"] == "address":
                    n = ipaddress.ip_network(v["object"], strict=False)
                    hit = any(n.version == x.version and n.overlaps(x) for x in nets)
                elif v["kind"] == "port":
                    src = ipaddress.ip_address(v["object"].split("|")[0])
                    hit = any(src.version == x.version and src in x for x in nets)
                elif v["kind"] == "app":
                    hit = v["scope"] == "path" and v["object"] in paths
                else:
                    hit = False
            except ValueError:
                hit = False
            if hit:
                res.append(v)
        return res

    @staticmethod
    def _decision_phrase(v: dict) -> str:
        until = ("бессрочно" if not v["expires"]
                 else "до " + time.strftime("%d.%m %H:%M", time.localtime(v["expires"])))
        why = v["origin_text"]
        if v["kind"] == "address":
            net = v["object"][:-3] if v["object"].endswith(("/32", "/128")) else v["object"]
            return f"Адрес {net} в чёрном списке {until} ({why})"
        if v["kind"] == "port":
            return f"{v['label'][0].upper()}{v['label'][1:]} — запрещено {until} ({why})"
        return f"Программа {v['label']} запрещена {until} ({why})"

    def check(self, text: str, src: str, debug: bool = False) -> dict:
        c = self.compile(text, src)
        res = {"rules": sum(len(ch.rules) for ch in c.table.chains.values()), "warnings": self.warnings(c)}
        if debug:
            prog = codegen.compile_ruleset(c.ruleset, 0)
            starts = sorted(prog.chain_starts.items(), key=lambda x: x[1])
            res["listing"] = (f"; байт-код (поколение 0): {len(prog.insns)} инструкций\n"
                              + "".join(f";   цепочка {n} → {s}\n" for n, s in starts) + prog.listing())
        return res

    # ---------- запись в ядро ----------
    def _to_kernel(self, c: Compiled, source: str, version: int | None) -> codegen.Program:
        handles = {n: [r.handle for r in ch.rules] for n, ch in c.table.chains.items()}
        with self.open_maps() as m:
            prog = txn.apply(m, c.ruleset, self.meta_dir, source=source,
                             extra={"handles": handles, "table": c.table.name, "version": version,
                                    "hooks": {n: ch.hook for n, ch in c.table.chains.items()}})
            e = c.early
            cfg = m.get_config()
            cfg.syn_rate, cfg.syn_burst = (e.syn_rate, e.syn_burst) if e.present else (0, 0)
            m.set_config(cfg)
            for net, ttl in e.blacklist:
                m.blacklist_add(str(net), ttl)
        return prog

    def _push(self, c: Compiled, source: str, author: str, confirm: float = 0, comment: str = "",
              next_handle: int | None = None, by_handle: bool = False) -> dict:
        handles = {n: [r.handle for r in ch.rules] for n, ch in c.table.chains.items()}
        nxt = next_handle or max([h for hs in handles.values() for h in hs] + [0]) + 1
        text = fmt_table(c.table)
        # прежняя неподтверждённая версия вытесняется новой (точка отката не меняется)
        old_p = self.store.pending()
        if old_p:
            self.store.set_status(old_p["id"], "old")
        status = "pending" if confirm else "active"
        deadline = time.time() + confirm if confirm else None
        vid = self.store.add_version(author, source, text, handles, nxt, status, deadline, comment,
                                     getattr(c, "managed", ""))
        prog = self._to_kernel(c, source, vid)
        self.store.audit(author, "применение" + (f" (подтвердить за {confirm:g} с)" if confirm else ""),
                         f"версия {vid}: {source}")
        res = {"version": vid, "gen": prog.gen, "insns": len(prog.insns), "status": status,
               "warnings": self.warnings(c, by_handle)}
        if c.early.present:
            res["xdp"] = {"blacklist": len(c.early.blacklist), "syn_rate": c.early.syn_rate}
        if deadline:
            res["deadline"] = deadline
        return res

    # ---------- операции ----------
    def apply_text(self, text: str, src: str, author: str, confirm: float = 0, comment: str = "") -> dict:
        with self.lock:
            c = self.compile(text, src)
            return self._push(c, f"rbz -f {src}", author, confirm, comment)

    def _current(self) -> tuple[Compiled, dict]:
        row = self.store.current()
        if row is None:
            raise OpError("правила ещё не применялись (rbz -f файл.rbz)")
        return self.compile(row["text"], f"версия {row['id']}", row["handles"]), row

    def edit(self, verb: str, chain: str, author: str, rule: str | None = None,
             handle: int | None = None, position: int | None = None) -> dict:
        with self.lock:
            p = self.store.pending()
            if p:
                raise OpError(f"версия {p['id']} ждёт подтверждения: сначала rbz confirm или rbz rollback")
            c, row = self._current()
            ch = c.table.chains.get(chain)
            if ch is None:
                raise OpError(f"нет цепочки {chain}")
            nxt = row["next_handle"]
            if verb == "delete":
                r = next((r for r in ch.rules if r.handle == handle), None)
                if r is None:
                    raise OpError(f"в цепочке {chain} нет правила с handle {handle}")
                ch.rules.remove(r)
                msg = f"удалено правило handle {handle}"
            else:
                node = self.parse_rule(rule)
                node.handle = nxt
                nxt += 1
                if verb == "add":
                    ch.rules.append(node)
                else:
                    at = 0
                    if position is not None:
                        at = next((i for i, r in enumerate(ch.rules) if r.handle == position), None)
                        if at is None:
                            raise OpError(f"в цепочке {chain} нет правила с handle {position}")
                    ch.rules.insert(at, node)
                msg = f"добавлено правило handle {node.handle}: {node.text}"
            handles = {n: [r.handle for r in x.rules] for n, x in c.table.chains.items()}
            new = self.compile(fmt_table(c.table), "изменённый набор", handles)
            res = self._push(new, f"rbz {verb} rule {chain}", author, next_handle=nxt, by_handle=True)
            res["message"] = msg
            return res

    def delete_rule(self, chain: str, handle: int, author: str, version: int | None = None,
                    confirm: float = 60) -> dict:
        """Удалить правило по handle (этап 14): строка убирается из текста версии, остальное — как было;
        handle оставшихся правил сохраняются. Применяется с подтверждением (по умолчанию 60 с, затем откат)."""
        from .ruleedit import RuleEditError, remove_rule
        with self.lock:
            row = self.store.current()
            if row is None:
                raise OpError("правила ещё не применялись")
            if version is not None and row["id"] != version:
                raise OpError(f"правила изменились (сейчас версия {row['id']}) — обновите раздел и повторите")
            try:
                text, rtext, _, left = remove_rule(row["text"], chain, handle, row["handles"])
            except RuleEditError as e:
                raise OpError(str(e)) from None
            c = self.compile(text, f"версия {row['id']} без правила {handle}", left)
            res = self._push(c, f"удаление правила {chain} #{handle}", author, confirm,
                             f"удалено правило {chain} #{handle}: {rtext}"[:200],
                             next_handle=row["next_handle"], by_handle=True)
            res["deleted"] = rtext
            return res

    @staticmethod
    def parse_rule(text: str):
        try:
            t = Parser(f"table inet x {{ chain c {{\n{text}\n}} }}", "правило").parse()
        except RbzError as e:
            raise RbzError(e.msg) from None
        rules = t.chains["c"].rules
        if len(rules) != 1:
            raise OpError("ожидалось ровно одно правило")
        return rules[0]

    def flush(self, author: str) -> dict:
        with self.lock:
            return self._push(self.compile(EMPTY, "flush"), "rbz flush ruleset", author)

    def confirm(self, author: str) -> dict:
        with self.lock:
            p = self.store.pending()
            if not p:
                raise OpError("нет версии, ожидающей подтверждения")
            self.store.set_status(p["id"], "active")
            self.store.audit(author, "подтверждение", f"версия {p['id']}")
            return {"version": p["id"], "status": "active"}

    def _revert_pending(self, p: dict, who: str, why: str) -> dict:
        target = self.store.active()
        if target:
            self.missing_ifaces.clear()
            c = self.compile(target["text"], f"версия {target['id']}", target["handles"], lenient=True)
            prog = self._to_kernel(c, f"откат к версии {target['id']}", target["id"])
        else:
            prog = self._to_kernel(self.compile(EMPTY, "flush"), "откат: правил не было", None)
        self.store.set_status(p["id"], "rolled_back")
        self.store.audit(who, why, f"версия {p['id']} → {target['id'] if target else 'пусто'}")
        return {"version": target["id"] if target else None, "rolled_back": p["id"], "gen": prog.gen}

    def rollback(self, author: str, version: int | None = None) -> dict:
        with self.lock:
            p = self.store.pending()
            if p and version is None:
                return self._revert_pending(p, author, "откат вручную")
            cur = self.store.active()
            if version is None:
                if not cur:
                    raise OpError("нет активной версии")
                target = self.store.previous_active(cur["id"])
                if not target:
                    raise OpError("нет предыдущей версии")
            else:
                target = self.store.version(version)
                if not target:
                    raise OpError(f"нет версии {version}")
            c = self.compile(target["text"], f"версия {target['id']}", target["handles"])
            res = self._push(c, f"откат к версии {target['id']}", author,
                             next_handle=target["next_handle"])
            res["target"] = target["id"]
            return res

    def tick(self, now: float | None = None) -> dict | None:
        """Вызывается службой раз в секунду: автооткат неподтверждённой версии."""
        with self.lock:
            p = self.store.pending()
            if p and p["deadline"] and p["deadline"] <= (now or time.time()):
                return self._revert_pending(p, "rubezhd", "автооткат: нет подтверждения")
        return None

    def restore(self) -> dict | None:
        """Старт службы: в ядро — последняя подтверждённая версия; ожидавшая подтверждения — откатывается."""
        with self.lock:
            p = self.store.pending()
            if p:
                return self._revert_pending(p, "rubezhd", "автооткат при запуске службы")
            a = self.store.active()
            if not a:
                return None
            self.missing_ifaces.clear()
            c = self.compile(a["text"], f"версия {a['id']}", a["handles"], lenient=True)
            prog = self._to_kernel(c, f"запуск службы: версия {a['id']}", a["id"])
            self.store.audit("rubezhd", "запуск службы", f"восстановлена версия {a['id']}")
            r = {"version": a["id"], "gen": prog.gen}
            if self.missing_ifaces:
                r["missing"] = sorted(self.missing_ifaces)
            return r

    def reload_if_ifaces_appeared(self) -> dict | None:
        """Появился интерфейс, которого не было при восстановлении, — перекомпилировать действующую версию
        (новое поколение, атомарная замена; новой версии в истории не создаётся)."""
        with self.lock:
            if not self.missing_ifaces or not any(_iface_exists(self.ifindex, n) for n in self.missing_ifaces):
                return None
            a = self.store.active()
            if not a or self.store.pending():
                return None
            was = set(self.missing_ifaces)
            self.missing_ifaces.clear()
            c = self.compile(a["text"], f"версия {a['id']}", a["handles"], lenient=True)
            prog = self._to_kernel(c, f"интерфейс появился: версия {a['id']}", a["id"])
            return {"version": a["id"], "gen": prog.gen, "appeared": sorted(was - self.missing_ifaces),
                    "missing": sorted(self.missing_ifaces)}

    def recompile(self, why: str) -> dict | None:
        """Перекомпилировать действующую версию (этап 17: после обновления пакетов у программ из правил
        «app path» новые inode). Новой версии в истории не создаётся; при ожидающей подтверждения — пропуск."""
        with self.lock:
            a = self.store.active()
            if not a or self.store.pending():
                return None
            c = self.compile(a["text"], f"версия {a['id']}", a["handles"], lenient=True)
            prog = self._to_kernel(c, f"{why}: версия {a['id']}", a["id"])
            return {"version": a["id"], "gen": prog.gen}

    # ---------- показ ----------
    def listing(self, chain: str | None = None, handles: bool = False) -> dict:
        with self.lock:
            c, row = self._current()
            meta = txn.load_meta(self.meta_dir) if self.meta_dir else None
            ids = {r.get("handle"): r["id"] for r in (meta or {}).get("rules", [])}
            with self.open_maps() as m:
                def ann(ch, r):
                    cid = ids.get(r.handle)
                    if cid is None:
                        return "# XDP" if ch.hook == "ingress" else ""
                    v = m.counter(64 + cid)
                    return f"# пакетов {v.packets}, байт {v.bytes}"
                if chain is None:
                    text = fmt_table(c.table, ann, handles)
                else:
                    ch = c.table.chains.get(chain)
                    if ch is None:
                        raise OpError(f"нет цепочки {chain}")
                    text = "\n".join(fmt_chain(ch, ann, handles)) + "\n"
            head = f"# версия {row['id']} ({row['status']}), автор {row['author']}\n"
            return {"text": head + text}

    def history(self, limit: int = 20) -> dict:
        return {"versions": self.store.history(limit)}

    def audit_log(self, limit: int = 30) -> dict:
        return {"audit": self.store.audit_log(limit)}

    def status(self) -> dict:
        cur = self.store.current()
        at = loader.attached()
        return {"version": cur["id"] if cur else None, "status": cur["status"] if cur else None,
                "deadline": cur["deadline"] if cur else None, "xdp": at["xdp"], "tc": at["tc"],
                "cgroup": at["cgroup"], "prompts": len(self.prompts.pending())}
