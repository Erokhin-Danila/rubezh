"""Загрузка программ eBPF «Рубежа», подключение к интерфейсам, закрепление
в bpffs (раздел 7 архитектуры, модуль loader)."""
from __future__ import annotations

import glob
import hashlib
import os
import shutil
import socket
from importlib import resources

from . import libbpf, netwatch
from .maps import DEFAULT_CONFIG, MAP_NAMES, Maps

PIN_DIR = "/sys/fs/bpf/rubezh"

# Префиксы закреплённых связей: xdp_<if>, tcxin_<if>, tcxout_<if>, cg_<программа>
LINK_PREFIXES = ("xdp_", "tcxin_", "tcxout_", "cg_")
CGROUP_ROOT = "/sys/fs/cgroup"
# программа cgroup → тип подключения (enum bpf_attach_type)
CG_PROGS = {"cg_connect4": 10, "cg_connect6": 11, "cg_sendmsg4": 14, "cg_sendmsg6": 15}


def bpf_object_path(name: str) -> str:
    """Путь к собранному объекту eBPF внутри пакета (rubezh/bpfobj/<name>.o)."""
    return str(resources.files("rubezh") / "bpfobj" / f"{name}.o")


def load_object(name: str, pinned: bool = True) -> libbpf.Object:
    """Загрузить объект; общие карты закрепляются по имени и переиспользуются
    всеми объектами (xdp_ingress, tc_filter). pinned=False — для тестов."""
    pins = {m: os.path.join(PIN_DIR, m) for m in MAP_NAMES} if pinned else None
    return libbpf.Object(bpf_object_path(name), pins)


def load_xdp(pinned: bool = True) -> libbpf.Object:
    return load_object("xdp_ingress", pinned)


def load_tc(pinned: bool = True) -> libbpf.Object:
    return load_object("tc_filter", pinned)


def _ifindex(ifname: str) -> int:
    try:
        return socket.if_nametoindex(ifname)
    except OSError as e:
        raise RuntimeError(f"интерфейс {ifname}: {e.strerror}") from None


def _pin(prefix: str, ifname: str) -> str:
    return os.path.join(PIN_DIR, prefix + ifname)


def _prepare(obj: libbpf.Object, first: bool) -> None:
    m = Maps.from_object(obj)
    if first:
        m.set_config(DEFAULT_CONFIG)
    if m.local_addrs is not None:
        netwatch.sync_local_addrs(m.local_addrs)


def _begin() -> bool:
    os.makedirs(PIN_DIR, mode=0o700, exist_ok=True)
    return not os.path.exists(os.path.join(PIN_DIR, "rz_config"))


def attach_xdp(ifname: str) -> str:
    """Подключить xdp_ingress: сначала режим драйвера, затем общий.
    Возвращает "driver" или "generic"."""
    ifindex = _ifindex(ifname)
    if os.path.exists(_pin("xdp_", ifname)):
        raise RuntimeError(f"XDP на {ifname} уже загружена; сначала detach")
    first = _begin()
    with load_xdp() as obj:
        _prepare(obj, first)
        prog = obj.program("xdp_ingress")
        mode = "driver"
        try:
            lfd = libbpf.link_create(prog.fd, ifindex, libbpf.BPF_XDP, libbpf.XDP_FLAGS_DRV_MODE)
        except OSError:
            mode = "generic"
            lfd = libbpf.link_create(prog.fd, ifindex, libbpf.BPF_XDP, libbpf.XDP_FLAGS_SKB_MODE)
        try:
            libbpf.obj_pin(lfd, _pin("xdp_", ifname))
        finally:
            libbpf.close_fd(lfd)
    return mode


def attach_tc(ifname: str) -> None:
    """Подключить tc_ingress и tc_egress связями tcx."""
    ifindex = _ifindex(ifname)
    if os.path.exists(_pin("tcxin_", ifname)):
        raise RuntimeError(f"TC на {ifname} уже загружена; сначала detach")
    first = _begin()
    with load_tc() as obj:
        _prepare(obj, first)
        done = []
        try:
            for prog, atype, prefix in (("tc_ingress", libbpf.BPF_TCX_INGRESS, "tcxin_"),
                                        ("tc_egress", libbpf.BPF_TCX_EGRESS, "tcxout_")):
                lfd = libbpf.link_create(obj.program(prog).fd, ifindex, atype)
                try:
                    libbpf.obj_pin(lfd, _pin(prefix, ifname))
                    done.append(_pin(prefix, ifname))
                finally:
                    libbpf.close_fd(lfd)
        except Exception:
            for p in done:
                os.unlink(p)
            raise


def attach_cgroup(cgroup: str = CGROUP_ROOT) -> None:
    """Подключить cg_connect4/6, cg_sendmsg4/6 к cgroup (по умолчанию — корневой: все процессы)."""
    if os.path.exists(os.path.join(PIN_DIR, "cg_connect4")):
        raise RuntimeError("программы cgroup уже подключены; сначала detach")
    first = _begin()
    fd = os.open(cgroup, os.O_RDONLY | os.O_DIRECTORY)
    done = []
    try:
        with load_object("cgroup_app") as obj:
            _prepare(obj, first)
            for name, atype in CG_PROGS.items():
                lfd = libbpf.link_create(obj.program(name).fd, fd, atype)
                try:
                    libbpf.obj_pin(lfd, os.path.join(PIN_DIR, name))
                    done.append(os.path.join(PIN_DIR, name))
                finally:
                    libbpf.close_fd(lfd)
    except Exception:
        for p in done:
            os.unlink(p)
        raise
    finally:
        os.close(fd)


def detach_cgroup() -> None:
    found = False
    for name in CG_PROGS:
        p = os.path.join(PIN_DIR, name)
        if os.path.exists(p):
            os.unlink(p)
            found = True
    if not found:
        raise RuntimeError("программы cgroup не подключены")
    _cleanup_if_unused()


def _cleanup_if_unused() -> None:
    if any(glob.glob(os.path.join(PIN_DIR, p + "*")) for p in LINK_PREFIXES):
        return
    for m in MAP_NAMES:
        try:
            os.unlink(os.path.join(PIN_DIR, m))
        except FileNotFoundError:
            pass
    try:
        os.rmdir(PIN_DIR)
    except OSError:
        pass


def detach_xdp(ifname: str) -> None:
    """Снять XDP; когда связей не осталось — удалить и закреплённые карты."""
    path = _pin("xdp_", ifname)
    if not os.path.exists(path):
        raise RuntimeError(f"на {ifname} нет XDP-программы")
    os.unlink(path)  # последняя ссылка на связь — ядро отключает программу
    _cleanup_if_unused()


def detach_tc(ifname: str) -> None:
    found = False
    for prefix in ("tcxin_", "tcxout_"):
        p = _pin(prefix, ifname)
        if os.path.exists(p):
            os.unlink(p)
            found = True
    if not found:
        raise RuntimeError(f"на {ifname} нет TC-программ")
    _cleanup_if_unused()


def detach_all() -> list[str]:
    """Снять все программы (tc, XDP, cgroup) и удалить закрепления — фильтр полностью выключен."""
    gone = []
    for prefix in LINK_PREFIXES:
        for p in glob.glob(os.path.join(PIN_DIR, prefix + "*")):
            os.unlink(p)
            gone.append(os.path.basename(p))
    _cleanup_if_unused()
    if os.path.isdir(PIN_DIR):      # остатки (метаданные, неизвестные карты) — тоже
        shutil.rmtree(PIN_DIR, ignore_errors=True)
    return gone


def attached() -> dict[str, list[str]]:
    """{'xdp': [...], 'tc': [...]} — интерфейсы с подключёнными программами."""
    def names(prefix):
        return sorted(os.path.basename(p)[len(prefix):]
                      for p in glob.glob(os.path.join(PIN_DIR, prefix + "*")))
    return {"xdp": names("xdp_"), "tc": names("tcxin_"),
            "cgroup": [CGROUP_ROOT] if os.path.exists(os.path.join(PIN_DIR, "cg_connect4")) else []}


STAMP = "/run/rubezh-bpf.stamp"      # отпечаток объектов, из которых загружены подключённые программы


def objects_digest() -> str:
    h = hashlib.sha256()
    for name in ("xdp_ingress", "tc_filter", "cgroup_app"):
        try:
            with open(bpf_object_path(name), "rb") as f:
                h.update(name.encode() + f.read())
        except FileNotFoundError:
            pass
    return h.hexdigest()


def _replace(obj: libbpf.Object, prog: str, pin: str) -> None:
    lfd = libbpf.obj_get(pin)
    try:
        libbpf.link_update(lfd, obj.program(prog).fd)
    finally:
        libbpf.close_fd(lfd)


def upgrade_programs() -> list[str]:
    """Обновление пакета: подключённые связи (закреплены в bpffs и пережили перезапуск службы) переводятся на
    программы из новых объектов атомарно (bpf_link_update) — фильтр не снимается ни на миг, правила и таблица
    соединений сохраняются (карты закреплены по имени, новые карты создаются). Возврат: что обновлено."""
    digest = objects_digest()
    try:
        with open(STAMP) as f:
            if f.read().strip() == digest:
                return []
    except FileNotFoundError:
        pass
    done = []
    at = attached()
    if at["tc"]:
        with load_tc() as obj:
            _prepare(obj, False)
            for i in at["tc"]:
                _replace(obj, "tc_ingress", _pin("tcxin_", i))
                _replace(obj, "tc_egress", _pin("tcxout_", i))
                done.append(f"tc:{i}")
    if at["xdp"]:
        with load_xdp() as obj:
            _prepare(obj, False)
            for i in at["xdp"]:
                _replace(obj, "xdp_ingress", _pin("xdp_", i))
                done.append(f"xdp:{i}")
    if at["cgroup"]:
        with load_object("cgroup_app") as obj:
            _prepare(obj, False)
            for name in CG_PROGS:
                _replace(obj, name, os.path.join(PIN_DIR, name))
            done.append("cgroup")
    write_stamp(digest)
    return done


def write_stamp(digest: str | None = None) -> None:
    try:
        with open(STAMP, "w") as f:
            f.write(digest or objects_digest())
    except OSError:
        pass


XDP_MODE_NAMES = {1: "driver", 2: "generic", 3: "offload"}     # IFLA_XDP_ATTACHED: drv / skb / hw


def xdp_mode(ifname: str) -> str | None:
    """Режим подключённой XDP по данным ядра (ip -j link): driver / generic / offload; None — нет или неизвестно."""
    import json
    import subprocess
    try:
        out = subprocess.run(["ip", "-j", "link", "show", "dev", ifname], capture_output=True, text=True,
                             timeout=3, check=True).stdout
        x = (json.loads(out) or [{}])[0].get("xdp") or {}
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        return None
    return XDP_MODE_NAMES.get(x.get("mode"))


def open_pinned() -> Maps:
    return Maps.open_pinned(PIN_DIR)
