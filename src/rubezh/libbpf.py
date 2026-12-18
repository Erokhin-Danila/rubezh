"""Тонкая обёртка над системной libbpf (libbpf.so.1) через ctypes.

Объекты eBPF собираются заранее (clang, CO-RE), поэтому на целевой машине
не нужны ни компилятор, ни заголовки ядра, ни BCC: только libbpf1 и Python.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import struct

_lib = ctypes.CDLL(ctypes.util.find_library("bpf") or "libbpf.so.1", use_errno=True)

c_void_p, c_int, c_char_p, c_size_t, c_uint32 = (
    ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32)


def _fn(name, restype, *argtypes):
    f = getattr(_lib, name)
    f.restype = restype
    f.argtypes = list(argtypes)
    return f


# Константы ядра (uapi/linux/bpf.h, if_link.h)
BPF_XDP = 37
BPF_TCX_INGRESS = 46
BPF_TCX_EGRESS = 47
XDP_FLAGS_SKB_MODE = 1 << 1
XDP_FLAGS_DRV_MODE = 1 << 2
BPF_ANY, BPF_NOEXIST, BPF_EXIST = 0, 1, 2
XDP_DROP, XDP_PASS = 1, 2

BPF_MAP_TYPE_PERCPU_HASH = 5
BPF_MAP_TYPE_PERCPU_ARRAY = 6
BPF_MAP_TYPE_LRU_PERCPU_HASH = 10


class BPFError(OSError):
    pass


def _err(what: str, code: int | None = None) -> BPFError:
    e = abs(code) if code else ctypes.get_errno()
    return BPFError(e, f"{what}: {os.strerror(e)}")


_open_file = _fn("bpf_object__open_file", c_void_p, c_char_p, c_void_p)
_load = _fn("bpf_object__load", c_int, c_void_p)
_close = _fn("bpf_object__close", None, c_void_p)
_find_prog = _fn("bpf_object__find_program_by_name", c_void_p, c_void_p, c_char_p)
_prog_fd = _fn("bpf_program__fd", c_int, c_void_p)
_find_map = _fn("bpf_object__find_map_by_name", c_void_p, c_void_p, c_char_p)
_map_fd = _fn("bpf_map__fd", c_int, c_void_p)
_set_pin_path = _fn("bpf_map__set_pin_path", c_int, c_void_p, c_char_p)
_obj_pin = _fn("bpf_obj_pin", c_int, c_int, c_char_p)
_obj_get = _fn("bpf_obj_get", c_int, c_char_p)
_link_create = _fn("bpf_link_create", c_int, c_int, c_int, c_int, c_void_p)
_link_update = _fn("bpf_link_update", c_int, c_int, c_int, c_void_p)
_update = _fn("bpf_map_update_elem", c_int, c_int, c_void_p, c_void_p, ctypes.c_uint64)
_lookup = _fn("bpf_map_lookup_elem", c_int, c_int, c_void_p, c_void_p)
_delete = _fn("bpf_map_delete_elem", c_int, c_int, c_void_p)
_next_key = _fn("bpf_map_get_next_key", c_int, c_int, c_void_p, c_void_p)
_map_info = _fn("bpf_map_get_info_by_fd", c_int, c_int, c_void_p, ctypes.POINTER(c_uint32))
_upd_batch = _fn("bpf_map_update_batch", c_int, c_int, c_void_p, c_void_p, ctypes.POINTER(c_uint32), c_void_p)
_del_batch = _fn("bpf_map_delete_batch", c_int, c_int, c_void_p, ctypes.POINTER(c_uint32), c_void_p)
_test_run = _fn("bpf_prog_test_run_opts", c_int, c_int, c_void_p)
_ncpus = _fn("libbpf_num_possible_cpus", c_int)


class _LinkCreateOpts(ctypes.Structure):
    # Начало struct bpf_link_create_opts; поля дальше libbpf считает нулевыми (sz меньше).
    _fields_ = [("sz", c_size_t), ("flags", c_uint32), ("_pad", c_uint32)]


class _TestRunOpts(ctypes.Structure):
    _fields_ = [
        ("sz", c_size_t),
        ("data_in", c_void_p), ("data_out", c_void_p),
        ("data_size_in", c_uint32), ("data_size_out", c_uint32),
        ("ctx_in", c_void_p), ("ctx_out", c_void_p),
        ("ctx_size_in", c_uint32), ("ctx_size_out", c_uint32),
        ("retval", c_uint32), ("repeat", c_int), ("duration", c_uint32),
        ("flags", c_uint32), ("cpu", c_uint32), ("batch_size", c_uint32),
    ]


class _MapInfo(ctypes.Structure):
    _fields_ = [("type", c_uint32), ("id", c_uint32), ("key_size", c_uint32),
                ("value_size", c_uint32), ("max_entries", c_uint32),
                ("map_flags", c_uint32), ("name", ctypes.c_char * 16),
                ("_rest", ctypes.c_uint8 * 64)]


def num_possible_cpus() -> int:
    n = _ncpus()
    if n <= 0:
        raise _err("число процессоров", n)
    return n


def close_fd(fd: int) -> None:
    if fd >= 0:
        os.close(fd)


class Map:
    """Карта eBPF по дескриптору. Ключи и значения — bytes."""

    def __init__(self, fd: int, owned: bool = True):
        self.fd = fd
        self._owned = owned
        info = _MapInfo()
        ln = c_uint32(ctypes.sizeof(info))
        rc = _map_info(fd, ctypes.byref(info), ctypes.byref(ln))
        if rc:
            raise _err("сведения о карте", rc)
        self.type = info.type
        self.name = info.name.decode()
        self.key_size = info.key_size
        self.value_size = info.value_size
        self.max_entries = info.max_entries
        self.percpu = self.type in (BPF_MAP_TYPE_PERCPU_HASH, BPF_MAP_TYPE_PERCPU_ARRAY,
                                    BPF_MAP_TYPE_LRU_PERCPU_HASH)
        self._ncpu = num_possible_cpus() if self.percpu else 1
        self._vstride = (self.value_size + 7) & ~7 if self.percpu else self.value_size

    @classmethod
    def pinned(cls, path: str) -> "Map":
        fd = _obj_get(path.encode())
        if fd < 0:
            raise _err(f"карта {path}", fd)
        return cls(fd)

    def close(self) -> None:
        if self._owned and self.fd >= 0:
            os.close(self.fd)
        self.fd = -1

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def _kbuf(self, key: bytes):
        if len(key) != self.key_size:
            raise ValueError(f"{self.name}: ключ {len(key)} байт, нужно {self.key_size}")
        return ctypes.create_string_buffer(key, self.key_size)

    def update(self, key: bytes, value: bytes, flags: int = BPF_ANY) -> None:
        if self.percpu:
            if len(value) == self.value_size:  # одно значение — на все процессоры
                value = value.ljust(self._vstride, b"\0") * self._ncpu
        elif len(value) != self.value_size:
            raise ValueError(f"{self.name}: значение {len(value)} байт, нужно {self.value_size}")
        vb = ctypes.create_string_buffer(value, len(value))
        rc = _update(self.fd, self._kbuf(key), vb, flags)
        if rc:
            raise _err(f"запись в {self.name}", rc)

    def lookup(self, key: bytes) -> bytes | None:
        size = self._vstride * self._ncpu
        vb = ctypes.create_string_buffer(size)
        rc = _lookup(self.fd, self._kbuf(key), vb)
        if rc:
            if ctypes.get_errno() == 2 or rc == -2:
                return None
            raise _err(f"чтение {self.name}", rc)
        return vb.raw

    def lookup_percpu(self, key: bytes) -> list[bytes]:
        raw = self.lookup(key)
        if raw is None:
            return []
        return [raw[i * self._vstride:i * self._vstride + self.value_size] for i in range(self._ncpu)]

    def delete(self, key: bytes) -> None:
        rc = _delete(self.fd, self._kbuf(key))
        if rc:
            raise _err(f"удаление из {self.name}", rc)

    def update_batch(self, keys: bytes, values: bytes, chunk: int = 8192) -> None:
        """Записать много пар сразу (ключи и значения подряд, одинакового размера)."""
        ks, vs = self.key_size, self.value_size
        n = len(keys) // ks
        if n * ks != len(keys) or n * vs != len(values):
            raise ValueError(f"{self.name}: размеры пакета не совпадают")
        for i in range(0, n, chunk):
            m = min(chunk, n - i)
            kb = ctypes.create_string_buffer(keys[i * ks:(i + m) * ks], m * ks)
            vb = ctypes.create_string_buffer(values[i * vs:(i + m) * vs], m * vs)
            cnt = c_uint32(m)
            rc = _upd_batch(self.fd, kb, vb, ctypes.byref(cnt), None)
            if rc:
                raise _err(f"пакетная запись в {self.name}", rc)

    def delete_batch(self, keys: bytes, chunk: int = 8192) -> None:
        """Удалить много ключей; отсутствующие пропускаются поштучно."""
        ks = self.key_size
        n = len(keys) // ks
        for i in range(0, n, chunk):
            m = min(chunk, n - i)
            kb = ctypes.create_string_buffer(keys[i * ks:(i + m) * ks], m * ks)
            cnt = c_uint32(m)
            rc = _del_batch(self.fd, kb, ctypes.byref(cnt), None)
            if rc:
                for j in range(cnt.value, m):
                    try:
                        self.delete(keys[(i + j) * ks:(i + j + 1) * ks])
                    except OSError:
                        pass

    def keys(self):
        cur = None
        nxt = ctypes.create_string_buffer(self.key_size)
        while True:
            rc = _next_key(self.fd, None if cur is None else cur, nxt)
            if rc:
                return
            k = nxt.raw
            yield k
            cur = ctypes.create_string_buffer(k, self.key_size)

    def items(self):
        for k in list(self.keys()):
            v = self.lookup(k)
            if v is not None:
                yield k, v


class Program:
    def __init__(self, ptr: int, name: str):
        self.name = name
        self.fd = _prog_fd(ptr)
        if self.fd < 0:
            raise _err(f"программа {name}", self.fd)

    def test_run(self, data: bytes, repeat: int = 1, ctx: bytes | None = None) -> int:
        """BPF_PROG_TEST_RUN: прогнать пакет через программу, вернуть вердикт.
        ctx — начальный контекст (для TC: struct __sk_buff); после прогона — в self.ctx_out."""
        buf = ctypes.create_string_buffer(data, len(data))
        out = ctypes.create_string_buffer(len(data) + 256)
        o = _TestRunOpts(sz=ctypes.sizeof(_TestRunOpts), data_in=ctypes.cast(buf, c_void_p),
                         data_size_in=len(data), data_out=ctypes.cast(out, c_void_p),
                         data_size_out=len(out), repeat=repeat)
        if ctx is not None:
            cin = ctypes.create_string_buffer(ctx, len(ctx))
            cout = ctypes.create_string_buffer(len(ctx))
            o.ctx_in, o.ctx_size_in = ctypes.cast(cin, c_void_p), len(ctx)
            o.ctx_out, o.ctx_size_out = ctypes.cast(cout, c_void_p), len(ctx)
        rc = _test_run(self.fd, ctypes.byref(o))
        if rc:
            raise _err(f"test_run {self.name}", rc)
        self.ctx_out = cout.raw if ctx is not None else None
        self.data_out = out.raw[:o.data_size_out]     # пакет после программы (RST, ICMP …)
        return o.retval


class Object:
    """Объект eBPF (.o): открыть, задать закрепление карт, загрузить в ядро."""

    def __init__(self, path: str, pin_maps: dict[str, str] | None = None):
        self._ptr = _open_file(path.encode(), None)
        if not self._ptr:
            raise _err(f"открытие {path}")
        for name, pin in (pin_maps or {}).items():
            m = _find_map(self._ptr, name.encode())
            if not m:
                continue  # карта есть не во всех объектах
            rc = _set_pin_path(m, pin.encode())
            if rc:
                self.close()
                raise _err(f"закрепление {name}", rc)
        rc = _load(self._ptr)
        if rc:
            self.close()
            raise _err(f"загрузка {os.path.basename(path)} (журнал верификатора — выше)", rc)

    def program(self, name: str) -> Program:
        p = _find_prog(self._ptr, name.encode())
        if not p:
            raise BPFError(2, f"нет программы {name}")
        return Program(p, name)

    def map(self, name: str) -> Map:
        m = _find_map(self._ptr, name.encode())
        if not m:
            raise BPFError(2, f"нет карты {name}")
        return Map(_map_fd(m), owned=False)

    def has_map(self, name: str) -> bool:
        return bool(_find_map(self._ptr, name.encode()))

    def close(self) -> None:
        if self._ptr:
            _close(self._ptr)
            self._ptr = None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def link_create(prog_fd: int, target: int, attach_type: int, flags: int = 0) -> int:
    opts = _LinkCreateOpts(sz=ctypes.sizeof(_LinkCreateOpts), flags=flags)
    fd = _link_create(prog_fd, target, attach_type, ctypes.byref(opts))
    if fd < 0:
        raise _err("создание связи", fd)
    return fd


def link_update(link_fd: int, prog_fd: int) -> None:
    """Атомарно заменить программу связи (без окна, когда фильтра нет)."""
    rc = _link_update(link_fd, prog_fd, None)
    if rc:
        raise _err("замена программы связи", rc)


def obj_pin(fd: int, path: str) -> None:
    rc = _obj_pin(fd, path.encode())
    if rc:
        raise _err(f"закрепление {path}", rc)


def obj_get(path: str) -> int:
    fd = _obj_get(path.encode())
    if fd < 0:
        raise _err(f"открытие {path}", fd)
    return fd


_RB_CB = ctypes.CFUNCTYPE(c_int, c_void_p, c_void_p, c_size_t)
_rb_new = _fn("ring_buffer__new", c_void_p, c_int, _RB_CB, c_void_p, c_void_p)
_rb_poll = _fn("ring_buffer__poll", c_int, c_void_p, c_int)
_rb_free = _fn("ring_buffer__free", None, c_void_p)


class RingBuffer:
    """Чтение BPF_MAP_TYPE_RINGBUF: callback(bytes) на каждую запись."""

    def __init__(self, m: Map, callback):
        def _cb(_ctx, data, size):
            try:
                callback(ctypes.string_at(data, size))
            except Exception:  # исключение не должно пересечь границу C
                return 0
            return 0
        self._cb = _RB_CB(_cb)  # держим ссылку, иначе сборщик мусора уберёт
        self._rb = _rb_new(m.fd, self._cb, None, None)
        if not self._rb:
            raise _err("ring_buffer__new")

    def poll(self, timeout_ms: int = 200) -> int:
        n = _rb_poll(self._rb, timeout_ms)
        if n < 0 and n != -4:  # -EINTR
            raise _err("ring_buffer__poll", n)
        return max(n, 0)

    def close(self) -> None:
        if self._rb:
            _rb_free(self._rb)
            self._rb = None


# Упаковка чисел для ключей
def u32(v: int) -> bytes:
    return struct.pack("<I", v)
