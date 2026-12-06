# Этап 1. Окружение и «привет, XDP»

> **03.12.2026: пользовательская часть переведена с Go на Python** (решение автора). Где ниже упоминаются Go, `cilium/ebpf`, `go:embed`, `cmd/`, `internal/` — теперь это `src/rubezh/` (Python): `libbpf.py` (ctypes над системной libbpf), `loader.py`, `maps.py`, `rubezhd.py`; запуск — `bin/rubezhd`; тесты — `tests/bpf/test_xdp.py` (pytest + scapy, `sudo env PYTHONPATH=src python3 -m pytest tests/bpf`). Программы eBPF на C не изменились. После перевода все критерии приёмки этапов 1–2 проверены повторно и выполнены (6 тестов PASS; сценарий netns: чёрный список, SYN-лимит — пропущено 400 из 1 887 290, NULL/Xmas — по 200 отброшено).

Связь с архитектурой: раздел 11 (этап 1), разделы 4.2, 7 (`loader`), 8 (структура репозитория).

## 1. Требования

| № | Требование |
|---|---|
| Т1.1 | Проект собирается одной командой `make` на стенде (ноутбук, Ubuntu 24.04, ядро 7.0): eBPF-часть — clang (CO-RE, `vmlinux.h`), пользовательская — Go + `cilium/ebpf`. |
| Т1.2 | Каркас репозитория соответствует разделу 8: `bpf/`, `cmd/rubezhd`, `cmd/rbz`, `internal/loader`, `tests/`, `specs/`. |
| Т1.3 | Программа XDP `xdp_ingress` считает пакеты и байты на интерфейсе (карта `counters`, PERCPU_ARRAY) и пропускает всё (`XDP_PASS`). |
| Т1.4 | Загрузчик подключает XDP к указанному интерфейсу, сначала пробуя родной режим (driver), при отказе — общий (generic), и сообщает, какой режим получился. |
| Т1.5 | Программа и карты закрепляются в `/sys/fs/bpf/rubezh/` — счётчик продолжает работать после завершения загрузчика (требование «падение службы не снимает защиту», раздел 12). |
| Т1.6 | Команда `rubezhd hello -i <интерфейс>` загружает программу, `rubezhd hello -i <if> --stats` печатает счётчики, `rubezhd hello -i <if> --detach` снимает программу и закреплённые объекты. |
| Т1.7 | Автотест без сети: `BPF_PROG_TEST_RUN` подаёт программе синтетический пакет, проверяется вердикт `XDP_PASS` и рост счётчика (раздел 8, `tests/bpf`). |

## 2. Дизайн

- `bpf/maps.h` — общие определения карт; на этапе 1 только `counters` (ключ 0 — пакеты/байты, всего).
- `bpf/xdp_ingress.c` — `SEC("xdp") int xdp_ingress(struct xdp_md *ctx)`: длина = `data_end - data`, увеличение счётчиков, `XDP_PASS`.
- Сборка eBPF: `clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -Ibpf -c` → `internal/bpfobj/xdp_ingress.o`; объект встраивается в исполняемый файл через `//go:embed` и загружается `ebpf.LoadCollectionSpecFromReader` (решение: вместо генератора `bpf2go` — меньше зависимостей, одна точка сборки в Makefile; имена программ и карт сверяются при загрузке через `LoadAndAssign`). `bpf/vmlinux.h` генерируется `bpftool` из BTF ядра.
- `internal/loader`: `LoadXDP(ifname, pinDir) (mode string, err)`; подключение через `link.AttachXDP` с флагом `XDPDriverMode`, при ошибке — `XDPGenericMode`; закрепление link и карты (`link.Pin`, `Map.Pin`).
- `cmd/rubezhd`: подкоманда `hello`. Полноценная служба появится на этапе 6.
- `tests/bpf/hello_test.go`: `prog.Run()` (BPF_PROG_TEST_RUN) с Ethernet+IPv4+UDP пакетом длиной 64 байта.
- Модули Go: `GOPROXY` по настройке стенда (direct через github, если proxy.golang.org недоступен).

## 3. Задачи

1. Каркас каталогов, `go.mod` (модуль `rubezh`), `Makefile` (`make`, `make test`, `make clean`).
2. `bpf/maps.h`, `bpf/xdp_ingress.c`.
3. `internal/loader` (+ генерация `bpf2go`).
4. `cmd/rubezhd hello`.
5. `tests/bpf/hello_test.go`.
6. Проверка на ноутбуке: veth `rz-wan` (родной XDP) и `wlo1` (ожидаемо generic).

## 4. Критерии приёмки

| № | Проверка | Ожидаемо |
|---|---|---|
| П1.1 | `make` на ноутбуке | без ошибок, есть `build/rubezhd` |
| П1.2 | `sudo make test` | тест BPF_PROG_TEST_RUN пройден |
| П1.3 | `rubezhd hello -i rz-wan`, затем `ip netns exec wan ping -c 10 10.20.0.1` | режим `driver`; `--stats` показывает ≥ 10 пакетов |
| П1.4 | загрузчик завершился → `bpftool link show` | XDP-связь на месте (закреплена) |
| П1.5 | `rubezhd hello -i wlo1` | режим `generic`, счётчик растёт от обычного трафика |
| П1.6 | `--detach` | `bpftool link`/`ip link` — программы нет, `/sys/fs/bpf/rubezh` пуст |

## 5. Результат (03.12.2026, ноутбук, ядро 7.0.0-44, clang 18.1.3, Go 1.27.4, cilium/ebpf v0.22.0)

| № | Итог |
|---|---|
| П1.1 | ✔ `make` — `build/rubezhd` (5,9 МБ), `build/rbz` |
| П1.2 | ✔ `TestXDPIngressCounts` PASS (5 прогонов × 64 байта → 5 пакетов, 320 байт) |
| П1.3 | ✔ `rz-wan`: режим **driver**; 10 ping → «пакетов 10, байтов 980» |
| П1.4 | ✔ после выхода загрузчика `bpftool link show` — `xdp prog … ifindex rz-wan`; в `/sys/fs/bpf/rubezh` — `counters`, `xdp_rz-wan` |
| П1.5 | ✔ `wlo1` (iwlwifi): режим **generic** (`xdpgeneric`), счётчик растёт |
| П1.6 | ✔ после `--detach` связей XDP нет, каталог закрепления удалён; повторная загрузка на занятый интерфейс отклоняется с понятной ошибкой |

Найдено по ходу: заголовок `vmlinux.h` ядра 7.0 содержит вложенные безымянные структуры в стиле MS — clang нужен флаг `-fms-extensions` (ядро само собирается с ним с 6.19).
