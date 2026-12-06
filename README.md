# «Рубеж» — межсетевой экран для Linux на eBPF

Дипломный проект (КФ МГТУ им. Н. Э. Баумана, Ерохин Д. А.). Самостоятельный межсетевой экран, а не оболочка над nftables или iptables: правила исполняет собственная виртуальная машина байт-кода внутри программ eBPF по образцу nf_tables.

## Возможности

- Входящий, исходящий и транзитный трафик (TC ingress/egress), ранний отсев в XDP: чёрный список, ограничение SYN-флуда, битые пакеты.
- Собственный трекер соединений (`ct state new,established,related,invalid`), IPv4 и IPv6, TCP/UDP/ICMP.
- Язык правил `.rbz`, похожий на nft, с анализом затенённых и противоречащих правил.
- Правила по программам (cgroup), интерактивный режим «Разрешить / Запретить», режимы обучение / интерактивный / строгий.
- Атомарная замена набора правил, версии и откат, «применить с подтверждением за N секунд».
- Служба systemd с ограниченными правами (без `CAP_SYS_ADMIN`), правила продолжают работать при падении службы.
- Веб-интерфейс и настольное приложение на PyQt6 по макетам Claude Design; пользователи и роли.
- Экспорт событий и аудита в JSON-файл и syslog (UDP/TCP/TLS, JSON или CEF), правила и декодер для Wazuh.
- Пакет `.deb` без компилятора на целевой машине (объекты eBPF собраны заранее, CO-RE).

## Состав

| Каталог | Что внутри |
|---|---|
| `bpf/` | программы eBPF на C: XDP, TC, cgroup, ВМ байт-кода, conntrack |
| `src/rubezh/` | служба `rubezhd`, клиент `rbz`, язык правил (`lang/`), веб (`web/`), приложение (`gui/`) |
| `packaging/` | юнит systemd, настройки, начальные правила, пакет Debian, правила Wazuh, ярлыки приложения |
| `tests/` | pytest без root, eBPF-тесты, сценарии стенда в пространствах имён, приёмка пакета, замеры |
| `specs/` | спецификации этапов 1–11 с результатами приёмки |
| `docs/architecture/` | архитектура, промт и макеты Claude Design, скрипты стенда |
| `bench-results/` | данные и графики сравнения с nftables (этап 10), снимки окон приложения |

## Сборка и установка

Нужны Ubuntu 24.04 (ядро 6.x–7.x), `clang`, `bpftool`, `libbpf1`, Python 3.11+.

```bash
make            # объекты eBPF → src/rubezh/bpfobj/*.o
make deb        # dist/rubezh_<версия>_amd64.deb
sudo apt install ./dist/rubezh_*_amd64.deb
```

После установки служба не запускается сама, чтобы не отрезать доступ к машине:

```bash
sudoedit /etc/rubezh/rubezhd.toml          # [interfaces] tc = ["eth0"]
rbz check /etc/rubezh/rules.rbz            # проверить начальные правила
sudo rubezhd useradd admin --role admin    # пароль — со стандартного ввода
sudo systemctl enable --now rubezhd
```

## Работа

```bash
sudo rbz list ruleset                      # действующие правила
sudo rbz -f rules.rbz --confirm 60         # применить; без «rbz confirm» за 60 с — откат
sudo rubezhd monitor                       # события в реальном времени
rubezh-gui                                 # настольное приложение (или «Рубеж» в меню)
rubezh-gui --demo                          # приложение на демо-данных, служба не нужна
```

Веб-интерфейс: `https://127.0.0.1:8443/`. Wazuh: `/usr/share/rubezh/wazuh/install-wazuh-rules.sh`.

## Тесты

```bash
PYTHONPATH=src python3 -m pytest -q tests/lang tests/store tests/export tests/web tests/gui
sudo tests/regress.sh                      # eBPF-тесты и сценарии стенда (нужен rubezh-lab)
sudo tests/bench/run-all.sh                # замеры E1–E6 против nftables
```
