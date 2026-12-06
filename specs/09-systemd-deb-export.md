# Этап 9. Служба systemd, пакет .deb, экспорт событий в syslog / Wazuh

Основание: АРХИТЕКТУРА.md, раздел 7 (модуль `export`; права — не полный root, `AmbientCapabilities`; запуск до `network-pre.target`), раздел 8 (`packaging/`), раздел 11 (этап 9 — «устанавливаемый продукт»).

## 1. Требования

1. **Файл настроек** `/etc/rubezh/rubezhd.toml` (`tomllib` из стандартной библиотеки Python ≥ 3.11): интерфейсы (tc, XDP, cgroup), адрес веб-интерфейса, начальный набор правил, экспорт. `rubezhd run --config ФАЙЛ`; явные ключи командной строки важнее файла.
2. **Начальные правила.** Если в БД нет ни одной версии (первый запуск), служба применяет `/etc/rubezh/rules.rbz` (автор `rubezhd`, источник «начальный набор»). Набор по умолчанию безопасный: входящие — `policy drop`, разрешены loopback, `ct state established,related`, ICMP, SSH; транзит — `drop`; исходящие — `accept`.
3. **Отсутствующие интерфейсы** не роняют службу: подключение повторяется каждые 5 с (интерфейс может появиться позже — VPN, veth, USB-адаптер).
4. **Служба systemd** `rubezhd.service`:
   - `Type=notify` (готовность — после загрузки правил и открытия сокета), `WatchdogSec=30` (служба шлёт `WATCHDOG=1` из основного цикла), `Restart=on-failure`;
   - `DefaultDependencies=no`, `Before=network-pre.target`, `Wants=network-pre.target` — фильтр работает раньше, чем сеть получит адреса;
   - права: `CapabilityBoundingSet` и `AmbientCapabilities` — только `CAP_BPF CAP_NET_ADMIN CAP_PERFMON CAP_SYS_RESOURCE CAP_SYS_PTRACE CAP_DAC_READ_SEARCH` (последние две — только чтение `/proc/PID/exe` и файлов программ для правил `app`); без `CAP_SYS_ADMIN`;
   - изоляция: `NoNewPrivileges`, `ProtectSystem=strict` (запись только в `/var/lib/rubezh`, `/var/log/rubezh`, `/run`, `/sys/fs/bpf`), `ProtectHome=read-only`, `PrivateTmp`, `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectControlGroups=no` (нужно для cgroup-хуков), `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`, `LockPersonality`, `MemoryDenyWriteExecute`, `SystemCallArchitectures=native`;
   - остановка службы **не снимает** фильтр (программы закреплены в bpffs, раздел 7 архитектуры); полное снятие — `rubezhd down`.
5. **Экспорт** (модуль `export.py`, раздел 7 архитектуры):
   - события ядра (log/ask/обучение) и записи аудита (вход, неудачный вход, применение, откат, режим, чёрный список…);
   - приёмники: **файл** JSON-строк (`/var/log/rubezh/events.json`, для Wazuh `localfile`), **syslog** по RFC 5424 — `udp://`, `tcp://` (кадрирование по RFC 6587, octet counting), `tls://` (RFC 5425), формат сообщения **JSON** или **CEF**;
   - очередь с ограничением (10 000 записей), отдельный поток: медленный или недоступный SIEM не тормозит обработку событий; при переполнении записи отбрасываются и считаются; при обрыве TCP/TLS — переподключение;
   - состояние экспорта (отправлено / отброшено / ошибки / последняя ошибка) — в `GET /api/status` и в разделе «Настройки» веб-интерфейса (только просмотр; настройка — в файле).
   - поля JSON совпадают со статическими полями Wazuh (`srcip`, `dstip`, `srcport`, `dstport`, `protocol`, `action`, `srcuser`), чтобы правила Wazuh и активный ответ работали без своего декодера.
6. **Wazuh**: набор правил `packaging/wazuh/rubezh_rules.xml` (идентификаторы 100700–100799) и скрипт `packaging/wazuh/install-wazuh-rules.sh` (правила + `localfile` + приём syslog); правила: события фильтра (уровни по вердикту), «много отбросов с одного адреса» (частотное правило — сканирование), «запрос оператору», неудачный вход и подбор пароля (частотное), изменение правил и режима (группа `config_changed`).
7. **Пакет .deb** `rubezh_<версия>_amd64.deb` собирается `make deb` (dpkg-deb, без debhelper): Python-пакет в `/usr/lib/python3/dist-packages/rubezh` вместе с собранными `*.o`, `/usr/bin/rubezhd`, `/usr/bin/rbz`, юнит, `/etc/rubezh/*` (conffiles), logrotate, правила Wazuh в `/usr/share/rubezh/wazuh/`. Зависимости: `python3 (>= 3.11), libbpf1, iproute2, openssl` — **без компилятора и заголовков ядра**.
   - `postinst`: каталоги `/var/lib/rubezh` (0700) и `/var/log/rubezh` (0750), `daemon-reload`; служба **не запускается сама** (как ufw: администратор сначала проверяет интерфейсы и правила, иначе можно отрезать себе SSH) — выводится подсказка `systemctl enable --now rubezhd`;
   - `prerm` (remove): остановить службу и снять программы из ядра (`rubezhd down`);
   - `postrm` (purge): удалить `/var/lib/rubezh`, `/var/log/rubezh`.
8. Команда `rubezhd down`: отключить все программы (tc, XDP, cgroup) и удалить `/sys/fs/bpf/rubezh`.

## 2. Формат записи экспорта (JSON)

```json
{"timestamp":"2026-12-03T23:59:01.123+03:00","product":"rubezh","host":"rubezh-fw","type":"event",
 "kind":"log","prefix":"ssh-брутфорс","hook":"input","action":"drop","protocol":"tcp",
 "srcip":"10.10.0.5","srcport":51234,"dstip":"10.10.0.1","dstport":22,"ifname":"enp0s9",
 "ct_state":"new","pid":0,"uid":0,"comm":"","path":""}
{"timestamp":"…","product":"rubezh","host":"rubezh-fw","type":"audit","srcuser":"admin",
 "operation":"неудачный вход","details":"с 192.168.56.1"}
```
syslog (RFC 5424): `<PRI>1 ВРЕМЯ УЗЕЛ rubezhd PID ТИП - СООБЩЕНИЕ`, facility `local0`; важность: drop/reject и неудачный вход — warning, ask — notice, остальное — info.
CEF: `CEF:0|Rubezh|rubezhd|ВЕРСИЯ|ИД|ИМЯ|ВАЖНОСТЬ|rt=… src=… spt=… dst=… dpt=… proto=… act=… cs1Label=prefix cs1=… suser=…`.

## 3. Задачи

1. `config.py` — чтение TOML, значения по умолчанию, проверка ключей; `rubezhd run --config`.
2. `export.py` — форматирование (JSON, CEF, RFC 5424), приёмники (файл, udp, tcp, tls), очередь, счётчики; подключение к `event_loop` и к `Store.audit` (подписчики).
3. `sdnotify` в `rubezhd.py` (READY, WATCHDOG, STOPPING) без сторонних библиотек; повторное подключение интерфейсов; начальный набор правил; `rubezhd down`.
4. `packaging/`: юнит, `rubezhd.toml`, `rules.rbz`, logrotate, скрипты пакета, `tools/build-deb.sh`, цель `make deb`.
5. `packaging/wazuh/`: правила и скрипт установки на менеджер Wazuh.
6. Веб: состояние экспорта в «Настройках».
7. Тесты: `tests/export` (без root), стенд — `tests/deploy/09-package.sh` на ноутбуке (установка пакета, служба, Wazuh на том же узле).

## 4. Критерии приёмки

- **П9.1** Модульные тесты без root: форматы JSON/CEF/RFC 5424, кадрирование TCP, переполнение очереди, разбор настроек, уведомления systemd — проходят; тесты этапов 5–8 не сломаны.
- **П9.2** Пакет собирается и ставится на ноутбуке `apt install ./rubezh_*.deb`; зависимости — без компилятора; `dpkg -L` показывает ожидаемые файлы; conffiles отмечены.
- **П9.3** Служба: `systemctl start` → `active (running)` только после готовности; эффективные права процесса (`CapEff`) — ровно заданный набор, без `CAP_SYS_ADMIN`; `kill -9` → перезапуск systemd, фильтр всё это время работает; после перезагрузки служба стартует до `network-pre.target`, правила действуют; `systemd-analyze security rubezhd` — оценка не хуже «MEDIUM».
- **П9.4** Wazuh 4.14.8 (офлайн-установка) на том же ноутбуке: отброшенное фильтром соединение, 5 неудачных входов в веб-интерфейс и применение правил видны в `/var/log/ossec/alerts/alerts.json` с правилами 1007xx; сработало частотное правило подбора пароля; то же — через приём syslog (UDP 514).
- **П9.5** `apt remove rubezh` → программы сняты (`bpftool net`, `/sys/fs/bpf/rubezh` нет), сеть работает; `apt purge` удаляет данные.

## 5. Результаты (04.12.2026, ноутбук, ядро 7.0, пакет 0.9.2)

Wazuh 4.14.8 установлен на ноутбук офлайн (`wazuh-install.sh -a -of`, архив из `Диплом\Wazuh`), все четыре службы работают.

- **П9.1** — 89 тестов без root (26 новых в `tests/export`, тест восстановления с отсутствующим интерфейсом) и 30 тестов eBPF (новый — широковещательные и групповые пакеты) проходят.
- **П9.2** — пакет `rubezh_0.9.2_amd64.deb` (≈420 КБ), зависимости `python3 (>= 3.11), libbpf1, iproute2, openssl`; три conffiles; служба после установки не стартует сама; `/var/lib/rubezh` 0700.
- **П9.3** — `Type=notify`: `active` через 0,9–1,5 с, `StatusText=фильтр работает`, `WatchdogSec=30`; `CapEff` ровно `cap_bpf, cap_perfmon, cap_net_admin, cap_sys_resource, cap_sys_ptrace, cap_dac_read_search` (без `cap_sys_admin`); `kill -9` → systemd перезапускает, правила в ядре всё это время действуют; `systemd-analyze security` — **4.8 OK**. Перезагрузка: служба готова на 4,155 с — раньше `network-pre.target` (4,156 с) и NetworkManager (4,76 с); интерфейсы стенда, созданные позже (9,3 с), подключаются автоматически.
- **П9.4** — в `alerts.json` Wazuh: 100702 (запрет, ×61), 100710 (сканирование портов), 100721 (неудачный вход), 100722 (серия неудачных входов), 100723 (блокировка учётной записи), 100724 (вход), 100725 (изменение правил), 100726 (смена режима); те же тревоги — через syslog UDP 514 (42).
- **П9.5** — `apt remove`: программ tc в ядре 6 → 0, `/sys/fs/bpf/rubezh` удалён, сеть работает, настройки сохранены; `apt purge`: удалены `/etc/rubezh`, `/var/lib/rubezh`, `/var/log/rubezh`.

### Ошибки, найденные приёмкой, и исправления

1. **Ответы DHCP и пакеты IPv6 ND/RA считались транзитом** (`tc_ingress` относил к input только пакеты на адреса из `local_addrs`) → `forward policy drop` их отбрасывал, и **ноутбук не получал адрес по Wi-Fi при загрузке**. Исправлено: широковещательные/групповые (тип кадра и адреса 224.0.0.0/4, 255.255.255.255, ff00::/8) и пакеты, которые ядро не перешлёт (`bpf_fib_lookup` → `NOT_FWDED` / `FWD_DISABLED`), — входящие. Проверено: подключение Wi-Fi по DHCP при работающем фильтре.
2. **Правила с `iif "…"` для интерфейса, которого ещё нет при загрузке**, роняли восстановление → служба перезапускалась в цикле ~13 с без правил. Исправлено: при восстановлении отсутствующий интерфейс получает «несуществующий» номер, версия перекомпилируется, когда он появится; при ручном применении — по-прежнему ошибка (как в nft).
3. **Стендовые тесты этапов 2–8 через общий сокет меняли правила установленной службы.** Добавлена защита: при запущенной службе сценарии отказываются работать, запуск — через `tests/netns/run.sh`.
4. Wazuh: `action`, `srcuser` — статические поля (теги `<action>`, `<same_srcuser/>`); кириллица в условиях — только `type="pcre2"` (OS_Regex сравнивает побайтово); предекодер не разбирает заголовок RFC 5424 — добавлен `syslog_format = "bsd"` и декодер `rubezh`; BOM в syslog убран. Скрипт установки правил при ошибке проверки возвращает прежние настройки и не перезапускает менеджер.
5. Ускорен анализ затенения правил в оптимизаторе (проверка вложения отрезков одним проходом): применение 300 правил — с 0,49 до 0,20 с.
6. Связи tc с исчезнувшими интерфейсами служба убирает сама.

**Этап 9 принят.**
