# Этап 8. REST API и веб-интерфейс по макетам Claude Design

Основание: АРХИТЕКТУРА.md, раздел 7 (модуль `api`), 7.1 (таблица `users`), 7.2 (веб-интерфейс, 9 разделов), раздел 6 (режимы обучение / интерактивный / строгий). Макеты: «Рубеж UI mockups» (11 артбордов).

## 1. Требования

1. Служба поднимает HTTPS-сервер `https://127.0.0.1:8443` (адрес и порт — `rubezhd run --web АДРЕС:ПОРТ`); самоподписанный сертификат создаётся при первом запуске в `/var/lib/rubezh/tls/`. Интерфейс — статические файлы из пакета (`rubezh/web/`), без сборки и без внешних зависимостей (шрифты — системные, с запасными).
2. Вход: логин и пароль; пароли — `hashlib.scrypt` (стандартная библиотека; argon2 потребовал бы сторонний пакет); после **5 неудачных попыток вход блокируется на 15 минут** (на логин). Сессия — случайный токен в cookie `HttpOnly; Secure; SameSite=Strict`, срок 8 ч; запросы, меняющие состояние, требуют заголовок `X-Rubezh: 1` (защита от CSRF). Первый администратор: `rubezhd useradd ЛОГИН --role admin` (пароль — со стандартного ввода).
3. Роли: **admin** — всё; **operator** — запросы, чёрный список, разрыв соединений, просмотр; **viewer** — только просмотр. Каждое изменение — в журнал аудита с логином.
4. Режим работы (в ядре, `rz_config.flags`): **interactive** — ask спрашивает; **strict** — ask = drop без запроса; **learning** — ask = accept, событие пишется в журнал («обучение»).
5. Разделы интерфейса (по макетам): Вход, Обзор, Правила (текст .rbz + проверка + применение с подтверждением, история, откат), Соединения (conntrack, разрыв и блокировка), Приложения (программы, выходившие в сеть, решения), Запросы (карточки с обратным отсчётом, клавиши 1–4), Чёрный список, Журнал (события + аудит, фильтры, экспорт CSV), Настройки (режим, интерфейсы, пользователи). Обновление данных — опрос API раз в 2 с (вместо WebSocket: проще, без зависимостей, для одного оператора достаточно).
6. Вердикты обозначаются и цветом, и формой: ● разрешено `#5AA9FF`, ■ отброшено `#FF8A3D`, ▲ отклонено `#FFA261`, ◆ спросить `#B69CFF`.

## 2. API (JSON; ошибки — `{"error": "…"}` с кодом 4xx)

| Метод и путь | Роль | Ответ / тело |
|---|---|---|
| `POST /api/login` `{login, password}` | — | `{login, role}` + cookie; 401 / 429 (блокировка, `retry_after`) |
| `POST /api/logout` | любая | — |
| `GET /api/me` | любая | `{login, role}` |
| `GET /api/status` | любая | `{version, status, deadline, mode, xdp[], tc[], cgroup[], prompts, host, addrs[]}` |
| `GET /api/overview` | любая | `{hooks: {input\|forward\|output\|connect: {accept, drop, reject}}, xdp: {pass, drop_bl, drop_bad, drop_syn}, ct: {total, by_hook}, blacklist: N, series: [{t, accept, drop}] (60 точек по 5 с), top: [{ip, n, why}], events: [...последние 8]}` |
| `POST /api/mode` `{mode}` | admin | `{mode}` |
| `GET /api/rules` | любая | `{text, listing, version, status, deadline, warnings[], history[]}` |
| `POST /api/rules/check` `{text}` | любая | `{rules, warnings[]}` или `{error, line, col}` (400) |
| `POST /api/rules/apply` `{text, confirm, comment}` | admin | результат применения |
| `POST /api/rules/confirm`, `POST /api/rules/rollback` `{version?}` | admin | … |
| `GET /api/connections` | любая | `{conns: [{proto, hook, src, dst, state, tcp, pkts, bytes, age, idle, pid, prog}]}` |
| `POST /api/connections/kill` `{proto, src, dst, block}` | operator | удалить запись ct; `block` — источник в чёрный список |
| `GET /api/apps` | любая | `{apps: [{path, comm, users[], last, conns, allowed, blocked, decision}]}` |
| `GET /api/prompts` | любая | `{prompts: [...], ttl}` |
| `POST /api/prompts/<id>` `{action: allow\|deny, duration}` | operator | решение |
| `GET /api/decisions`, `DELETE /api/decisions/<id>` | любая / operator | |
| `GET /api/blacklist` | любая | `{items: [{net, expires, hits}]}` |
| `POST /api/blacklist` `{net, ttl, reason}`, `DELETE /api/blacklist?net=` | operator | |
| `GET /api/journal?kind=&verdict=&q=&limit=&after=` | любая | `{events: [...]}` |
| `GET /api/audit?limit=` | любая | `{audit: [...]}` |
| `GET /api/users`, `POST /api/users` `{login, password, role}`, `DELETE /api/users/<login>` | admin | |

## 3. Задачи

1. Режимы в ядре (`rz_config.flags`, `rz_ask`) и тест eBPF.
2. `users` (миграция 3), вход с блокировкой, сессии, роли; тесты без root.
3. `web.py`: HTTPS, маршруты API, статические файлы; тест через `http.client` с подменённым менеджером.
4. Интерфейс `rubezh/web/` (index.html, app.css, app.js) по макетам.
5. Стенд: служба с `--web`, проверка API `curl`-ом, скриншоты разделов (headless-браузер, если доступен).

## 4. Критерии приёмки

| № | Проверка | Ожидаемый результат |
|---|---|---|
| П8.1 | `pytest tests/store tests/web` | хеш паролей, блокировка после 5 попыток, роли (403), CSRF-заголовок, маршруты — PASS |
| П8.2 | `pytest tests/bpf` | режимы: strict — ask = drop без события; learning — ask = accept + событие |
| П8.3 | Стенд: `curl -k https://127.0.0.1:8443/api/...` | вход, статус, обзор, правила, применение с подтверждением, запросы, чёрный список работают; без cookie — 401 |
| П8.4 | Браузер (VS Code / Firefox на ноутбуке) | все 9 разделов открываются, данные живые, решение по запросу из интерфейса пропускает соединение |

## 5. Результаты (03.12.2026, ноутбук, ядро 7.0)

| № | Результат |
|---|---|
| П8.1 | `pytest tests/web tests/store tests/lang` — **62 passed** (11 новых: хеш scrypt с солью, блокировка после 5 неудач на 15 мин — в том числе для несуществующих логинов, истечение сессии через 8 ч, cookie HttpOnly/SameSite, 403 без `X-Rubezh`, роли viewer/operator/admin, правила/запросы/чёрный список/пользователи/журнал через HTTP, защита статики от `../`, точки графика) |
| П8.2 | `tests/bpf` — **29 passed** (2 новых): strict — ask = drop, событий нет, сохранённое «разрешить» не действует; learning — ask = accept, одно событие log с префиксом «обучение» (номер префикса `RZ_LOG_LEARN = 0xFFFFFFFF`) |
| П8.3 | `tests/netns/08-web.sh` — **все проверки пройдены**: сертификат создан (ключ 0600), TLS 1.2+; без cookie — 401; cookie `HttpOnly; Secure; SameSite=Strict`; POST без `X-Rubezh` — 403; ошибка в тексте правил — 400 со строкой; применение с подтверждением → pending → confirm, в истории автор и комментарий; запрос ask (10.20.0.2 → 2222) → «разрешить всегда» из API → соединение проходит; strict/learning на стенде; чёрный список блокирует и снимается; viewer — 403 на изменения; 5 неудачных входов → 429, `retry_after = 900` |
| П8.4 | Браузер Edge (Playwright) через SSH-туннель к `127.0.0.1:8443` ноутбука: вход (неверный пароль — сообщение), все 8 разделов с живыми данными (скриншоты при 1440 и 1000 px), запрос на порт 2222 → кнопка «Разрешить всегда» в интерфейсе → `curl` из wan: до решения 000, после — **200**. Ошибок JavaScript нет (в консоли только ожидаемые 401 до входа) |

Решения и особенности:
- Пароль первого администратора — `rubezhd useradd ЛОГИН --role admin` со стандартного ввода; также `passwd`, `userdel`, `users`, `rubezhd mode [interactive|learning|strict]`.
- Сессии хранятся в памяти службы (перезапуск — повторный вход); счётчики неудач — в таблице `users` (миграция 3).
- `http.server` вызывает `getfqdn()` при запуске — в `WebServer.server_bind` это убрано (урок этапа 7); TLS-рукопожатие выполняется в потоке обработчика, а не в принимающем.
- Решения оператора действуют и в режиме обучения (обучение заменяет только *отсутствие* решения); в строгом режиме решения не применяются.
- Интерфейс: чистые HTML/CSS/JS без сборки и внешних ресурсов, CSP `default-src 'self'`; демо-режим `index.html?demo` (встроенные данные — для скриншотов в записку).

Найдено при испытаниях: listing службы пишет счётчики как `# пакетов N, байт M` — разбор в интерфейсе дополнен; таблица соединений не помещалась при 1440 px — сокращена кнопка «Блок».

Ограничения (для записки): отброшенный политикой SYN тоже оставляет запись conntrack (SYN_SENT, до 120 с) — в nf_conntrack запись подтверждается только после принятия пакета; доработка — создавать запись после вердикта accept. Обновление данных — опрос раз в 2 с, не WebSocket.

**Этап 8 принят.**
