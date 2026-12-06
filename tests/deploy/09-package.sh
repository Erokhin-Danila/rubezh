#!/usr/bin/env bash
# Этап 9 на ноутбуке-стенде: установка пакета, служба systemd, экспорт в Wazuh (П9.2–П9.4).
# Запуск (root):  tests/deploy/09-package.sh dist/rubezh_X_amd64.deb
# Интерфейсы фильтра — RZ_IFACES (по умолчанию wlo1, стенд rubezh-lab и rz-ext), правила — RZ_RULES.
# «Внешний узел» — пространство имён ext (10.30.0.2) за veth rz-ext (10.30.0.1); интерфейс создаётся
# ПОСЛЕ запуска службы — проверка автоподключения появившегося интерфейса.
# Пароль администратора веба — RZ_WPASS (или случайный), в файлы не пишется.
set -u
DEB=$(readlink -f "${1:?укажите .deb}")
HERE=$(dirname "$(readlink -f "$0")")
IFACES=${RZ_IFACES:-wlo1,rz-lan,rz-wan,rz-ext}
RULES=${RZ_RULES:-$HERE/fw-laptop.rbz}
FAIL=0
ok()  { echo "  ✔ $*"; }
bad() { echo "  ✘ $*"; FAIL=1; }
APW=${RZ_WPASS:-$(head -c 12 /dev/urandom | base64)}
URL=https://127.0.0.1:8443
ALERTS=/var/ossec/logs/alerts/alerts.json
ext() { ip netns exec ext "$@"; }
probe() { ext timeout "${2:-2}" bash -c "exec 3<>/dev/tcp/10.30.0.1/$1" 2>/dev/null && echo open || echo closed; }
alert() { tail -n "${2:-4000}" $ALERTS | grep -c "\"id\":\"$1\""; }
[[ $EUID -eq 0 ]] || { echo "нужен root"; exit 1; }

echo "== П9.2: установка пакета"
dpkg -s rubezh >/dev/null 2>&1 && { systemctl stop rubezhd 2>/dev/null; apt-get purge -y rubezh >/dev/null; }
if [[ -e /var/lib/rubezh/rubezh.db ]]; then    # БД стендовых тестов прежних этапов (путь по умолчанию)
	B=/var/backups/rubezh-db-$(date +%Y%m%d-%H%M%S)
	mv /var/lib/rubezh "$B"
	echo "    прежняя /var/lib/rubezh перенесена в $B"
fi
dpkg-deb -f "$DEB" Depends | sed 's/^/    зависимости: /'
dpkg-deb -f "$DEB" Depends | grep -Eq "clang|llvm|linux-headers|gcc" && bad "в зависимостях компилятор" || ok "без компилятора и заголовков ядра"
apt-get install -y "$DEB" 2>&1 | sed -n '/«Рубеж» установлен/,/Wazuh:/p' | sed 's/^/    /'
dpkg -s rubezh | grep -q "Status: install ok installed" && ok "пакет установлен ($(dpkg -s rubezh | sed -n 's/^Version: //p'))" || bad "установка"
[[ $(dpkg-query -W -f='${Conffiles}' rubezh | grep -c /etc/) == 3 ]] && ok "conffiles: 3 файла в /etc" || bad "conffiles"
systemctl is-active --quiet rubezhd && bad "служба запустилась сама" || ok "служба не запущена до настройки"
[[ $(stat -c %a /var/lib/rubezh) == 700 ]] && ok "/var/lib/rubezh 0700" || bad "права /var/lib/rubezh"

echo "== Настройка: интерфейсы, правила стенда, экспорт (файл + syslog), администратор"
TC=$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1].split(","), ensure_ascii=False))' "$IFACES")
sed -i "s/^tc = \[\].*/tc = $TC/; s|^syslog = \"\".*|syslog = \"udp://127.0.0.1:514\"|; s|^syslog_format = .*|syslog_format = \"bsd\"|" /etc/rubezh/rubezhd.toml
grep -E "^(tc|syslog|syslog_format) =" /etc/rubezh/rubezhd.toml | sed 's/^/    /'
ip link show rz-lan >/dev/null 2>&1 || rubezh-lab up >/dev/null 2>&1
cp "$RULES" /etc/rubezh/rules.rbz
rbz check /etc/rubezh/rules.rbz | sed 's/^/    /'
echo "$APW" | rubezhd useradd admin --role admin

echo "== Wazuh: правила «Рубежа», localfile, приём syslog"
if [[ -x /var/ossec/bin/wazuh-analysisd ]]; then
	if /usr/share/rubezh/wazuh/install-wazuh-rules.sh --syslog 127.0.0.1 > /tmp/rz-wazuh.txt 2>&1; then
		sed 's/^/    /' /tmp/rz-wazuh.txt
		systemctl is-active --quiet wazuh-manager && ok "wazuh-manager перезапущен с правилами 1007xx" || bad "wazuh-manager"
	else
		sed 's/^/    /' /tmp/rz-wazuh.txt; bad "правила Wazuh не установлены"
	fi
else
	bad "Wazuh не установлен"
fi
START_LINES=$(wc -l < $ALERTS 2>/dev/null || echo 0)

echo "== П9.3: служба systemd"
T0=$(date +%s.%N)
systemctl enable --now rubezhd
T1=$(date +%s.%N)
systemctl is-active --quiet rubezhd && ok "active (running) через $(LC_NUMERIC=C printf %.1f "$(echo "$T1 - $T0" | bc)") с (Type=notify — после готовности)" || bad "служба не запустилась"
systemctl show rubezhd -p Type -p WatchdogUSec -p StatusText | sed 's/^/    /'
PID=$(systemctl show rubezhd -p MainPID --value)
CAPS=$(capsh --decode="$(awk '/CapEff/ {print $2}' /proc/$PID/status)" | cut -d= -f2)
echo "    CapEff: $CAPS"
WANT="cap_dac_read_search,cap_sys_ptrace,cap_net_admin,cap_sys_resource,cap_perfmon,cap_bpf"
[[ $(tr , '\n' <<<"$CAPS" | sort | paste -sd,) == $(tr , '\n' <<<"$WANT" | sort | paste -sd,) ]] \
	&& ok "права процесса — ровно заданный набор, без cap_sys_admin" || bad "права: $CAPS"
journalctl -u rubezhd -b --no-pager -o cat | grep -E "первый запуск|экспорт:|веб-интерфейс|нет — tc" | sed 's/^/    журнал: /'

echo "== Интерфейс, появившийся после запуска (rz-ext)"
ip netns del ext 2>/dev/null; ip link del rz-ext 2>/dev/null
ip netns add ext
ip link add rz-ext type veth peer name ext0 netns ext
ip addr add 10.30.0.1/24 dev rz-ext; ip link set rz-ext up
ext ip addr add 10.30.0.2/24 dev ext0; ext ip link set ext0 up; ext ip link set lo up
for _ in $(seq 20); do rubezhd stats 2>/dev/null | grep -q "rz-ext" && break; sleep 0.5; done
rubezhd stats | head -1 | sed 's/^/    /'
rubezhd stats | head -1 | grep -q rz-ext && ok "tc подключены к rz-ext автоматически" || bad "rz-ext не подключён"
[[ $(probe 22) == open ]] && ok "ext → 22 открыт" || bad "ext → 22"
[[ $(probe 9999 1) == closed ]] && ok "ext → 9999 отброшен (policy drop)" || bad "ext → 9999"

echo "== Падение службы: перезапуск systemd, фильтр всё время работает"
N0=$(systemctl show rubezhd -p NRestarts --value)
kill -9 "$PID"
sleep 0.3
[[ $(probe 9999 1) == closed && $(probe 22) == open ]] && ok "служба убита — правила в ядре действуют" || bad "фильтр пропал"
for _ in $(seq 40); do systemctl is-active --quiet rubezhd && [[ $(systemctl show rubezhd -p MainPID --value) != "$PID" ]] && break; sleep 0.5; done
N1=$(systemctl show rubezhd -p NRestarts --value)
systemctl is-active --quiet rubezhd && (( N1 > N0 )) && ok "перезапущена systemd (NRestarts $N0 → $N1)" || bad "нет перезапуска"
journalctl -u rubezhd -b --no-pager -o cat | grep "восстановлена версия" | tail -1 | sed 's/^/    журнал: /'

echo "== Оценка изоляции"
systemd-analyze security rubezhd --no-pager 2>/dev/null | tail -1 | sed 's/^/    /'

echo "== П9.4: события и аудит → Wazuh"
for p in $(seq 20001 20030); do probe $p 0.3 >/dev/null; done          # 30 запрещённых соединений
curl -sk -o /dev/null -c /tmp/rz.jar -H "X-Rubezh: 1" -H "Content-Type: application/json" \
	--data "{\"login\":\"admin\",\"password\":\"$APW\"}" $URL/api/login
curl -sk -o /dev/null -b /tmp/rz.jar -H "X-Rubezh: 1" -H "Content-Type: application/json" \
	--data '{"mode":"learning"}' $URL/api/mode
curl -sk -o /dev/null -b /tmp/rz.jar -H "X-Rubezh: 1" -H "Content-Type: application/json" \
	--data '{"mode":"interactive"}' $URL/api/mode
for i in 1 2 3 4 5; do
	curl -sk -o /dev/null -H "X-Rubezh: 1" -H "Content-Type: application/json" \
		--data '{"login":"admin","password":"неверный"}' $URL/api/login
done
rbz -f /etc/rubezh/rules.rbz >/dev/null && ok "правила применены через rbz (аудит «применение»)" || bad "rbz -f"
rm -f /tmp/rz.jar
sleep 1
E=$(wc -l < /var/log/rubezh/events.json)
(( E > 30 )) && ok "файл экспорта: $E записей" || bad "файл экспорта: $E"
grep -c '"type":"audit"' /var/log/rubezh/events.json | sed 's/^/    из них аудит: /'
echo "    ждём Wazuh (анализ раз в несколько секунд)…"
for _ in $(seq 60); do [[ $(alert 100723) -ge 1 && $(alert 100725) -ge 1 ]] && break; sleep 1; done
NEW=$(( $(wc -l < $ALERTS) - START_LINES ))
for id in 100702 100710 100721 100722 100723 100724 100725 100726; do
	n=$(alert $id $NEW)
	d=$(tail -n $NEW $ALERTS | grep "\"id\":\"$id\"" | tail -1 | python3 -c 'import json,sys; print(json.loads(sys.stdin.read() or "{}").get("rule",{}).get("description",""))')
	(( n > 0 )) && ok "Wazuh $id ×$n: $d" || bad "нет срабатываний правила $id"
done
SYS=$(tail -n $NEW $ALERTS | grep '"id":"1007' | grep -vc 'events.json')
(( SYS > 0 )) && ok "через syslog UDP 514: $SYS тревог" || bad "через syslog тревог нет"
ip netns del ext 2>/dev/null; ip link del rz-ext 2>/dev/null

[[ $FAIL == 0 ]] && echo "ИТОГ: все проверки пройдены" || echo "ИТОГ: есть ошибки"
exit $FAIL
