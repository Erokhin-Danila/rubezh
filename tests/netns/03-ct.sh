#!/usr/bin/env bash
# Этап 3 на стенде rubezh-lab: conntrack для input / forward / output.
# Запуск из корня проекта:  sudo tests/netns/03-ct.sh [--wlo1]
set -u
cd "$(dirname "$0")/../.."
R=./bin/rubezhd
FAIL=0
ok()  { echo "  ✔ $*"; }
bad() { echo "  ✘ $*"; FAIL=1; }
cnt() { $R stats | awk -v n="$1" 'index($0, n) { print $(NF-3) }'; }
ctl() { $R ct list; }

[[ $EUID -eq 0 ]] || { echo "нужен root"; exit 1; }
if [[ -z ${RZ_GUARD_OK:-} ]] && systemctl is-active --quiet rubezhd; then
	echo "работает служба rubezhd из пакета — сценарий изменил бы её правила; запускайте: tests/netns/run.sh $(basename "$0")"
	exit 2
fi
ip link show rz-wan >/dev/null 2>&1 || rubezh-lab up
for i in rz-lan rz-wan; do $R tc detach -i $i >/dev/null 2>&1; done

echo "== подключение tc к rz-lan и rz-wan"
$R tc attach -i rz-lan && $R tc attach -i rz-wan || exit 1
$R addrs | sed 's/^/    /'

echo "== input: HTTP-запрос из wan к ноутбуку (10.20.0.1:8080)"
python3 -m http.server 8080 --bind 10.20.0.1 >/dev/null 2>&1 &
SRV=$!
sleep 1
ip netns exec wan curl -s -o /dev/null -w "    HTTP %{http_code}\n" http://10.20.0.1:8080/
kill $SRV 2>/dev/null
line=$(ctl | awk '$1=="tcp" && $2=="input" && $4=="10.20.0.1:8080"')
echo "    $line"
[[ -n $line ]] && ok "запись TCP input есть" || bad "нет записи TCP input"
[[ $line == *TIME_WAIT* || $line == *CLOSE* ]] && ok "автомат TCP дошёл до закрытия" || bad "автомат TCP: $line"
[[ $line == *established* ]] && ok "состояние established (виден ответ)" || bad "нет established"

echo "== forward: ping из lan (10.10.0.2) в wan (10.20.0.2)"
f0=$(cnt "транзит")
ip netns exec lan ping -c 3 -i 0.2 -q 10.20.0.2 >/dev/null && ok "ping lan → wan проходит" || bad "ping lan → wan"
f1=$(cnt "транзит")
line=$(ctl | awk '$1=="icmp" && $2=="forward" && index($3,"10.10.0.2:")')
echo "    $line"
[[ $line == *" 3/3 "* ]] && ok "ICMP forward: 3 запроса / 3 ответа" || bad "ICMP forward: $line"
(( f1 - f0 == 6 )) && ok "счётчик транзита +6 (каждый пакет учтён один раз)" || bad "счётчик транзита +$((f1 - f0)), ожидалось 6"

echo "== output: ping с ноутбука в wan"
ping -c 2 -i 0.2 -q 10.20.0.2 >/dev/null
line=$(ctl | awk '$1=="icmp" && $2=="output" && index($3,"10.20.0.1:")')
echo "    $line"
[[ $line == *" 2/2 "* ]] && ok "ICMP output: 2/2" || bad "ICMP output: $line"

if [[ ${1:-} == --wlo1 ]]; then
	echo "== П3.7 tc на wlo1 при активной SSH-сессии"
	$R tc attach -i wlo1
	# вывод в сессию — это и есть трафик SSH, который должен быть подхвачен
	for i in 1 2 3; do echo "    сессия жива: $i"; sleep 1; done
	# первый увиденный пакет SSH может быть и входящим, и исходящим (ответ ноутбука)
	line=$(ctl | awk '$1=="tcp" && (index($3,":22") || index($4,":22"))' | head -1)
	ctl | awk 'NR==1 || ($1=="tcp" && (index($3,":22") || index($4,":22")))' | sed 's/^/    /'
	[[ $line == *"established*"* ]] && ok "SSH-сессия подхвачена и не прервана" || bad "SSH: $line"
	$R tc detach -i wlo1
fi

echo "== итог"
$R stats | grep -E "TC|ct:" | sed 's/^/    /'
for i in rz-lan rz-wan; do $R tc detach -i $i >/dev/null; done
[[ $FAIL -eq 0 ]] && echo "ЭТАП 3: ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ" || echo "ЭТАП 3: ЕСТЬ ОШИБКИ"
exit $FAIL
