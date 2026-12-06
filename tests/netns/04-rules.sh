#!/usr/bin/env bash
# Этап 4 на стенде rubezh-lab (П4.6): правила в байт-коде собственной ВМ.
# Набор правил — `rubezhd rules demo`:
#   wan → ноутбук: только ping (2/с) и HTTP 8080; lan → wan транзитом: только ICMP.
# Запуск из корня проекта:  sudo tests/netns/04-rules.sh
set -u
cd "$(dirname "$0")/../.."
R=./bin/rubezhd
FAIL=0
ok()  { echo "  ✔ $*"; }
bad() { echo "  ✘ $*"; FAIL=1; }
hits() { $R rules dump | awk -v c="$1" -v n="#$2" '$1==c && $2==n { print $3 }'; }
MON=$(mktemp)

[[ $EUID -eq 0 ]] || { echo "нужен root"; exit 1; }
if [[ -z ${RZ_GUARD_OK:-} ]] && systemctl is-active --quiet rubezhd; then
	echo "работает служба rubezhd из пакета — сценарий изменил бы её правила; запускайте: tests/netns/run.sh $(basename "$0")"
	exit 2
fi
ip link show rz-wan >/dev/null 2>&1 || rubezh-lab up
for i in rz-lan rz-wan; do $R tc detach -i $i >/dev/null 2>&1; done

cleanup() {
	$R rules flush >/dev/null 2>&1
	for i in rz-lan rz-wan; do $R tc detach -i $i >/dev/null 2>&1; done
	kill ${SRV:-} ${MP:-} 2>/dev/null
	rm -f "$MON"
}
trap cleanup EXIT

echo "== подключение tc и применение набора правил"
$R tc attach -i rz-lan && $R tc attach -i rz-wan || exit 1
$R ct flush >/dev/null
# RULES_CMD — чем применять правила (этап 5 подставляет «rbz -f examples/lab.rbz»)
${RULES_CMD:-$R rules demo} || exit 1
${SHOW_CMD:-$R rules show} | sed 's/^/    /'

timeout 30 $R monitor --timeout 25 >"$MON" 2>&1 &
MP=$!
python3 -m http.server 8080 --bind 10.20.0.1 >/dev/null 2>&1 &
SRV=$!
python3 -m http.server 9090 --bind 10.20.0.1 >/dev/null 2>&1 &
SRV="$SRV $!"
sleep 1

echo "== input: HTTP 8080 из wan разрешён"
code=$(ip netns exec wan curl -s -m 3 -o /dev/null -w "%{http_code}" http://10.20.0.1:8080/)
[[ $code == 200 ]] && ok "HTTP 8080 → $code" || bad "HTTP 8080 → $code"

echo "== input: порт 9090 из wan закрыт (политика drop + log IN-DROP)"
code=$(ip netns exec wan curl -s -m 2 -o /dev/null -w "%{http_code}" http://10.20.0.1:9090/)
[[ $code == 000 ]] && ok "9090 не отвечает (код $code)" || bad "9090 ответил: $code"

echo "== input: ping из wan ограничен 2/с"
# 10 отдельных ping (у каждого свой идентификатор → каждый — новое соединение ct=new);
# повторы внутри одного ping были бы ct=established и принимались первым правилом, как в nft
n=$(for k in $(seq 10); do ip netns exec wan ping -c 1 -W 1 10.20.0.1 >/dev/null 2>&1 && echo 1 & done; wait)
n=$(echo -n "$n" | grep -c 1)
echo "    получено ответов: $n из 10 одновременных запросов"
(( n >= 2 && n <= 4 )) && ok "лимит работает" || bad "лимит: $n ответов"

echo "== forward: из lan в wan проходит только ICMP"
ip netns exec lan ping -c 3 -i 0.2 -q 10.20.0.2 >/dev/null && ok "ping lan → wan" || bad "ping lan → wan"
ip netns exec wan timeout 5 python3 tests/netns/httpd.py 10.20.0.2 8081 >/dev/null 2>&1 &
sleep 1
[[ $(curl -s -m 2 -o /dev/null -w "%{http_code}" http://10.20.0.2:8081/) == 200 ]] 	&& ok "сервер wan:8081 доступен с ноутбука (output accept)" || bad "сервер wan:8081 не запустился"
code=$(ip netns exec lan curl -s -m 2 -o /dev/null -w "%{http_code}" http://10.20.0.2:8081/)
[[ $code == 000 ]] && ok "TCP lan → wan:8081 заблокирован" || bad "TCP lan → wan:8081: $code"

echo "== счётчики правил"
$R rules dump | sed 's/^/    /'
(( $(hits input 4) >= 1 )) && ok "правило «tcp dport 8080 accept» сработало" || bad "счётчик 8080"
(( $(hits input 3) == n )) && ok "правило ping: $n совпадений = принятым" || bad "счётчик ping: $(hits input 3) ≠ $n"
(( $(hits forward 1) == 1 )) && ok "правило ICMP forward: 1 (новое соединение)" || bad "ICMP forward: $(hits forward 1)"
(( $(hits forward 0) >= 5 )) && ok "остальные 5 пакетов ping — ct established" || bad "forward established: $(hits forward 0)"
(( $(hits fwd_audit 0) >= 1 )) && ok "jump fwd_audit → counter" || bad "fwd_audit: $(hits fwd_audit 0)"

echo "== события (rubezhd monitor)"
sleep 1
kill $MP 2>/dev/null; wait $MP 2>/dev/null
sed 's/^/    /' "$MON" | head -20
grep -q "IN-DROP.*:9090" "$MON" && ok "событие IN-DROP для 9090" || bad "нет события IN-DROP :9090"
grep -q "FWD-DROP.*:8081" "$MON" && ok "событие FWD-DROP для 8081" || bad "нет события FWD-DROP :8081"

[[ -n ${KEEP_RULES:-} ]] && { trap - EXIT; for p in ${SRV:-} ${MP:-}; do kill $p 2>/dev/null; done; rm -f "$MON"
	[[ $FAIL -eq 0 ]] && echo "СЦЕНАРИЙ 04: ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ" || echo "СЦЕНАРИЙ 04: ЕСТЬ ОШИБКИ"; exit $FAIL; }

echo "== снятие правил: всё снова разрешено"
$R rules flush >/dev/null
code=$(ip netns exec wan curl -s -m 2 -o /dev/null -w "%{http_code}" http://10.20.0.1:9090/)
[[ $code == 200 ]] && ok "9090 после flush → $code" || bad "9090 после flush → $code"

[[ $FAIL -eq 0 ]] && echo "ЭТАП 4: ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ" || echo "ЭТАП 4: ЕСТЬ ОШИБКИ"
exit $FAIL
