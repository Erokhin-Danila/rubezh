#!/usr/bin/env bash
# Этап 5 на стенде rubezh-lab: правила из файла .rbz (П5.5, П5.6).
# Запуск из корня проекта:  sudo tests/netns/05-rbz.sh
set -u
cd "$(dirname "$0")/../.."
R=./bin/rubezhd
B=./bin/rbz
FAIL=0
ok()  { echo "  ✔ $*"; }
bad() { echo "  ✘ $*"; FAIL=1; }
cnt() { $R stats | awk -v n="$1" 'index($0, n) { print $(NF-3) }'; }
curl_code() { ip netns exec wan curl -s -m 2 -o /dev/null -w "%{http_code}" "$1"; }

[[ $EUID -eq 0 ]] || { echo "нужен root"; exit 1; }
if [[ -z ${RZ_GUARD_OK:-} ]] && systemctl is-active --quiet rubezhd; then
	echo "работает служба rubezhd из пакета — сценарий изменил бы её правила; запускайте: tests/netns/run.sh $(basename "$0")"
	exit 2
fi

echo "== П5.1–П5.4: проверка файла без применения"
$B -c -f examples/lab.rbz || bad "rbz -c"
echo "== ошибка в файле — понятное сообщение с номером строки"
printf 'table inet t {\n  chain input { hook input; policy drop;\n    tcp dport @nope accept\n  }\n}\n' > /tmp/bad.rbz
$B -c -f /tmp/bad.rbz 2>&1 | sed 's/^/    /'
$B -c -f /tmp/bad.rbz >/dev/null 2>&1 && bad "ошибка не обнаружена" || ok "ошибка обнаружена"

echo "== П5.5: сценарий этапа 4 на правилах из examples/lab.rbz"
KEEP_RULES=1 RULES_CMD="$B -f examples/lab.rbz" SHOW_CMD="$B list ruleset -a" tests/netns/04-rules.sh \
	| sed 's/^/  /' || FAIL=1
for i in rz-lan rz-wan; do $R tc attach -i $i >/dev/null 2>&1; done

echo "== П5.5: rbz add / delete"
python3 -m http.server 9090 --bind 10.20.0.1 >/dev/null 2>&1 &
SRV=$!
sleep 1
[[ $(curl_code http://10.20.0.1:9090/) == 000 ]] && ok "9090 закрыт" || bad "9090 открыт до add"
$B add rule inet rubezh input tcp dport 9090 counter accept
[[ $(curl_code http://10.20.0.1:9090/) == 000 ]] && ok "add в конец: после «log … drop» правило не срабатывает" \
	|| bad "add в конец сработал"
$B insert rule inet rubezh input position 5 tcp dport 9090 counter accept
[[ $(curl_code http://10.20.0.1:9090/) == 200 ]] && ok "insert перед handle 5 открыл 9090" || bad "insert не открыл 9090"
$B list chain inet rubezh input -a | sed 's/^/    /'
for h in $($B list chain input -a | awk '/dport 9090/ { print $NF }'); do $B delete rule inet rubezh input handle $h; done
[[ $(curl_code http://10.20.0.1:9090/) == 000 ]] && ok "delete снова закрыл 9090" || bad "9090 открыт после delete"
kill $SRV 2>/dev/null

echo "== П5.6: ранняя цепочка → XDP (чёрный список)"
$R xdp attach -i rz-wan >/dev/null
$R blacklist list | sed 's/^/    /'
ip netns exec wan ip addr add 10.20.0.66/24 dev eth0 2>/dev/null
b0=$(cnt "чёрный список")
ip netns exec wan ping -c 3 -W 1 -I 10.20.0.66 -q 10.20.0.1 >/dev/null 2>&1 && bad "ping с 10.20.0.66 прошёл" \
	|| ok "ping с адреса из @blacklist не проходит"
b1=$(cnt "чёрный список")
(( b1 - b0 >= 3 )) && ok "отброшено в XDP: $((b1 - b0))" || bad "счётчик XDP чёрного списка: +$((b1 - b0))"
ip netns exec wan ip addr del 10.20.0.66/24 dev eth0
$R stats | grep -i "SYN-лимит" | sed 's/^/    /'
$R stats | grep -q "SYN-лимит: 200/с, запас 400" && ok "SYN-лимит 200/с из правила" || bad "SYN-лимит не применён"

echo "== уборка"
$B flush ruleset
$R blacklist del 10.20.0.66/32 >/dev/null; $R blacklist del 203.0.113.0/24 >/dev/null
$R synlimit 0 >/dev/null
$R xdp detach -i rz-wan >/dev/null
for i in rz-lan rz-wan; do $R tc detach -i $i >/dev/null; done
[[ $FAIL -eq 0 ]] && echo "ЭТАП 5: ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ" || echo "ЭТАП 5: ЕСТЬ ОШИБКИ"
exit $FAIL
