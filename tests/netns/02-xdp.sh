#!/usr/bin/env bash
# Этап 2 на стенде rubezh-lab: ns wan (10.20.0.2) → ноутбук (rz-wan, 10.20.0.1).
# Запуск из корня проекта:  sudo tests/netns/02-xdp.sh
set -u
cd "$(dirname "$0")/../.."
R=./bin/rubezhd
IF=rz-wan
FAIL=0
ok()  { echo "  ✔ $*"; }
bad() { echo "  ✘ $*"; FAIL=1; }
cnt() { $R stats | awk -v n="$1" 'index($0, n) { print $(NF-3) }'; }
W() { ip netns exec wan "$@"; }

[[ $EUID -eq 0 ]] || { echo "нужен root"; exit 1; }
if [[ -z ${RZ_GUARD_OK:-} ]] && systemctl is-active --quiet rubezhd; then
	echo "работает служба rubezhd из пакета — сценарий изменил бы её правила; запускайте: tests/netns/run.sh $(basename "$0")"
	exit 2
fi
ip link show "$IF" >/dev/null 2>&1 || rubezh-lab up

echo "== подключение"
$R xdp detach -i "$IF" >/dev/null 2>&1
out=$($R xdp attach -i "$IF") || { echo "$out"; exit 1; }
echo "  $out"
[[ $out == *driver* ]] && ok "родной режим XDP на veth" || bad "режим не driver"

echo "== П2.7 чёрный список"
W ping -c 3 -i 0.2 -W 1 -q 10.20.0.1 >/dev/null && ok "ping до добавления проходит" || bad "ping не проходит без списка"
b0=$(cnt "отброшено, чёрный список")
$R blacklist add 10.20.0.2 >/dev/null
W ping -c 3 -i 0.2 -W 1 -q 10.20.0.1 >/dev/null && bad "ping прошёл при адресе в списке" || ok "ping из списка: 100 % потерь"
b1=$(cnt "отброшено, чёрный список")
(( b1 - b0 >= 3 )) && ok "счётчик чёрного списка +$((b1 - b0))" || bad "счётчик чёрного списка +$((b1 - b0))"
$R blacklist list | sed 's/^/    /'
$R blacklist del 10.20.0.2 >/dev/null
W ping -c 3 -i 0.2 -W 1 -q 10.20.0.1 >/dev/null && ok "после удаления ping проходит" || bad "после удаления ping не проходит"

echo "== П2.8 SYN-флуд, лимит 100/с, запас 100, 3 с"
$R synlimit 100 100 >/dev/null
t0=$(cnt "XDP: всего"); s0=$(cnt "отброшено, SYN-лимит")
W timeout 3 hping3 -S -p 80 --flood -q 10.20.0.1 >/dev/null 2>&1
t1=$(cnt "XDP: всего"); s1=$(cnt "отброшено, SYN-лимит")
sent=$((t1 - t0)); dropped=$((s1 - s0)); passed=$((sent - dropped))
echo "    отправлено $sent, отброшено $dropped, пропущено $passed (ожидалось ≈ 100 + 100·3 = 400)"
(( dropped > 0 && passed >= 300 && passed <= 550 )) && ok "SYN-лимит работает" || bad "SYN-лимит: пропущено $passed"
$R synlimit 0 >/dev/null

echo "== П2.9 сканирования NULL и Xmas"
for scan in -sN -sX; do
	d0=$(cnt "отброшено, битые")
	W nmap $scan -Pn -n -p 1-200 --max-retries 0 10.20.0.1 >/dev/null 2>&1
	d1=$(cnt "отброшено, битые")
	(( d1 - d0 >= 200 )) && ok "nmap $scan: отброшено как битые $((d1 - d0))" || bad "nmap $scan: битых +$((d1 - d0))"
done

echo "== итог"
$R stats | sed 's/^/    /'
$R xdp detach -i "$IF" >/dev/null
[[ $FAIL -eq 0 ]] && echo "ЭТАП 2: ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ" || echo "ЭТАП 2: ЕСТЬ ОШИБКИ"
exit $FAIL
