#!/usr/bin/env bash
# Этап 7 на стенде rubezh-lab: правила по программам (cgroup), ask, reject (П7.4–П7.8).
# Запуск из корня проекта:  sudo tests/netns/07-app.sh
set -u
export LC_NUMERIC=C      # десятичная точка в date и awk
cd "$(dirname "$0")/../.."
R=./bin/rubezhd
B=./bin/rbz
DB=/tmp/rubezh-test7.db
LOG=/tmp/rubezh-test7.log
FAIL=0
ok()  { echo "  ✔ $*"; }
bad() { echo "  ✘ $*"; FAIL=1; }
# подключение python3 к 10.20.0.2:8081; печатает ok / EPERM / ошибку
pyconn() { $1 python3 -c '
import socket, sys
try:
    socket.create_connection(("10.20.0.2", 8081), 3).close(); print("ok")
except PermissionError: print("EPERM")
except OSError as e: print(type(e).__name__)'; }
prompt_id() { $B prompts | awk -v p="$1" 'index($0, p) { gsub(/[][]/, "", $1); print $1; exit }'; }

[[ $EUID -eq 0 ]] || { echo "нужен root"; exit 1; }
if [[ -z ${RZ_GUARD_OK:-} ]] && systemctl is-active --quiet rubezhd; then
	echo "работает служба rubezhd из пакета — сценарий изменил бы её правила; запускайте: tests/netns/run.sh $(basename "$0")"
	exit 2
fi
ip link show rz-wan >/dev/null 2>&1 || rubezh-lab up
for i in rz-lan rz-wan; do $R tc detach -i $i >/dev/null 2>&1; done
$R cgroup detach >/dev/null 2>&1
rm -f $DB $DB-wal $DB-shm $LOG

cleanup() {
	kill ${PID:-} ${SRV:-} 2>/dev/null
	wait ${PID:-} 2>/dev/null
	$R cgroup detach >/dev/null 2>&1
	for i in rz-lan rz-wan; do $R tc detach -i $i >/dev/null 2>&1; done
	rm -f $DB $DB-wal $DB-shm
}
trap cleanup EXIT

python3 -m http.server 2222 --bind 10.20.0.1 >/dev/null 2>&1 &
SRV=$!
python3 -m http.server 9091 --bind 10.20.0.1 >/dev/null 2>&1 &
SRV="$SRV $!"
ip netns exec wan python3 tests/netns/httpd.py 10.20.0.2 8081 >/dev/null 2>&1 &
SRV="$SRV $!"
ip netns exec wan python3 tests/netns/httpd.py 10.20.0.2 9093 >/dev/null 2>&1 &
SRV="$SRV $!"

$R run --tc rz-lan,rz-wan --cgroup --db $DB >>$LOG 2>&1 &
PID=$!
for _ in $(seq 50); do $B status 2>/dev/null | grep -q "работает" && break; sleep 0.1; done
$B -f examples/app.rbz
$B status | sed 's/^/    /'
sleep 0.5

echo "== П7.4: правила по программам"
c=$(curl -s -m 3 -o /dev/null -w "%{http_code}" http://10.20.0.2:8081/)
[[ $c == 200 ]] && ok "curl (app path accept) → $c" || bad "curl → $c"
out=$(wget -q -T 3 -t 1 -O /dev/null http://10.20.0.2:8081/ 2>&1; echo "код $?")
echo "    wget: $out"
[[ $out == *"код 4"* ]] && ok "wget (app path … drop) не может подключиться" || bad "wget прошёл"
r=$(pyconn "sudo -u nobody"); [[ $r == EPERM ]] && ok "python3 от nobody — EPERM (app user)" || bad "nobody: $r"

echo "== П7.5: app unknown ask → запрос → разрешить"
r=$(pyconn ""); [[ $r == EPERM ]] && ok "неизвестная программа: первая попытка — EPERM" || bad "python3: $r"
sleep 0.5
$B prompts | sed 's/^/    /'
N=$(prompt_id "хочет подключиться к 10.20.0.2:8081")
[[ -n $N ]] && ok "запрос $N: $(realpath /usr/bin/python3) → 10.20.0.2:8081" || bad "запроса нет"
$B allow "$N" --always
r=$(pyconn ""); [[ $r == ok ]] && ok "после «разрешить всегда» подключение проходит" || bad "после allow: $r"
r=$(pyconn "sudo -u nobody"); [[ $r == EPERM ]] && ok "правило app user (выше в цепочке) по-прежнему действует" \
	|| bad "nobody после allow: $r"

echo "== П7.6: запретить — повторных запросов нет"
out=$(nc -z -w 2 10.20.0.2 8081 2>&1; echo "код $?"); echo "    nc: $out"
sleep 0.5
N=$($B prompts | awk '/nc/ { gsub(/[][]/, "", $1); print $1; exit }')
[[ -n $N ]] && { $B deny "$N"; ok "запрос nc отклонён (всегда)"; } || bad "нет запроса от nc"
nc -z -w 2 10.20.0.2 8081 >/dev/null 2>&1 && bad "nc подключился" || ok "nc по-прежнему не подключается"
sleep 0.5
$B prompts | grep -q "nc" && bad "повторный запрос от nc" || ok "повторного запроса нет — решение запомнено"
$B decisions | sed 's/^/    /'

echo "== П7.7: ask на входе (tcp dport 2222)"
c=$(ip netns exec wan curl -s -m 1 -o /dev/null -w "%{http_code}" http://10.20.0.1:2222/)
[[ $c == 000 ]] && ok "первое подключение из wan задержано (нет решения)" || bad "2222 → $c"
sleep 0.5
N=$(prompt_id "10.20.0.2 → порт 2222")
[[ -n $N ]] && ok "запрос $N: 10.20.0.2 → порт 2222" || bad "нет запроса на вход"
( sleep 1.5; $B allow "$N" >/dev/null ) &
AP=$!
t0=$(date +%s.%N)
c=$(ip netns exec wan curl -s -m 10 -o /dev/null -w "%{http_code}" http://10.20.0.1:2222/)
t1=$(date +%s.%N)
wait $AP
[[ $c == 200 ]] && ok "решение принято во время попытки — TCP-повтор SYN прошёл через $(awk "BEGIN{printf \"%.1f\", $t1-$t0}") с" \
	|| bad "2222 после allow → $c"

echo "== П7.8: reject"
t0=$(date +%s.%N)
out=$(ip netns exec wan curl -s -m 5 http://10.20.0.1:9091/ 2>&1; echo "код $?")
t1=$(date +%s.%N)
dt=$(awk "BEGIN{printf \"%.2f\", $t1-$t0}")
[[ $out == *"код 7"* ]] && awk "BEGIN{exit !($dt < 1)}" && ok "TCP 9091: соединение отклонено (RST) за $dt с" \
	|| bad "TCP reject: $out за $dt с"
r=$(ip netns exec wan python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
s.connect(("10.20.0.1", 9092)); s.send(b"x")
try: s.recv(10); print("ответ")
except ConnectionRefusedError: print("refused")
except socket.timeout: print("timeout")')
[[ $r == refused ]] && ok "UDP 9092: ICMP «порт недоступен» → ConnectionRefusedError" || bad "UDP reject: $r"
out=$(curl -s -m 5 http://10.20.0.2:9093/ 2>&1; echo "код $?")
[[ $out == *"код 7"* ]] && ok "исходящий TCP 9093: локальный сокет получил RST" || bad "output reject: $out"

echo "== события и счётчики"
timeout 2 $B monitor | grep -E "ЗАПРОС" | tail -4 | sed 's/^/    /'
$R stats | grep -E "connect|reject" | sed 's/^/    /'
grep "ЗАПРОС" $LOG | head -3 | sed 's/^/    /'

[[ $FAIL -eq 0 ]] && echo "ЭТАП 7: ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ" || echo "ЭТАП 7: ЕСТЬ ОШИБКИ"
exit $FAIL
