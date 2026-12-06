#!/usr/bin/env bash
# Этап 6 на стенде rubezh-lab: служба, версии, подтверждение, откат, устойчивость (П6.2–П6.8).
# Запуск из корня проекта:  sudo tests/netns/06-service.sh
set -u
cd "$(dirname "$0")/../.."
R=./bin/rubezhd
B=./bin/rbz
DB=/tmp/rubezh-test.db
LOG=/tmp/rubezh-test.log
FAIL=0
ok()  { echo "  ✔ $*"; }
bad() { echo "  ✘ $*"; FAIL=1; }
code() { ip netns exec wan curl -s -m 2 -o /dev/null -w "%{http_code}" "http://10.20.0.1:$1/"; }
start() {
	$R run --tc rz-lan,rz-wan --xdp rz-wan --db $DB >>$LOG 2>&1 &
	PID=$!
	for _ in $(seq 50); do $B status 2>/dev/null | grep -q "работает" && return 0; sleep 0.1; done
	bad "служба не поднялась"; tail -5 $LOG; return 1
}

[[ $EUID -eq 0 ]] || { echo "нужен root"; exit 1; }
if [[ -z ${RZ_GUARD_OK:-} ]] && systemctl is-active --quiet rubezhd; then
	echo "работает служба rubezhd из пакета — сценарий изменил бы её правила; запускайте: tests/netns/run.sh $(basename "$0")"
	exit 2
fi
ip link show rz-wan >/dev/null 2>&1 || rubezh-lab up
for i in rz-lan rz-wan; do $R tc detach -i $i >/dev/null 2>&1; done
$R xdp detach -i rz-wan >/dev/null 2>&1
rm -f $DB $DB-wal $DB-shm $LOG
sed 's/elements = { 8080 }/elements = { 8080, 9090 }/' examples/lab.rbz > /tmp/open9090.rbz

cleanup() {
	kill ${PID:-} ${SRV:-} ${LOADP:-} 2>/dev/null
	wait ${PID:-} 2>/dev/null
	for i in rz-lan rz-wan; do $R tc detach -i $i >/dev/null 2>&1; done
	$R xdp detach -i rz-wan >/dev/null 2>&1
	rm -f $DB $DB-wal $DB-shm /tmp/open9090.rbz
}
trap cleanup EXIT

python3 -m http.server 8080 --bind 10.20.0.1 >/dev/null 2>&1 &
SRV=$!
python3 -m http.server 9090 --bind 10.20.0.1 >/dev/null 2>&1 &
SRV="$SRV $!"

echo "== П6.2: служба и применение через сокет"
start || exit 1
$B -f examples/lab.rbz --comment "правила стенда"
$B status | sed 's/^/    /'
$B history | sed 's/^/    /'
$B history | awk 'NR==2' | grep -q "${SUDO_USER:-root}.*действует.*правила стенда" && ok "версия 1 с автором и комментарием" \
	|| bad "история"
[[ $(code 8080) == 200 && $(code 9090) == 000 ]] && ok "8080 открыт, 9090 закрыт" || bad "исходное состояние"

echo "== П6.3: --confirm 3 без подтверждения → автооткат"
$B -f /tmp/open9090.rbz --confirm 3
[[ $(code 9090) == 200 ]] && ok "9090 открыт сразу" || bad "9090 не открылся"
sleep 4.5
[[ $(code 9090) == 000 ]] && ok "через 3 с 9090 снова закрыт" || bad "автооткат не случился"
$B history | awk 'NR==2' | grep -q "откатена" && ok "версия помечена «откатена»" || bad "статус версии"
$B audit | head -3 | sed 's/^/    /'
$B audit | head -1 | grep -q "автооткат" && ok "в аудите — автооткат" || bad "аудит"
grep "АВТООТКАТ" $LOG | sed 's/^/    /'

echo "== П6.4: --confirm 3 и rbz confirm"
$B -f /tmp/open9090.rbz --confirm 3 >/dev/null
$B confirm
sleep 4.5
[[ $(code 9090) == 200 ]] && ok "после подтверждения 9090 остаётся открытым" || bad "подтверждение не сработало"

echo "== П6.5: rbz rollback"
$B rollback
[[ $(code 9090) == 000 ]] && ok "возвращена предыдущая версия (9090 закрыт)" || bad "rollback"
VER=$($B status | awk '/версия правил/ { print $3 }')

echo "== П6.6: kill -9 службы — защита остаётся"
kill -9 $PID; wait $PID 2>/dev/null
[[ $(code 8080) == 200 && $(code 9090) == 000 ]] && ok "без службы: 8080 открыт, 9090 закрыт" || bad "правила пропали"
$B status | head -1 | grep -q "не запущена" && ok "rbz видит, что службы нет" || bad "rbz status"
start || exit 1
grep -q "восстановлена версия $VER" $LOG && ok "после перезапуска — та же версия $VER" || bad "перезапуск: $(tail -3 $LOG)"
[[ $(code 9090) == 000 ]] && ok "9090 закрыт" || bad "после перезапуска"

echo "== П6.7: kill -9 во время ожидания подтверждения"
$B -f /tmp/open9090.rbz --confirm 300 >/dev/null
[[ $(code 9090) == 200 ]] && ok "9090 открыт (ждёт подтверждения)" || bad "не применилось"
kill -9 $PID; wait $PID 2>/dev/null
start || exit 1
grep -q "откатена, действует версия $VER" $LOG && ok "при запуске неподтверждённая версия откатена" \
	|| bad "$(tail -3 $LOG)"
[[ $(code 9090) == 000 ]] && ok "9090 закрыт" || bad "9090 открыт после перезапуска"

echo "== П6.8: 100 применений подряд под непрерывными запросами к 8080"
STATS=$(mktemp)
( n=0; f=0; while [[ ! -f $STATS.stop ]]; do
	c=$(code 8080); n=$((n+1)); [[ $c == 200 ]] || f=$((f+1)); done; echo "$n $f" > $STATS ) &
LOADP=$!
t0=$(date +%s.%N)
for k in $(seq 50); do
	$B -f /tmp/open9090.rbz >/dev/null || bad "применение $k"
	$B -f examples/lab.rbz >/dev/null || bad "применение $k"
done
t1=$(date +%s.%N)
touch $STATS.stop; wait $LOADP
read n f < $STATS; rm -f $STATS $STATS.stop
echo "    100 применений за $(awk "BEGIN { printf \"%.1f\", $t1 - $t0 }") с; запросов к 8080: $n, отказов: $f"
(( f == 0 && n > 20 )) && ok "ни одного отказа разрешённого трафика" || bad "отказов: $f из $n"

echo "== остановка службы (SIGTERM)"
kill $PID; wait $PID 2>/dev/null
tail -1 $LOG | sed 's/^/    /'
[[ $(code 8080) == 200 ]] && ok "после остановки правила остаются в ядре" || bad "после остановки"

[[ $FAIL -eq 0 ]] && echo "ЭТАП 6: ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ" || echo "ЭТАП 6: ЕСТЬ ОШИБКИ"
exit $FAIL
