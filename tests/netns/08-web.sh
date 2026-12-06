#!/usr/bin/env bash
# Этап 8 на стенде rubezh-lab: REST API веб-интерфейса через HTTPS (П8.3) и режимы работы.
# Запуск из корня проекта:  sudo tests/netns/08-web.sh
# Пароли пользователей — случайные (или из RZ_WPASS), в файлы не пишутся.
set -u
cd "$(dirname "$0")/../.."
R=./bin/rubezhd
DB=/tmp/rubezh-web.db
LOG=/tmp/rubezh-web.log
TLS=/tmp/rubezh-web-tls
URL=https://127.0.0.1:8443
JA=/tmp/rz-admin.jar
JV=/tmp/rz-view.jar
FAIL=0
ok()  { echo "  ✔ $*"; }
bad() { echo "  ✘ $*"; FAIL=1; }
APW=${RZ_WPASS:-$(head -c 12 /dev/urandom | base64)}
VPW=$(head -c 12 /dev/urandom | base64)

# api МЕТОД ПУТЬ [JSON] [банка cookie] → тело; код ответа — в файле /tmp/rz-code
api() {
	local jar=${4:-$JA}
	curl -sk -m 10 -o /tmp/rz-body -w "%{http_code}" -b "$jar" -c "$jar" -X "$1" \
		-H "X-Rubezh: 1" -H "Content-Type: application/json" ${3:+--data-binary "$3"} "$URL$2" >/tmp/rz-code
	cat /tmp/rz-body
}
code() { cat /tmp/rz-code; }
js() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {'d': d}))" "$1"; }
wan() { ip netns exec wan curl -s -m "${2:-2}" -o /dev/null -w "%{http_code}" "http://10.20.0.1:$1/"; }

[[ $EUID -eq 0 ]] || { echo "нужен root"; exit 1; }
if [[ -z ${RZ_GUARD_OK:-} ]] && systemctl is-active --quiet rubezhd; then
	echo "работает служба rubezhd из пакета — сценарий изменил бы её правила; запускайте: tests/netns/run.sh $(basename "$0")"
	exit 2
fi
ip link show rz-wan >/dev/null 2>&1 || rubezh-lab up
for i in rz-lan rz-wan; do $R tc detach -i $i >/dev/null 2>&1; done
$R xdp detach -i rz-wan >/dev/null 2>&1
rm -rf $DB $DB-wal $DB-shm $LOG $TLS $JA $JV

cleanup() {
	kill ${PID:-} ${SRV:-} 2>/dev/null
	wait ${PID:-} 2>/dev/null
	$R mode interactive >/dev/null 2>&1
	for i in rz-lan rz-wan; do $R tc detach -i $i >/dev/null 2>&1; done
	$R xdp detach -i rz-wan >/dev/null 2>&1
	rm -rf $DB $DB-wal $DB-shm $TLS $JA $JV /tmp/rz-body /tmp/rz-code
}
trap cleanup EXIT

python3 tests/netns/httpd.py 10.20.0.1 8080 >/dev/null 2>&1 &
SRV=$!
python3 tests/netns/httpd.py 10.20.0.1 2222 >/dev/null 2>&1 &
SRV="$SRV $!"

echo "== Пользователи и запуск службы с --web"
echo "$APW" | $R useradd admin --role admin --db $DB
echo "$VPW" | $R useradd viewer --role viewer --db $DB
$R run --tc rz-lan,rz-wan --xdp rz-wan --db $DB --web 127.0.0.1:8443 --tls-dir $TLS >>$LOG 2>&1 &
PID=$!
for _ in $(seq 100); do curl -sk -m 1 -o /dev/null $URL/ && break; sleep 0.1; done
grep "веб-интерфейс" $LOG | sed 's/^/    /'
[[ -s $TLS/cert.pem && $(stat -c %a $TLS/key.pem) == 600 ]] && ok "самоподписанный сертификат создан, ключ 0600" \
	|| bad "сертификат"
openssl s_client -connect 127.0.0.1:8443 </dev/null 2>/dev/null | grep -q "TLSv1.[23]" && ok "TLS 1.2+" || bad "TLS"

echo "== П8.3: вход, сессия, CSRF"
curl -sk -o /dev/null -w "%{http_code}" $URL/api/status | grep -q 401 && ok "без cookie — 401" || bad "без cookie"
api POST /api/login "{\"login\":\"admin\",\"password\":\"$APW\"}" >/dev/null
[[ $(code) == 200 ]] && ok "вход admin" || bad "вход admin: $(code) $(cat /tmp/rz-body)"
grep -q "rz_session" $JA && grep -q "#HttpOnly_" $JA && ok "cookie rz_session HttpOnly" || bad "cookie"
H=$(curl -sk -D - -o /dev/null -X POST -H "X-Rubezh: 1" -H "Content-Type: application/json" \
	--data "{\"login\":\"viewer\",\"password\":\"$VPW\"}" $URL/api/login)
echo "$H" | grep -qi "set-cookie:.*Secure.*SameSite=Strict" && ok "cookie Secure; SameSite=Strict" || bad "атрибуты cookie"
c=$(curl -sk -o /dev/null -w "%{http_code}" -b $JA -X POST -H "Content-Type: application/json" \
	--data '{"mode":"strict"}' $URL/api/mode)
[[ $c == 403 ]] && ok "POST без X-Rubezh — 403" || bad "CSRF: $c"
api GET /api/me | js 'd["role"]' | grep -q admin && ok "/api/me → admin" || bad "/api/me"
S=$(api GET /api/status)
echo "$S" | js 'd["mode"], d["tc"], d["xdp"], d["host"]' | sed 's/^/    статус: /'

echo "== П8.3: правила — проверка, применение с подтверждением"
TEXT=$(sed 's/\t\ttcp dport 22 accept/\t\ttcp dport 22 accept\n\t\ttcp dport 2222 ct state new ask/' examples/lab.rbz)
BAD=$(python3 -c 'import json,sys; print(json.dumps({"text": sys.argv[1]}))' "${TEXT/accept/acept}")
api POST /api/rules/check "$BAD" | js 'd["error"], d["line"]' | sed 's/^/    ошибка: /'
[[ $(code) == 400 ]] && ok "ошибка в тексте — 400 с номером строки" || bad "check: $(code)"
J=$(python3 -c 'import json,sys; print(json.dumps({"text": sys.argv[1], "confirm": 60, "comment": "из веб-API"}))' "$TEXT")
api POST /api/rules/apply "$J" | js 'd["version"], d["status"]' | sed 's/^/    применено: /'
[[ $(code) == 200 ]] && ok "применено с подтверждением" || bad "apply: $(cat /tmp/rz-body)"
api GET /api/status | js 'd["status"]' | grep -q pending && ok "статус pending (ждёт подтверждения)" || bad "pending"
[[ $(wan 8080) == 200 ]] && ok "wan → 8080 открыт" || bad "8080"
api POST /api/rules/confirm >/dev/null
api GET /api/rules | js 'd["status"], d["history"][0]["author"], d["history"][0]["comment"]' | grep -q "active.*admin.*из веб-API" \
	&& ok "подтверждено; в истории автор admin и комментарий" || bad "confirm"
api GET /api/rules | js 'd["listing"]' | grep -q "пакетов" && ok "листинг со счётчиками" || bad "листинг"

echo "== П8.3: запрос ask → решение из API"
c=$(wan 2222 1)
[[ $c == 000 ]] && ok "wan → 2222 задержан (нет решения)" || bad "2222 → $c"
sleep 0.5
P=$(api GET /api/prompts)
N=$(echo "$P" | js '[p["id"] for p in d["prompts"] if "10.20.0.2" in p["title"]][0]' 2>/dev/null)
[[ -n $N ]] && ok "запрос $N: $(echo "$P" | js 'd["prompts"][0]["title"]')" || bad "нет запроса: $P"
api POST /api/prompts/$N '{"action":"allow","duration":0}' >/dev/null
[[ $(code) == 200 ]] && ok "«разрешить всегда»" || bad "decide: $(cat /tmp/rz-body)"
[[ $(wan 2222 5) == 200 ]] && ok "wan → 2222 проходит" || bad "2222 после разрешения"

echo "== П8.2 на стенде: режимы"
api POST /api/mode '{"mode":"strict"}' >/dev/null
[[ $(code) == 200 ]] && $R mode | grep -q строгий && ok "режим strict (в ядре)" || bad "strict"
[[ $(wan 2222 1) == 000 ]] && ok "strict: решение не действует, ask = drop" || bad "strict пропустил"
before=$(api GET /api/prompts | js 'len(d["prompts"])')
sleep 5            # событие по ключу — не чаще раза в 5 с (ask_seen)
# решение оператора действует и в обучении — отменяем его, чтобы сработал сам режим
D=$(api GET /api/decisions | js 'd["decisions"][0]["id"]')
api DELETE /api/decisions/$D >/dev/null
[[ $(code) == 200 ]] && ok "решение $D отменено (DELETE /api/decisions)" || bad "forget"
api POST /api/mode '{"mode":"learning"}' >/dev/null
[[ $(wan 2222 3) == 200 ]] && ok "learning: ask = accept" || bad "learning"
api POST /api/mode '{"mode":"interactive"}' >/dev/null
sleep 0.5
api GET "/api/journal?q=&limit=50" | js '[e["prefix"] for e in d["events"]]' | grep -q "обучение" \
	&& ok "событие «обучение» в журнале" || bad "нет события обучения"
[[ $before == 0 ]] && ok "в strict запросов не создано" || bad "запросы в strict: $before"

echo "== П8.3: чёрный список, соединения, роли"
api POST /api/blacklist '{"net":"10.20.0.2","ttl":60,"reason":"стенд"}' >/dev/null
[[ $(wan 8080) == 000 ]] && ok "10.20.0.2 в чёрном списке — 8080 недоступен" || bad "blacklist"
api GET /api/blacklist | js '[i["net"] for i in d["items"]]' | grep -q "10.20.0.2/32" && ok "в списке" || bad "список"
api DELETE "/api/blacklist?net=10.20.0.2%2F32" >/dev/null
[[ $(wan 8080) == 200 ]] && ok "удалён — 8080 снова доступен" || bad "удаление"
api GET /api/connections | js 'len(d["conns"])' | sed 's/^/    записей conntrack: /'
api GET /api/overview | js 'd["hooks"]["input"], d["xdp"]["drop_bl"], d["ct"]["total"]' | sed 's/^/    обзор: /'
api POST /api/login "{\"login\":\"viewer\",\"password\":\"$VPW\"}" $JV >/dev/null
api GET /api/overview "" $JV >/dev/null; [[ $(code) == 200 ]] && ok "viewer видит обзор" || bad "viewer GET"
api POST /api/blacklist '{"net":"1.2.3.4"}' $JV >/dev/null
[[ $(code) == 403 ]] && ok "viewer не может менять — 403" || bad "viewer POST: $(code)"
api GET /api/audit | js '[(a["who"], a["action"]) for a in d["audit"][:12]]' | tr '(' '\n' | sed -n '2,7p' | sed 's/^/    аудит: (/'

echo "== П8.3: блокировка входа"
for i in 1 2 3 4 5; do api POST /api/login '{"login":"viewer","password":"wrong"}' /tmp/rz-x.jar >/dev/null; done
[[ $(code) == 429 ]] && ok "после 5 неудач — 429, retry_after=$(js 'd["retry_after"]' </tmp/rz-body)" || bad "блокировка: $(code)"
api POST /api/login "{\"login\":\"viewer\",\"password\":\"$VPW\"}" /tmp/rz-x.jar >/dev/null
[[ $(code) == 429 ]] && ok "и верный пароль не принимается" || bad "верный пароль прошёл"
rm -f /tmp/rz-x.jar

echo "== Интерфейс (статические файлы)"
c=$(curl -sk -o /dev/null -w "%{http_code}" $URL/)
curl -sk -D - -o /dev/null $URL/ | grep -qi "content-security-policy" && ok "/ → $c, заголовок CSP" || bad "статика $c"

[[ $FAIL == 0 ]] && echo "ИТОГ: все проверки пройдены" || echo "ИТОГ: есть ошибки"
exit $FAIL
