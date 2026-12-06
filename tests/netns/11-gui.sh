#!/usr/bin/env bash
# Этап 11 на стенде rubezh-lab: настоящие окна rubezh-gui против службы (П11.3, П11.4).
# Служба из исходников с правилом «tcp dport 2222 ct state new ask» на входе; приложение — от обычного
# пользователя RZ_DESKTOP_USER (по умолчанию SUDO_USER), offscreen. Запуск: sudo tests/netns/run.sh 11-gui
set -u
cd "$(dirname "$0")/../.."
R=./bin/rubezhd
DB=${RZ_DB:-/tmp/rubezh-gui.db}
LOG=/tmp/rubezh-gui-svc.log
TLS=/tmp/rubezh-gui-tls
OUT=$PWD/bench-results/gui-live
GU=${RZ_DESKTOP_USER:-${SUDO_USER:-danila}}
SUDOERS=/etc/sudoers.d/rz-gui-test
[[ $EUID -eq 0 ]] || { echo "нужен root"; exit 1; }
if [[ -z ${RZ_GUARD_OK:-} ]] && systemctl is-active --quiet rubezhd; then
	echo "работает служба rubezhd из пакета — запускайте: tests/netns/run.sh $(basename "$0")"; exit 2
fi
ip link show rz-wan >/dev/null 2>&1 || rubezh-lab up
for i in rz-lan rz-wan; do $R tc detach -i $i >/dev/null 2>&1; done
rm -rf $DB $DB-wal $DB-shm $LOG $TLS
PW=$(head -c 12 /dev/urandom | base64)

cleanup() {
	kill ${PID:-} ${SRV:-} 2>/dev/null
	wait ${PID:-} 2>/dev/null
	for i in rz-lan rz-wan; do $R tc detach -i $i >/dev/null 2>&1; done
	rm -rf $DB $DB-wal $DB-shm $TLS "$SUDOERS"
}
trap cleanup EXIT

python3 tests/netns/httpd.py 10.20.0.1 2222 >/dev/null 2>&1 &
SRV=$!
echo "$PW" | $R useradd gui --role admin --db $DB
$R run --tc rz-lan,rz-wan --db $DB --web 127.0.0.1:8443 --tls-dir $TLS >>$LOG 2>&1 &
PID=$!
for _ in $(seq 100); do curl -sk -m 1 -o /dev/null https://127.0.0.1:8443/ && break; sleep 0.1; done
TEXT=$(sed 's/\t\ttcp dport 22 accept/\t\ttcp dport 22 accept\n\t\ttcp dport 2222 ct state new ask/' examples/lab.rbz)
echo "$TEXT" > /tmp/rz-gui.rbz
RZ_DB=$DB ./bin/rbz -f /tmp/rz-gui.rbz | sed 's/^/    /'
rm -f /tmp/rz-gui.rbz
cmp -s $TLS/cert.pem /run/rubezh-web.pem && echo "  ✔ /run/rubezh-web.pem — сертификат этой службы" || echo "  ✘ /run/rubezh-web.pem"
# драйверу (обычный пользователь) — право только на проверочный curl из пространства имён wan
echo "$GU ALL=(root) NOPASSWD: /usr/sbin/ip netns exec wan curl *" > "$SUDOERS"; chmod 0440 "$SUDOERS"
install -d -o "$GU" "$OUT"
sudo -u "$GU" env QT_QPA_PLATFORM=offscreen PYTHONPATH="$PWD/src" RZ_GUI_PASSWORD="$PW" \
	python3 tests/netns/gui_live.py gui "$OUT"
RC=$?
grep -i traceback $LOG && RC=1
exit $RC
