#!/usr/bin/env bash
# Этап 11 на ноутбуке-стенде: настольное приложение rubezh-gui (П11.1, П11.2, П11.5, П11.6).
# Запуск (root, служба rubezhd из пакета работает):  tests/deploy/11-gui.sh dist/rubezh_X_amd64.deb
# Пароль пользователя «Рубежа» для входа приложения — RZ_WPASS (иначе создаётся временный пользователь).
# Окно открывается в графическом сеансе пользователя RZ_DESKTOP_USER (по умолчанию — владелец сеанса seat0).
set -u
DEB=$(readlink -f "${1:?укажите .deb}")
HERE=$(dirname "$(readlink -f "$0")")
SRC=$(readlink -f "$HERE/../..")
FAIL=0
ok()  { echo "  ✔ $*"; }
bad() { echo "  ✘ $*"; FAIL=1; }
[[ $EUID -eq 0 ]] || { echo "нужен root"; exit 1; }
DU=${RZ_DESKTOP_USER:-$(loginctl list-sessions --no-legend | awk '$4=="seat0" {print $3; exit}')}
DUID=$(id -u "$DU")
asuser() { sudo -u "$DU" XDG_RUNTIME_DIR=/run/user/$DUID DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$DUID/bus "$@"; }

echo "== П11.2: пакет $(dpkg-deb -f "$DEB" Version)"
apt-get install -y "$DEB" >/tmp/rz-gui-apt.log 2>&1 && ok "пакет установлен" || { bad "установка"; tail -5 /tmp/rz-gui-apt.log; }
dpkg-deb -f "$DEB" Recommends | grep -q python3-pyqt6 && ok "python3-pyqt6 в Recommends" || bad "Recommends"
for f in /usr/bin/rubezh-gui /usr/share/applications/rubezh.desktop /usr/share/icons/hicolor/scalable/apps/rubezh.svg \
         /usr/share/rubezh/gui/rubezh-tray.desktop /usr/lib/python3/dist-packages/rubezh/gui/main.py; do
	[[ -e $f ]] && ok "$f" || bad "нет $f"
done
desktop-file-validate /usr/share/applications/rubezh.desktop 2>&1 | sed 's/^/    /'
systemctl restart rubezhd
for _ in $(seq 30); do [[ -s /run/rubezh-web.pem ]] && break; sleep 0.5; done
[[ $(stat -c %a /run/rubezh-web.pem 2>/dev/null) == 644 ]] && ok "/run/rubezh-web.pem 0644 — сертификат для приложения" || bad "нет /run/rubezh-web.pem"
grep -q "PRIVATE KEY" /run/rubezh-web.pem && bad "в копии сертификата есть ключ!" || ok "ключа в копии нет"

echo "== П11.1: тесты приложения (offscreen, без root)"
asuser env -C "$SRC" PYTHONPATH="$SRC/src" QT_QPA_PLATFORM=offscreen python3 -m pytest -q tests/gui 2>&1 | tail -3 | sed 's/^/    /'
asuser env -C "$SRC" PYTHONPATH="$SRC/src" QT_QPA_PLATFORM=offscreen python3 -m pytest -q tests/gui >/dev/null 2>&1 \
	&& ok "tests/gui пройдены" || bad "tests/gui"

echo "== Снимки окна на живых данных службы (offscreen)"
TMPU=""
if [[ -z ${RZ_WPASS:-} ]]; then
	TMPU=gui-test; RZ_WPASS=$(head -c 12 /dev/urandom | base64)
	rubezhd userdel "$TMPU" >/dev/null 2>&1
	echo "$RZ_WPASS" | rubezhd useradd "$TMPU" --role admin >/dev/null
fi
LOGIN=${TMPU:-admin}
OUT=$SRC/bench-results/gui-live
rm -rf "$OUT"; install -d -o "$DU" "$OUT"
asuser env QT_QPA_PLATFORM=offscreen RZ_GUI_PASSWORD="$RZ_WPASS" rubezh-gui --user "$LOGIN" --screenshot "$OUT" >/tmp/rz-gui-shot.log 2>&1 \
	&& [[ $(ls "$OUT"/*.png 2>/dev/null | wc -l) -ge 8 ]] && ok "8 снимков разделов с живыми данными: $OUT" || { bad "снимки"; tail -5 /tmp/rz-gui-shot.log; }

echo "== П11.5 и П11.6: окно в сеансе $DU; без root; служба останавливается и возвращается"
asuser systemctl --user stop rz-gui-test >/dev/null 2>&1
asuser systemd-run --user --unit=rz-gui-test --collect --setenv=RZ_GUI_PASSWORD="$RZ_WPASS" \
	/usr/bin/rubezh-gui --user "$LOGIN" >/dev/null 2>&1
sleep 4
PID=$(pgrep -u "$DU" -f "rubezh.gui" | head -1)
if [[ -n $PID ]]; then
	U=$(stat -c %U /proc/$PID); CE=$(awk '/CapEff/ {print $2}' /proc/$PID/status)
	[[ $U == "$DU" && $CE == 0000000000000000 ]] && ok "rubezh-gui (PID $PID) работает от $U, CapEff = 0" || bad "права: $U $CE"
	systemctl stop rubezhd; sleep 5
	kill -0 "$PID" 2>/dev/null && ok "служба остановлена — приложение живо" || bad "приложение упало без службы"
	systemctl start rubezhd; sleep 6
	kill -0 "$PID" 2>/dev/null && ok "служба запущена снова — приложение работает дальше" || bad "приложение упало"
	journalctl --user -M "$DU@" -u rz-gui-test --no-pager -o cat 2>/dev/null | grep -i "traceback" && bad "исключения в журнале приложения" || true
	asuser systemctl --user stop rz-gui-test
else
	bad "rubezh-gui не запустился в сеансе $DU"
fi
[[ -n $TMPU ]] && rubezhd userdel "$TMPU" >/dev/null 2>&1

[[ $FAIL == 0 ]] && echo "ИТОГ: все проверки пройдены" || echo "ИТОГ: есть ошибки"
exit $FAIL
