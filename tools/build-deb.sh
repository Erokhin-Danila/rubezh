#!/usr/bin/env bash
# Сборка пакета rubezh_<версия>_amd64.deb (dpkg-deb, без debhelper). Запуск: make deb
set -euo pipefail
cd "$(dirname "$0")/.."
VER=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' src/rubezh/__init__.py)
OUT=${1:-dist}
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT
ls src/rubezh/bpfobj/*.o >/dev/null    # объекты eBPF должны быть собраны (make)

PY=$ROOT/usr/lib/python3/dist-packages/rubezh
mkdir -p "$PY"
(cd src/rubezh && find . -name '__pycache__' -prune -o -type f \( -name '*.py' -o -name '*.o' -o -path './web/*' -o -path './data/*' \) -print) |
	while read -r f; do install -D -m 0644 "src/rubezh/$f" "$PY/$f"; done

for b in rubezhd rbz gui; do
	n=$b; [[ $b == gui ]] && n=rubezh-gui
	install -D -m 0755 /dev/stdin "$ROOT/usr/bin/$n" <<SH
#!/bin/sh
exec /usr/bin/python3 -m rubezh.$b "\$@"
SH
done
# настольное приложение (этап 11): ярлык в меню, иконка, ярлык автозапуска значка в трее
install -D -m 0644 packaging/gui/rubezh.desktop "$ROOT/usr/share/applications/rubezh.desktop"
install -D -m 0644 packaging/gui/rubezh.svg "$ROOT/usr/share/icons/hicolor/scalable/apps/rubezh.svg"
install -D -m 0644 packaging/gui/rubezh-tray.desktop "$ROOT/usr/share/rubezh/gui/rubezh-tray.desktop"
install -D -m 0644 packaging/rubezhd.service "$ROOT/usr/lib/systemd/system/rubezhd.service"
install -D -m 0644 packaging/rubezhd.toml "$ROOT/etc/rubezh/rubezhd.toml"
install -D -m 0644 packaging/rules.rbz "$ROOT/etc/rubezh/rules.rbz"
install -D -m 0644 packaging/logrotate "$ROOT/etc/logrotate.d/rubezh"
install -D -m 0644 packaging/wazuh/rubezh_rules.xml "$ROOT/usr/share/rubezh/wazuh/rubezh_rules.xml"
install -D -m 0644 packaging/wazuh/rubezh_decoders.xml "$ROOT/usr/share/rubezh/wazuh/rubezh_decoders.xml"
install -D -m 0755 packaging/wazuh/install-wazuh-rules.sh "$ROOT/usr/share/rubezh/wazuh/install-wazuh-rules.sh"
install -D -m 0644 examples/lab.rbz "$ROOT/usr/share/doc/rubezh/examples/lab.rbz"
install -D -m 0644 examples/app.rbz "$ROOT/usr/share/doc/rubezh/examples/app.rbz"
cat > "$ROOT/usr/share/doc/rubezh/README" <<TXT
«Рубеж» $VER — межсетевой экран для Linux на eBPF.
Настройки: /etc/rubezh/rubezhd.toml; начальные правила: /etc/rubezh/rules.rbz.
Служба: systemctl enable --now rubezhd; клиент: rbz (rbz list ruleset, rbz -f ФАЙЛ --confirm 60).
Веб-интерфейс: https://127.0.0.1:8443/ (пользователи: rubezhd useradd ЛОГИН --role admin).
Приложение: «Рубеж» в меню или rubezh-gui (нужен python3-pyqt6; демо без службы: rubezh-gui --demo).
Выключить фильтр полностью: systemctl stop rubezhd && rubezhd down.
Wazuh: /usr/share/rubezh/wazuh/install-wazuh-rules.sh.
TXT

mkdir -p "$ROOT/DEBIAN"
SIZE=$(du -sk --exclude=DEBIAN "$ROOT" | cut -f1)
sed "s/@VERSION@/$VER/; s/@SIZE@/$SIZE/" packaging/debian/control > "$ROOT/DEBIAN/control"
cp packaging/debian/conffiles "$ROOT/DEBIAN/"
install -m 0755 packaging/debian/postinst packaging/debian/prerm packaging/debian/postrm "$ROOT/DEBIAN/"
(cd "$ROOT" && find . -path ./DEBIAN -prune -o -type f -printf '%P\0' | sort -z | xargs -0 md5sum) > "$ROOT/DEBIAN/md5sums"

mkdir -p "$OUT"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT/rubezh_${VER}_amd64.deb" >/dev/null
echo "$OUT/rubezh_${VER}_amd64.deb"
