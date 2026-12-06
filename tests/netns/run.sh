#!/usr/bin/env bash
# Запуск стендовых сценариев при установленной службе «Рубежа» из пакета:
# служба останавливается, её программы снимаются, после сценария — служба запускается снова
# и восстанавливает свою версию правил из своей БД.
#   sudo tests/netns/run.sh 03-ct [04-rules …]
set -u
cd "$(dirname "$0")"
[[ $EUID -eq 0 ]] || { echo "нужен root"; exit 1; }
WAS=0
if systemctl is-active --quiet rubezhd; then
	WAS=1
	systemctl stop rubezhd && rubezhd down >/dev/null 2>&1
	echo "служба rubezhd остановлена на время сценариев"
fi
RC=0
# rbz без службы пишет версии в БД; БД установленной службы сценарии трогать не должны
TMPDB=$(mktemp -d /tmp/rz-netns.XXXX)
for t in "$@"; do
	RZ_GUARD_OK=1 RZ_DB=$TMPDB/rubezh.db ./"${t%.sh}.sh" || RC=1
done
rm -rf "$TMPDB"
if (( WAS )); then
	../../bin/rubezhd down >/dev/null 2>&1
	systemctl start rubezhd && echo "служба rubezhd снова запущена: $(rbz list ruleset | head -1)"
fi
exit $RC
