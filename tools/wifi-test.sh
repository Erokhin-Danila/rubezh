#!/bin/sh
# Проверка: подключается ли Wi-Fi при работающем фильтре на wlo1 (со страховкой). Запуск от root, отвязанно.
OUT=/tmp/wifi-test.txt
: > $OUT
STATIC='nmcli con mod P3-7 ipv4.method manual ipv4.addresses 192.168.0.16/24 ipv4.gateway 192.168.0.1'
systemd-run --unit rz-deadman --on-active=150 /bin/sh -c "systemctl stop rubezhd; rubezhd down; $STATIC; nmcli con up P3-7" >>$OUT 2>&1
[ "${1:-}" = dhcp ] && nmcli con mod P3-7 ipv4.method auto ipv4.addresses '' ipv4.gateway '' && echo "== режим: DHCP" >> $OUT
systemctl start rubezhd; sleep 3
echo "== фильтр: $(rubezhd stats | head -1)" >> $OUT
T0=$(date '+%Y-%m-%d %H:%M:%S')
tcpdump -ni wlo1 -w /tmp/wifi.pcap -s 200 2>/dev/null & TD=$!
nmcli dev disconnect wlo1 >>$OUT 2>&1; sleep 2
timeout 45 nmcli -w 40 dev connect wlo1 >>$OUT 2>&1; echo "connect: код $?" >> $OUT
sleep 3
echo "== состояние: $(nmcli -t -f DEVICE,STATE dev | grep wlo1)" >> $OUT
ping -c2 -W1 192.168.0.1 >/dev/null 2>&1 && echo "== шлюз отвечает" >> $OUT || echo "== шлюз НЕ отвечает" >> $OUT
rbz list ruleset 2>&1 | grep -B1 -A14 "chain input" >> $OUT
rubezhd stats >> $OUT 2>&1
kill $TD
journalctl --since "$T0" -u NetworkManager -u wpa_supplicant --no-pager -o cat | tail -40 >> $OUT
