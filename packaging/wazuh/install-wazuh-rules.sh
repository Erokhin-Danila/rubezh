#!/usr/bin/env bash
# Подключение «Рубежа» к менеджеру Wazuh (запускать на менеджере, root).
#   install-wazuh-rules.sh              — правила + чтение /var/log/rubezh/events.json (Рубеж на этом же узле)
#   install-wazuh-rules.sh --syslog NET — ещё и приём syslog (UDP 514) от узлов с «Рубежом» из сети NET
#                                         (на узлах «Рубежа»: [export] syslog_format = "bsd")
set -euo pipefail
D=$(dirname "$(readlink -f "$0")")
OSSEC=/var/ossec
CONF=$OSSEC/etc/ossec.conf
SYSLOG_NET=""
[[ ${1:-} == --syslog ]] && SYSLOG_NET=${2:?укажите сеть, например 192.168.56.0/24}
[[ -f $CONF ]] || { echo "Wazuh не найден ($CONF)"; exit 1; }

install -m 0660 -o wazuh -g wazuh "$D/rubezh_rules.xml" $OSSEC/etc/rules/rubezh_rules.xml
install -m 0660 -o wazuh -g wazuh "$D/rubezh_decoders.xml" $OSSEC/etc/decoders/rubezh_decoders.xml
echo "правила: $OSSEC/etc/rules/rubezh_rules.xml, декодер: $OSSEC/etc/decoders/rubezh_decoders.xml"

cp -a $CONF $CONF.rubezh-bak
if ! grep -q "/var/log/rubezh/events.json" $CONF; then
	cat >> $CONF <<'XML'

<!-- «Рубеж»: события межсетевого экрана (JSON-строки) -->
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/rubezh/events.json</location>
  </localfile>
</ossec_config>
XML
	echo "localfile: /var/log/rubezh/events.json"
fi
if [[ -n $SYSLOG_NET ]] && ! grep -q "<!-- rubezh-syslog -->" $CONF; then
	cat >> $CONF <<XML

<!-- rubezh-syslog -->
<ossec_config>
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>udp</protocol>
    <allowed-ips>$SYSLOG_NET</allowed-ips>
  </remote>
</ossec_config>
XML
	echo "приём syslog UDP 514 из $SYSLOG_NET"
fi
# проверка настроек и правил; при ошибке — вернуть прежнее состояние, менеджер не перезапускать
if ! OUT=$($OSSEC/bin/wazuh-analysisd -t 2>&1) || grep -qE "ERROR|CRITICAL" <<<"$OUT"; then
	echo "$OUT" | grep -E "ERROR|CRITICAL"
	cp -a $CONF.rubezh-bak $CONF
	rm -f $OSSEC/etc/rules/rubezh_rules.xml $OSSEC/etc/decoders/rubezh_decoders.xml
	echo "ошибка проверки Wazuh — изменения отменены"
	exit 1
fi
systemctl restart wazuh-manager
echo "готово; резервная копия настроек: $CONF.rubezh-bak"
