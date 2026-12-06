#!/usr/bin/env bash
# Этап 9, П9.5: удаление пакета снимает фильтр из ядра, purge удаляет данные. Запуск от root.
set -u
FAIL=0
ok()  { echo "  ✔ $*"; }
bad() { echo "  ✘ $*"; FAIL=1; }
[[ $EUID -eq 0 ]] || { echo "нужен root"; exit 1; }
GW=$(ip -4 route show default | awk '{print $3; exit}')
dpkg -s rubezh >/dev/null 2>&1 || { echo "пакет rubezh не установлен"; exit 1; }
echo "== до удаления: $(rubezhd stats 2>/dev/null | head -1)"
n0=$(bpftool net 2>/dev/null | grep -c "tc_ingress\|tc_egress")
echo "    программ tc в ядре: $n0"

echo "== apt remove rubezh"
apt-get remove -y rubezh >/dev/null 2>&1 && ok "пакет удалён" || bad "remove"
n1=$(bpftool net 2>/dev/null | grep -c "tc_ingress\|tc_egress")
(( n1 == 0 )) && ok "программ tc в ядре не осталось (было $n0)" || bad "в ядре осталось программ: $n1"
[[ ! -e /sys/fs/bpf/rubezh ]] && ok "/sys/fs/bpf/rubezh удалён" || bad "закрепления остались"
systemctl is-active --quiet rubezhd && bad "служба работает" || ok "служба остановлена"
ping -c2 -W2 "$GW" >/dev/null && ok "сеть работает (шлюз $GW отвечает)" || bad "шлюз не отвечает"
[[ -f /etc/rubezh/rubezhd.toml && -d /var/lib/rubezh ]] && ok "настройки и данные сохранены (remove без purge)" || bad "данные удалены при remove"

echo "== apt purge rubezh"
apt-get purge -y rubezh >/dev/null 2>&1 && ok "purge выполнен" || bad "purge"
[[ ! -e /etc/rubezh && ! -e /var/lib/rubezh && ! -e /var/log/rubezh ]] && ok "/etc/rubezh, /var/lib/rubezh, /var/log/rubezh удалены" \
	|| bad "остались: $(ls -d /etc/rubezh /var/lib/rubezh /var/log/rubezh 2>/dev/null | tr '\n' ' ')"
[[ ! -e /usr/lib/systemd/system/rubezhd.service ]] && ok "юнит удалён" || bad "юнит остался"

[[ $FAIL == 0 ]] && echo "ИТОГ: все проверки пройдены" || echo "ИТОГ: есть ошибки"
exit $FAIL
