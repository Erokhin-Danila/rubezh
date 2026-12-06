#!/usr/bin/env bash
# Ноутбук — шлюз для ВМ Rubezh-FW (192.168.0.50) в домашней сети: демонстрация цепочки forward.
#   sudo tests/deploy/gateway.sh up     — пересылка, NAT, правила fw-gateway.rbz (с подтверждением)
#   sudo tests/deploy/gateway.sh down   — вернуть как было (fw-laptop.rbz, без пересылки через wlo1)
# Фильтрует «Рубеж» (цепочка forward); NAT — инфраструктура netfilter, отдельная таблица rubezh_gw.
set -euo pipefail
cd "$(dirname "$0")/../.."
VM=192.168.0.50
IF=wlo1
[[ $EUID -eq 0 ]] || { echo "нужен root"; exit 1; }

case "${1:-up}" in
up)
	sysctl -qw net.ipv4.ip_forward=1
	# вход и выход — один интерфейс: без этого ядро шлёт ВМ ICMP redirect «иди напрямую через роутер»
	sysctl -qw net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.$IF.send_redirects=0
	nft -f - <<EOF
table ip rubezh_gw
delete table ip rubezh_gw
table ip rubezh_gw {
	chain post {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr $VM oifname "$IF" masquerade
	}
}
EOF
	rbz check tests/deploy/fw-gateway.rbz
	rbz -f tests/deploy/fw-gateway.rbz --confirm 120 --comment "шлюз для ВМ $VM (forward)"
	echo "шлюз включён: ВМ $VM → $IF → интернет. Если доступ к ноутбуку есть — «sudo rbz confirm» за 120 с, иначе откат"
	;;
down)
	rbz -f tests/deploy/fw-laptop.rbz --comment "шлюз для ВМ выключен"
	nft delete table ip rubezh_gw 2>/dev/null || true
	sysctl -qw net.ipv4.conf.all.send_redirects=1 net.ipv4.conf.$IF.send_redirects=1
	echo "шлюз выключен (ip_forward оставлен: он нужен стенду rubezh-lab)"
	;;
*) echo "использование: $0 up|down"; exit 1 ;;
esac
