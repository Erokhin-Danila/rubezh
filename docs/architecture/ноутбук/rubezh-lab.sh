#!/usr/bin/env bash
# Испытательный стенд «Рубеж» на одном ноутбуке.
#
#   [ns lan] 10.10.0.2 ──veth── rz-lan 10.10.0.1 ┐
#                                                ├─ ноутбук (фаервол) ── wlo1 ── интернет
#   [ns wan] 10.20.0.2 ──veth── rz-wan 10.20.0.1 ┘
#
# lan — «локальная сеть за фаерволом»: её трафик в интернет и в wan — транзитный (forward).
# wan — «внешний узел / атакующий»: трафик к ноутбуку — входящий (input).
# veth поддерживает native XDP, поэтому отсев в драйвере можно проверять на нём.
# Маскарадинг lan → интернет — инфраструктура стенда (отдельная таблица nft «rubezh_lab»),
# фильтрацию он не выполняет.
set -euo pipefail
cmd="${1:-up}"

up() {
  for n in lan wan; do
    case $n in lan) net=10.10.0;; wan) net=10.20.0;; esac
    ip netns add "$n" 2>/dev/null || true
    if ! ip link show "rz-$n" >/dev/null 2>&1; then
      ip link add "rz-$n" type veth peer name eth0 netns "$n"
    fi
    ip addr replace "$net.1/24" dev "rz-$n"
    ip link set "rz-$n" up
    ip -n "$n" addr replace "$net.2/24" dev eth0
    ip -n "$n" link set lo up
    ip -n "$n" link set eth0 up
    ip -n "$n" route replace default via "$net.1"
  done
  mkdir -p /etc/netns/lan /etc/netns/wan
  echo "nameserver 1.1.1.1" > /etc/netns/lan/resolv.conf
  echo "nameserver 1.1.1.1" > /etc/netns/wan/resolv.conf
  nft -f - <<'EOF'
table ip rubezh_lab
delete table ip rubezh_lab
table ip rubezh_lab {
  chain post {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr 10.10.0.0/24 oifname != "rz-*" masquerade
  }
}
EOF
  # NetworkManager не должен трогать интерфейсы стенда
  nmcli dev set rz-lan managed no 2>/dev/null || true
  nmcli dev set rz-wan managed no 2>/dev/null || true
}

down() {
  nft delete table ip rubezh_lab 2>/dev/null || true
  ip link del rz-lan 2>/dev/null || true
  ip link del rz-wan 2>/dev/null || true
  ip netns del lan 2>/dev/null || true
  ip netns del wan 2>/dev/null || true
}

status() {
  ip -br addr show dev rz-lan; ip -br addr show dev rz-wan
  ip netns exec lan ip -br addr; ip netns exec wan ip -br addr
  nft list table ip rubezh_lab
}

case "$cmd" in
  up) up ;; down) down ;; restart) down; up ;; status) status ;;
  *) echo "использование: rubezh-lab up|down|restart|status"; exit 2 ;;
esac
