#!/usr/bin/env bash
# Подготовка ВМ Rubezh-FW (Ubuntu 24.04) к разработке межсетевого экрана на eBPF.
# Запуск внутри ВМ:  sudo bash provision.sh
set -euo pipefail

if [[ $EUID -ne 0 ]]; then echo "Запустите через sudo"; exit 1; fi

apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  build-essential git make pkg-config curl \
  clang llvm lld libbpf-dev libelf-dev zlib1g-dev libcap-dev \
  linux-tools-common linux-tools-generic "linux-tools-$(uname -r)" "linux-headers-$(uname -r)" \
  golang-go \
  iproute2 ethtool tcpdump iperf3 hping3 nmap netcat-openbsd python3-scapy \
  nftables sqlite3 openssh-server

# Заголовок с типами ядра для CO-RE (одна сборка eBPF под разные ядра)
mkdir -p /opt/rubezh
bpftool btf dump file /sys/kernel/btf/vmlinux format c > /opt/rubezh/vmlinux.h

# Файловая система bpffs для закрепления программ и карт
grep -q ' /sys/fs/bpf ' /proc/mounts || mount -t bpf bpf /sys/fs/bpf

# Маршрутизация нужна для проходящего (FORWARD) трафика
echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/90-rubezh.conf
echo 'net.ipv6.conf.all.forwarding=1' >> /etc/sysctl.d/90-rubezh.conf
sysctl --system >/dev/null

# Третий адаптер — «локальная сеть за фаерволом» rubezh-lan
LAN_IF=$(ip -o link | awk -F': ' '{print $2}' | grep -E '^en' | sed -n '3p' || true)
# В Ubuntu Desktop сетью управляет NetworkManager: файл netplan без renderer
# после перезагрузки не применяется, поэтому создаём подключение через nmcli.
if [[ -n "${LAN_IF}" ]]; then
  nmcli con delete rubezh-lan >/dev/null 2>&1 || true
  nmcli con add type ethernet ifname "${LAN_IF}" con-name rubezh-lan \
    ipv4.method manual ipv4.addresses 10.10.0.1/24 ipv6.method link-local connection.autoconnect yes
  nmcli con up rubezh-lan || true
fi

systemctl enable --now ssh

echo
echo "=== Проверка ==="
uname -r
clang --version | head -1
go version
bpftool version | head -1
ls -l /sys/kernel/btf/vmlinux
ip -br addr
echo "Готово. Ядро и инструменты для eBPF установлены."
