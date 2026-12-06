#!/usr/bin/env bash
# Подготовка ноутбука TECNO MEGABOOK S1 (Ubuntu 24.04, второй системой рядом с Windows)
# к разработке и испытаниям межсетевого экрана «Рубеж».
# Запуск:  sudo bash setup_laptop.sh <пользователь>
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Запустите через sudo"; exit 1; }
USR="${1:-danila}"
export DEBIAN_FRONTEND=noninteractive
step() { echo; echo "=== $(date +%H:%M:%S) $* ==="; }

step "1. Пакеты: сборка eBPF, сеть, испытания"
apt-get update
apt-get install -y \
  curl wget gpg ca-certificates apt-transport-https \
  build-essential git make pkg-config \
  clang llvm lld libbpf-dev libelf-dev zlib1g-dev libcap-dev \
  linux-tools-common linux-tools-generic "linux-tools-$(uname -r)" "linux-headers-$(uname -r)" \
  iproute2 ethtool tcpdump tshark iperf3 hping3 nmap netcat-openbsd python3-scapy \
  nftables conntrack sqlite3 openssh-server jq htop

step "2. Go (свежий, с зеркала golang.google.cn, если go.dev недоступен)"
GOVER=$(curl -fsS -m 15 'https://go.dev/VERSION?m=text' 2>/dev/null | head -1 || true)
GOBASE=https://go.dev/dl
if [[ -z "$GOVER" ]]; then
  GOVER=$(curl -fsS -m 15 'https://golang.google.cn/VERSION?m=text' | head -1)
  GOBASE=https://golang.google.cn/dl
fi
if [[ "$(/usr/local/go/bin/go version 2>/dev/null | awk '{print $3}')" != "$GOVER" ]]; then
  curl -fL --retry 3 -o /tmp/go.tgz "$GOBASE/$GOVER.linux-amd64.tar.gz"
  rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tgz && rm -f /tmp/go.tgz
fi
echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' > /etc/profile.d/go.sh
# Прокси модулей: proxy.golang.org из этой сети может быть недоступен
if curl -fsS -m 10 -o /dev/null https://proxy.golang.org/; then GP=https://proxy.golang.org,direct; else GP=direct; fi
sudo -u "$USR" /usr/local/go/bin/go env -w GOPROXY="$GP" GOSUMDB=sum.golang.google.cn
/usr/local/go/bin/go version

step "3. Visual Studio Code (официальный репозиторий Microsoft)"
if ! command -v code >/dev/null; then
  curl -fsSL https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor > /usr/share/keyrings/microsoft.gpg
  cat > /etc/apt/sources.list.d/vscode.sources <<'EOF'
Types: deb
URIs: https://packages.microsoft.com/repos/code
Suites: stable
Components: main
Architectures: amd64
Signed-By: /usr/share/keyrings/microsoft.gpg
EOF
  apt-get update && apt-get install -y code
fi
for ext in golang.go ms-vscode.cpptools ms-vscode.makefile-tools; do
  sudo -u "$USR" code --install-extension "$ext" --force >/dev/null 2>&1 || echo "расширение $ext не поставилось"
done

step "4. Ядро: vmlinux.h для CO-RE, bpffs, маршрутизация"
mkdir -p /opt/rubezh
bpftool btf dump file /sys/kernel/btf/vmlinux format c > /opt/rubezh/vmlinux.h
grep -q ' /sys/fs/bpf ' /proc/mounts || mount -t bpf bpf /sys/fs/bpf
cat > /etc/sysctl.d/90-rubezh.conf <<'EOF'
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=1
EOF
sysctl --system >/dev/null

step "5. Испытательный стенд: сети LAN и WAN в пространствах имён"
install -m 755 "$(dirname "$0")/rubezh-lab.sh" /usr/local/sbin/rubezh-lab
cat > /etc/systemd/system/rubezh-lab.service <<'EOF'
[Unit]
Description=Стенд «Рубеж»: сети lan (10.10.0.0/24) и wan (10.20.0.0/24) на veth
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/rubezh-lab up
ExecStop=/usr/local/sbin/rubezh-lab down

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now rubezh-lab.service

step "6. SSH, часы, группы"
systemctl enable --now ssh
# Windows держит часы BIOS в местном времени. Без --adjust-system-clock: иначе
# системное время берётся из RTC (там UTC) и уезжает на 3 часа назад.
timedatectl set-ntp true
timedatectl set-local-rtc 1
hwclock --systohc --localtime
usermod -aG wireshark "$USR" 2>/dev/null || true

step "Проверка"
uname -r; clang --version | head -1; /usr/local/go/bin/go version
bpftool version | head -1; nft --version; sudo -u "$USR" code --version | head -1   # от root VS Code не запускается
ip -br addr
echo "ГОТОВО"
