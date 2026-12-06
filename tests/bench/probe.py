"""Пробы и серверы для экспериментов этапа 10 (запускается внутри пространства имён через ip netns exec).

  probe.py serve TCP_PORTS UDP_PORTS     — TCP-приём и UDP-эхо на «::» (IPv4 и IPv6), до SIGTERM
  probe.py tcp АДРЕС ПОРТ                — 0, если соединение установлено за 1 с
  probe.py udp АДРЕС ПОРТ                — 0, если пришёл эхо-ответ за 1 с
  probe.py icmp АДРЕС                    — 0, если ping ответил за 1 с
"""
import os
import selectors
import socket
import subprocess
import sys


def serve(tcp_ports, udp_ports):
    sel = selectors.DefaultSelector()
    for p in tcp_ports:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("::", p))
        s.listen(512)
        sel.register(s, selectors.EVENT_READ, "tcp")
    for p in udp_ports:
        # отдельные сокеты IPv4/IPv6 с PKTINFO: ответ уходит с того адреса, на который пришёл запрос
        # (иначе при нескольких адресах ответ может уйти с другого и не совпасть с записью conntrack)
        for fam, lvl, opt in ((socket.AF_INET, socket.IPPROTO_IP, socket.IP_PKTINFO),
                              (socket.AF_INET6, socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO)):
            s = socket.socket(fam, socket.SOCK_DGRAM)
            if fam == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.setsockopt(lvl, opt, 1)
            s.bind(("0.0.0.0" if fam == socket.AF_INET else "::", p))
            sel.register(s, selectors.EVENT_READ, "udp")
    print("ready", flush=True)
    while True:
        for key, _ in sel.select():
            s = key.fileobj
            if key.data == "tcp":
                c, _ = s.accept()
                c.close()
            else:
                d, anc, _, a = s.recvmsg(2048, 256)
                if s.family == socket.AF_INET:      # struct in_pktinfo: ifindex, spec_dst, addr
                    anc = [(socket.IPPROTO_IP, socket.IP_PKTINFO, c[2][:4] + c[2][4:8] + bytes(4))
                           for c in anc if c[1] == socket.IP_PKTINFO]
                else:                               # struct in6_pktinfo: addr, ifindex
                    anc = [(socket.IPPROTO_IPV6, socket.IPV6_PKTINFO, c[2])
                           for c in anc if c[1] == socket.IPV6_PKTINFO]
                s.sendmsg([d], anc, 0, a)


def ports(s):
    return [int(x) for x in s.split(",") if x]


def main():
    mode = sys.argv[1]
    if mode == "serve":
        serve(ports(sys.argv[2]), ports(sys.argv[3]))
    addr = sys.argv[2]
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    if mode == "tcp":
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.settimeout(1)
        try:
            s.connect((addr, int(sys.argv[3])))
            return 0
        except OSError:
            return 1
    if mode == "udp":
        s = socket.socket(fam, socket.SOCK_DGRAM)
        s.settimeout(1)
        try:
            s.sendto(b"rubezh", (addr, int(sys.argv[3])))
            return 0 if s.recv(100) == b"rubezh" else 1
        except OSError:
            return 1
    if mode == "icmp":
        return subprocess.call(["ping", "-c1", "-W1", addr], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    return 2


if __name__ == "__main__":
    sys.exit(main())
