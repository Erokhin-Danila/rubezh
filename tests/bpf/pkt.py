"""Построение тестовых кадров на scapy (контрольные суммы XDP не проверяет)."""
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrHopByHop
from scapy.layers.l2 import ARP, Ether

E = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")


def tcp4(src: str, dst: str = "10.20.0.1", dport: int = 80, flags: str = "S") -> bytes:
    return bytes(E / IP(src=src, dst=dst) / TCP(sport=40000, dport=dport, flags=flags))


def tcp6(src: str, dst: str = "2001:db8::1", dport: int = 22, flags: str = "S", hbh: bool = False) -> bytes:
    l3 = IPv6(src=src, dst=dst)
    if hbh:
        l3 = l3 / IPv6ExtHdrHopByHop()
    return bytes(E / l3 / TCP(sport=40000, dport=dport, flags=flags))


def udp4(src: str, dst: str = "10.20.0.1", dport: int = 53) -> bytes:
    return bytes(E / IP(src=src, dst=dst) / UDP(sport=40000, dport=dport) / (b"\0" * 18))


def arp() -> bytes:
    return bytes(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst="10.20.0.1"))


def frag4(src: str) -> bytes:
    """Не первый фрагмент: смещение 100·8 байт, L4 нет."""
    return bytes(E / IP(src=src, dst="10.20.0.1", proto=6, frag=100) / b"\xde\xad")
