/* Разбор заголовков L2–L4 (общий для XDP, TC и тестов). Раздел 4.2 архитектуры. */
#pragma once
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define RZ_ETH_P_IP     0x0800
#define RZ_ETH_P_IPV6   0x86DD
#define RZ_ETH_P_8021Q  0x8100
#define RZ_ETH_P_8021AD 0x88A8

#define RZ_IPPROTO_HOPOPTS  0
#define RZ_IPPROTO_ICMP     1
#define RZ_IPPROTO_TCP      6
#define RZ_IPPROTO_UDP      17
#define RZ_IPPROTO_ROUTING  43
#define RZ_IPPROTO_FRAGMENT 44
#define RZ_IPPROTO_ICMPV6   58
#define RZ_IPPROTO_DSTOPTS  60

#define RZ_TCP_FIN 0x01
#define RZ_TCP_SYN 0x02
#define RZ_TCP_RST 0x04
#define RZ_TCP_PSH 0x08
#define RZ_TCP_ACK 0x10
#define RZ_TCP_URG 0x20

enum { RZ_OK = 0, RZ_SKIP = 1, RZ_BAD = 2 };

struct rz_pkt {
	__u32 len;       /* длина кадра */
	__u32 l3off;     /* смещение заголовка IP */
	__u32 l4off;     /* смещение заголовка L4 */
	__u16 l3proto;   /* EtherType (порядок узла) */
	__u16 sport;     /* порт источника / идентификатор эхо ICMP */
	__u16 dport;
	__u8  family;    /* 4, 6; 0 — не IP */
	__u8  l4proto;
	__u8  tcp_flags;
	__u8  frag;      /* 1 — не первый фрагмент, L4 нет */
	__u8  icmp_type;
	__u8  icmp_code;
	__u8  saddr[16]; /* IPv4 — первые 4 байта */
	__u8  daddr[16];
};

struct rz_vlan {
	__be16 tci;
	__be16 proto;
};

struct rz_v6ext {
	__u8 nexthdr;
	__u8 hdrlen;
};

struct rz_v6frag {
	__u8   nexthdr;
	__u8   reserved;
	__be16 frag_off;
	__be32 id;
};

/* Недопустимые сочетания флагов TCP: SYN+FIN, SYN+RST, нет ни SYN, ни RST, ни ACK
 * (сканирования NULL, FIN, Xmas). */
static __always_inline int rz_tcp_flags_bad(__u8 f)
{
	if ((f & (RZ_TCP_SYN | RZ_TCP_FIN)) == (RZ_TCP_SYN | RZ_TCP_FIN))
		return 1;
	if ((f & (RZ_TCP_SYN | RZ_TCP_RST)) == (RZ_TCP_SYN | RZ_TCP_RST))
		return 1;
	if (!(f & (RZ_TCP_SYN | RZ_TCP_RST | RZ_TCP_ACK)))
		return 1;
	return 0;
}

static __always_inline int rz_parse_l4(void *cur, void *data, void *data_end, struct rz_pkt *p)
{
	p->l4off = cur - data;
	if (p->l4proto == RZ_IPPROTO_TCP) {
		struct tcphdr *t = cur;

		if ((void *)(t + 1) > data_end)
			return RZ_BAD;
		__u32 doff = t->doff;
		if (doff < 5)
			return RZ_BAD;
		if (cur + doff * 4 > data_end)
			return RZ_BAD;
		p->sport = bpf_ntohs(t->source);
		p->dport = bpf_ntohs(t->dest);
		p->tcp_flags = ((__u8 *)t)[13];
		return RZ_OK;
	}
	if (p->l4proto == RZ_IPPROTO_UDP) {
		struct udphdr *u = cur;

		if ((void *)(u + 1) > data_end)
			return RZ_BAD;
		p->sport = bpf_ntohs(u->source);
		p->dport = bpf_ntohs(u->dest);
		return RZ_OK;
	}
	if (p->l4proto == RZ_IPPROTO_ICMP || p->l4proto == RZ_IPPROTO_ICMPV6) {
		__u8 *ic = cur;

		if ((void *)(ic + 8) > data_end)
			return RZ_BAD;
		p->icmp_type = ic[0];
		p->icmp_code = ic[1];
		p->sport = ((__u16)ic[4] << 8) | ic[5]; /* идентификатор эхо */
		return RZ_OK;
	}
	return RZ_OK; /* прочие протоколы: только L3 */
}

static __always_inline int rz_parse_v4(void *cur, void *data, void *data_end, struct rz_pkt *p)
{
	struct iphdr *ip = cur;

	if ((void *)(ip + 1) > data_end)
		return RZ_BAD;
	if (ip->version != 4 || ip->ihl < 5)
		return RZ_BAD;
	__u32 hl = ip->ihl * 4;
	if (cur + hl > data_end)
		return RZ_BAD;
	if (bpf_ntohs(ip->tot_len) < hl)
		return RZ_BAD;
	p->family = 4;
	__builtin_memcpy(p->saddr, &ip->saddr, 4);
	__builtin_memcpy(p->daddr, &ip->daddr, 4);
	p->l4proto = ip->protocol;
	if (bpf_ntohs(ip->frag_off) & 0x1FFF) {
		p->frag = 1;
		return RZ_OK;
	}
	return rz_parse_l4(cur + hl, data, data_end, p);
}

static __always_inline int rz_parse_v6(void *cur, void *data, void *data_end, struct rz_pkt *p)
{
	struct ipv6hdr *ip6 = cur;

	if ((void *)(ip6 + 1) > data_end)
		return RZ_BAD;
	if (ip6->version != 6)
		return RZ_BAD;
	p->family = 6;
	__builtin_memcpy(p->saddr, &ip6->saddr, 16);
	__builtin_memcpy(p->daddr, &ip6->daddr, 16);
	__u8 nh = ip6->nexthdr;
	cur = ip6 + 1;

#pragma unroll
	for (int i = 0; i < 4; i++) {
		if (nh == RZ_IPPROTO_HOPOPTS || nh == RZ_IPPROTO_ROUTING || nh == RZ_IPPROTO_DSTOPTS) {
			struct rz_v6ext *eh = cur;

			if ((void *)(eh + 1) > data_end)
				return RZ_BAD;
			nh = eh->nexthdr;
			cur += ((__u32)eh->hdrlen + 1) * 8;
		} else if (nh == RZ_IPPROTO_FRAGMENT) {
			struct rz_v6frag *fh = cur;

			if ((void *)(fh + 1) > data_end)
				return RZ_BAD;
			nh = fh->nexthdr;
			if (bpf_ntohs(fh->frag_off) & 0xFFF8) {
				p->l4proto = nh;
				p->frag = 1;
				return RZ_OK;
			}
			cur = fh + 1;
		} else {
			break;
		}
	}
	p->l4proto = nh;
	return rz_parse_l4(cur, data, data_end, p);
}

/* Разобрать кадр. RZ_OK — IP-пакет разобран, RZ_SKIP — не IP, RZ_BAD — битый. */
static __always_inline int rz_parse(void *data, void *data_end, struct rz_pkt *p)
{
	struct ethhdr *eth = data;
	void *cur;

	p->len = data_end - data;
	if ((void *)(eth + 1) > data_end)
		return RZ_BAD;
	__u16 proto = bpf_ntohs(eth->h_proto);
	cur = eth + 1;

#pragma unroll
	for (int i = 0; i < 2; i++) {
		if (proto == RZ_ETH_P_8021Q || proto == RZ_ETH_P_8021AD) {
			struct rz_vlan *vh = cur;

			if ((void *)(vh + 1) > data_end)
				return RZ_BAD;
			proto = bpf_ntohs(vh->proto);
			cur = vh + 1;
		}
	}
	p->l3proto = proto;
	p->l3off = cur - data;
	if (proto == RZ_ETH_P_IP)
		return rz_parse_v4(cur, data, data_end, p);
	if (proto == RZ_ETH_P_IPV6)
		return rz_parse_v6(cur, data, data_end, p);
	return RZ_SKIP;
}
