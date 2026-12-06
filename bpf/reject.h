/* Вердикт reject (как в nftables): вместо молчаливого отброса отправителю уходит
 *   TCP  → сегмент RST (IPv4 и IPv6);
 *   UDP  → ICMP «порт недоступен» (тип 3, код 3) / ICMPv6 (тип 1, код 4).
 * Пакет переделывается на месте (bpf_skb_change_tail, bpf_skb_adjust_room) и разворачивается:
 *   на приёме (input, forward) — отправляется обратно в тот же интерфейс (bpf_redirect);
 *   на передаче (output)       — вбрасывается во входящий путь узла (BPF_F_INGRESS), и локальный
 *                                сокет сразу получает «соединение отклонено».
 * Сгенерированный ответ помечается RZ_MARK_REJ, и tc_ingress/tc_egress его не проверяют.
 * Остальные протоколы (ICMP и т. п.) — отброс, как и пакеты с параметрами IPv4 или
 * расширенными заголовками IPv6 (кроме случаев, когда ответ собрать нельзя — тоже отброс). */
#pragma once
#include "parse.h"

#define RZ_MARK_REJ 0x20000000
#define RZ_MAX_L3OFF 22          /* Ethernet + две метки VLAN */

struct rz_eth  { __u8 dst[6]; __u8 src[6]; __u16 proto; };
struct rz_ip4  { __u8 vihl; __u8 tos; __u16 tot_len; __u16 id; __u16 frag; __u8 ttl; __u8 proto;
		 __u16 check; __u32 saddr; __u32 daddr; };
struct rz_ip6  { __u32 vtcfl; __u16 plen; __u8 nexthdr; __u8 hop; __u8 saddr[16]; __u8 daddr[16]; };
struct rz_tcp  { __u16 sport; __u16 dport; __u32 seq; __u32 ack; __u8 doff; __u8 flags; __u16 win;
		 __u16 check; __u16 urg; };
struct rz_icmp { __u8 type; __u8 code; __u16 check; __u32 unused; };
struct rz_ph6  { __u8 saddr[16]; __u8 daddr[16]; __u32 len; __u8 zero[3]; __u8 nexthdr; };
struct rz_ph4  { __u32 saddr; __u32 daddr; __u8 zero; __u8 proto; __u16 len; };

#define RZ_TH_FIN 0x01
#define RZ_TH_SYN 0x02
#define RZ_TH_RST 0x04
#define RZ_TH_ACK 0x10

static __always_inline __u16 rz_fold(__s64 s)
{
	__u64 x = (__u64)s & 0xffffffff;

	x = (x & 0xffff) + (x >> 16);
	x = (x & 0xffff) + (x >> 16);
	return ~x & 0xffff;
}

/* Переставить MAC-адреса. Через вспомогательные функции, а не указатели: проверку границ
 * для начала кадра компилятор считает лишней и выбрасывает, а верификатор её требует. */
static __always_inline int rz_swap_mac(struct __sk_buff *skb)
{
	__u8 m[12], w[12];

	if (bpf_skb_load_bytes(skb, 0, m, 12))
		return -1;
	__builtin_memcpy(w, m + 6, 6);
	__builtin_memcpy(w + 6, m, 6);
	return bpf_skb_store_bytes(skb, 0, w, 12, 0) ? -1 : 0;
}

/* Поля TCP исходного сегмента, нужные для RST. */
struct rz_rst_in {
	__u32 seq, ack, plen;
	__u16 sport, dport;
	__u8 flags;
};

static __always_inline void rz_fill_rst(struct rz_tcp *t, const struct rz_rst_in *in)
{
	t->sport = in->dport;
	t->dport = in->sport;
	t->doff = 5 << 4;
	t->win = 0;
	t->check = 0;
	t->urg = 0;
	if (in->flags & RZ_TH_ACK) {                 /* RFC 793: seq = их ack */
		t->seq = in->ack;
		t->ack = 0;
		t->flags = RZ_TH_RST;
	} else {
		__u32 a = in->seq + in->plen + !!(in->flags & RZ_TH_SYN) + !!(in->flags & RZ_TH_FIN);

		t->seq = 0;
		t->ack = bpf_htonl(a);
		t->flags = RZ_TH_RST | RZ_TH_ACK;
	}
}

static __noinline int rz_rst4(struct __sk_buff *skb, __u32 l3off)
{
	void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
	struct rz_rst_in in;
	struct rz_ip4 *ip;
	struct rz_tcp *t;
	struct rz_ph4 ph;
	__u32 sa, da;
	__s64 s;

	if (l3off > RZ_MAX_L3OFF)
		return -1;
	ip = data + l3off;
	t = (void *)(ip + 1);
	if ((void *)(t + 1) > end || ip->vihl != 0x45 || (t->flags & RZ_TH_RST))
		return -1;
	in.seq = bpf_ntohl(t->seq);
	in.ack = t->ack;
	in.flags = t->flags;
	in.sport = t->sport;
	in.dport = t->dport;
	in.plen = bpf_ntohs(ip->tot_len) - 20 - (t->doff >> 4) * 4;
	sa = ip->saddr;
	da = ip->daddr;

	if (bpf_skb_change_tail(skb, l3off + 40, 0))
		return -1;
	if (rz_swap_mac(skb))
		return -1;
	data = (void *)(long)skb->data;
	end = (void *)(long)skb->data_end;
	if (l3off > RZ_MAX_L3OFF || data + l3off + 40 > end)
		return -1;
	ip = data + l3off;
	t = (void *)(ip + 1);
	ip->tot_len = bpf_htons(40);
	ip->id = 0;
	ip->frag = bpf_htons(0x4000);
	ip->ttl = 64;
	ip->proto = RZ_IPPROTO_TCP;
	ip->saddr = da;
	ip->daddr = sa;
	ip->check = 0;
	rz_fill_rst(t, &in);
	ph = (struct rz_ph4){ .saddr = da, .daddr = sa, .proto = RZ_IPPROTO_TCP, .len = bpf_htons(20) };
	s = bpf_csum_diff(0, 0, (void *)&ph, sizeof(ph), 0);
	s = bpf_csum_diff(0, 0, (void *)t, 20, s);
	t->check = rz_fold(s);
	ip->check = rz_fold(bpf_csum_diff(0, 0, (void *)ip, 20, 0));
	return 0;
}

static __noinline int rz_rst6(struct __sk_buff *skb, __u32 l3off)
{
	void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
	struct rz_rst_in in;
	struct rz_ip6 *ip;
	struct rz_tcp *t;
	struct rz_ph6 ph = {};
	__s64 s;

	if (l3off > RZ_MAX_L3OFF)
		return -1;
	ip = data + l3off;
	t = (void *)(ip + 1);
	if ((void *)(t + 1) > end || ip->nexthdr != RZ_IPPROTO_TCP || (t->flags & RZ_TH_RST))
		return -1;
	in.seq = bpf_ntohl(t->seq);
	in.ack = t->ack;
	in.flags = t->flags;
	in.sport = t->sport;
	in.dport = t->dport;
	in.plen = bpf_ntohs(ip->plen) - (t->doff >> 4) * 4;
	__builtin_memcpy(ph.saddr, ip->daddr, 16);   /* ответ: адреса меняются местами */
	__builtin_memcpy(ph.daddr, ip->saddr, 16);

	if (bpf_skb_change_tail(skb, l3off + 60, 0))
		return -1;
	if (rz_swap_mac(skb))
		return -1;
	data = (void *)(long)skb->data;
	end = (void *)(long)skb->data_end;
	if (l3off > RZ_MAX_L3OFF || data + l3off + 60 > end)
		return -1;
	ip = data + l3off;
	t = (void *)(ip + 1);
	ip->plen = bpf_htons(20);
	ip->hop = 64;
	__builtin_memcpy(ip->saddr, ph.saddr, 16);
	__builtin_memcpy(ip->daddr, ph.daddr, 16);
	rz_fill_rst(t, &in);
	ph.len = bpf_htonl(20);
	ph.nexthdr = RZ_IPPROTO_TCP;
	s = bpf_csum_diff(0, 0, (void *)&ph, sizeof(ph), 0);
	s = bpf_csum_diff(0, 0, (void *)t, 20, s);
	t->check = rz_fold(s);
	return 0;
}

/* UDP/IPv4 → ICMP «порт недоступен»: [eth][новый IPv4][ICMP][исходный IPv4][8 байт UDP] */
static __noinline int rz_unreach4(struct __sk_buff *skb, __u32 l3off)
{
	void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
	struct rz_ip4 *ip;
	struct rz_icmp *ic;
	__u32 sa, da;

	if (l3off > RZ_MAX_L3OFF)
		return -1;
	ip = data + l3off;
	if ((void *)(ip + 1) + 8 > end || ip->vihl != 0x45)
		return -1;
	sa = ip->saddr;
	da = ip->daddr;
	if (bpf_skb_change_tail(skb, l3off + 28, 0) ||
	    bpf_skb_adjust_room(skb, 28, BPF_ADJ_ROOM_MAC, 0))
		return -1;
	if (rz_swap_mac(skb))
		return -1;
	data = (void *)(long)skb->data;
	end = (void *)(long)skb->data_end;
	if (l3off > RZ_MAX_L3OFF || data + l3off + 56 > end)
		return -1;
	ip = data + l3off;
	*ip = (struct rz_ip4){ .vihl = 0x45, .tos = 0xc0, .tot_len = bpf_htons(56), .ttl = 64,
			       .proto = RZ_IPPROTO_ICMP, .saddr = da, .daddr = sa };
	ip->check = rz_fold(bpf_csum_diff(0, 0, (void *)ip, 20, 0));
	ic = (void *)(ip + 1);
	*ic = (struct rz_icmp){ .type = 3, .code = 3 };
	ic->check = rz_fold(bpf_csum_diff(0, 0, (void *)ic, 36, 0));
	return 0;
}

/* UDP/IPv6 → ICMPv6 «порт недоступен»: [eth][новый IPv6][ICMPv6][исходный IPv6][8 байт UDP] */
static __noinline int rz_unreach6(struct __sk_buff *skb, __u32 l3off)
{
	void *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
	struct rz_ip6 *ip;
	struct rz_icmp *ic;
	struct rz_ph6 ph = {};
	__s64 s;

	if (l3off > RZ_MAX_L3OFF)
		return -1;
	ip = data + l3off;
	if ((void *)(ip + 1) + 8 > end || ip->nexthdr != RZ_IPPROTO_UDP)
		return -1;
	__builtin_memcpy(ph.saddr, ip->daddr, 16);
	__builtin_memcpy(ph.daddr, ip->saddr, 16);
	if (bpf_skb_change_tail(skb, l3off + 48, 0) ||
	    bpf_skb_adjust_room(skb, 48, BPF_ADJ_ROOM_MAC, 0))
		return -1;
	if (rz_swap_mac(skb))
		return -1;
	data = (void *)(long)skb->data;
	end = (void *)(long)skb->data_end;
	if (l3off > RZ_MAX_L3OFF || data + l3off + 96 > end)
		return -1;
	ip = data + l3off;
	ip->vtcfl = bpf_htonl(0x60000000);
	ip->plen = bpf_htons(56);
	ip->nexthdr = RZ_IPPROTO_ICMPV6;
	ip->hop = 64;
	__builtin_memcpy(ip->saddr, ph.saddr, 16);
	__builtin_memcpy(ip->daddr, ph.daddr, 16);
	ic = (void *)(ip + 1);
	*ic = (struct rz_icmp){ .type = 1, .code = 4 };
	ph.len = bpf_htonl(56);
	ph.nexthdr = RZ_IPPROTO_ICMPV6;
	s = bpf_csum_diff(0, 0, (void *)&ph, sizeof(ph), 0);
	s = bpf_csum_diff(0, 0, (void *)ic, 56, s);
	ic->check = rz_fold(s);
	return 0;
}

/* Собрать ответ и развернуть пакет. Возвращает код TC (TC_ACT_REDIRECT) или -1 — тогда отброс. */
static __always_inline int rz_reject(struct __sk_buff *skb, const struct rz_pkt *p, int egress)
{
	int r = -1;

	if (p->frag)
		return -1;
	if (p->family == 4 && p->l4proto == RZ_IPPROTO_TCP)
		r = rz_rst4(skb, p->l3off);
	else if (p->family == 6 && p->l4proto == RZ_IPPROTO_TCP && p->l4off == p->l3off + 40)
		r = rz_rst6(skb, p->l3off);
	else if (p->family == 4 && p->l4proto == RZ_IPPROTO_UDP)
		r = rz_unreach4(skb, p->l3off);
	else if (p->family == 6 && p->l4proto == RZ_IPPROTO_UDP && p->l4off == p->l3off + 40)
		r = rz_unreach6(skb, p->l3off);
	if (r)
		return -1;
	skb->mark |= RZ_MARK_REJ;
	return bpf_redirect(skb->ifindex, egress ? BPF_F_INGRESS : 0);
}
