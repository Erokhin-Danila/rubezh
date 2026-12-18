// SPDX-License-Identifier: GPL-2.0
/* tc_ingress / tc_egress — цепочки input, forward, output (раздел 4.1–4.2):
 * определение направления, собственный conntrack, исполнение байт-кода правил. */
#include "maps.h"
#include "parse.h"
#include "conntrack.h"
#include "vm.h"
#include "reject.h"
#include "domain.h"

#define TC_ACT_OK   0
#define TC_ACT_SHOT 2
#define RZ_MARK_FWD 0x40000000
#define RZ_AF_INET  2
#define RZ_AF_INET6 10

static __always_inline void rz_count_ct(int st, __u64 len)
{
	if (st >= RZ_CT_NEW && st <= RZ_CT_UNTRACKED)
		rz_count(RZ_CNT_CT_NEW + st - RZ_CT_NEW, len);
}

static __always_inline int rz_tc_verdict(struct __sk_buff *skb, const struct rz_pkt *p, int v, __u8 hook)
{
	int r;

	if (v >= RZ_V_ACCEPT && v <= RZ_V_REJECT)
		rz_count(RZ_CNT_VERDICT + (hook - 1) * 3 + (v - 1), p->len);
	if (v == RZ_V_ACCEPT)
		return TC_ACT_OK;
	if (v == RZ_V_REJECT) {
		r = rz_reject(skb, p, hook == RZ_HOOK_OUTPUT);
		if (r >= 0)
			return r;            /* TC_ACT_REDIRECT: ответ RST / ICMP ушёл отправителю */
	}
	return TC_ACT_SHOT;
}

/* Пакет, который «Рубеж» не пропускает до исполнения правил (этап 12): чёрный список или
 * разорванное оператором соединение. may_reject — можно ответить отправителю (RST / ICMP):
 * на входе — всегда, на выходе — только своей программе (источник — адрес узла); пакет,
 * вернувшийся после NAT, просто отбрасывается, чтобы не слать сброс наружу. */
static __always_inline int rz_tc_stop(struct __sk_buff *skb, const struct rz_pkt *p, __u8 hook, int may_reject,
				      __u32 cnt)
{
	rz_count(cnt, p->len);
	if (may_reject && p->l4proto == RZ_IPPROTO_TCP && !(p->tcp_flags & RZ_TCP_RST)) {
		int r = rz_reject(skb, p, hook == RZ_HOOK_OUTPUT);

		if (r >= 0)
			return r;
	}
	return TC_ACT_SHOT;
}

/* Отказ фильтра сайтов (этап 18): TCP — сброс, UDP (QUIC) — ICMP «порт недоступен». */
static __always_inline int rz_tc_block(struct __sk_buff *skb, const struct rz_pkt *p, __u8 hook, int may_reject)
{
	rz_count(RZ_CNT_VERDICT + (hook - 1) * 3 + 2, p->len);
	if (may_reject && !(p->l4proto == RZ_IPPROTO_TCP && (p->tcp_flags & RZ_TCP_RST))) {
		int r = rz_reject(skb, p, hook == RZ_HOOK_OUTPUT);

		if (r >= 0)
			return r;
	}
	return TC_ACT_SHOT;
}

/* Ответ, собранный rz_reject, не проверяется повторно. */
static __always_inline int rz_is_reply(struct __sk_buff *skb)
{
	if (!(skb->mark & RZ_MARK_REJ))
		return 0;
	skb->mark &= ~RZ_MARK_REJ;
	return 1;
}

/* Выходной интерфейс транзитного пакета по таблице маршрутизации ядра.
 * Возврат: 1 — ядро пакет не перешлёт (маршрута нет, адрес локальный/широковещательный/групповой,
 * пересылка выключена) — значит, это не транзит, а входящий; 0 — транзит, *oif — выход (0 — неизвестен). */
#define RZ_PACKET_BROADCAST 1   /* linux/if_packet.h */
#define RZ_PACKET_MULTICAST 2

static __noinline int rz_fib_oif(struct __sk_buff *skb, const struct rz_pkt *p, __u32 *oif)
{
	struct bpf_fib_lookup f = {};
	long r;

	f.ifindex = skb->ifindex;
	f.l4_protocol = p->l4proto;
	f.sport = bpf_htons(p->sport);
	f.dport = bpf_htons(p->dport);
	if (p->family == 4) {
		f.family = RZ_AF_INET;
		__builtin_memcpy(&f.ipv4_src, p->saddr, 4);
		__builtin_memcpy(&f.ipv4_dst, p->daddr, 4);
	} else {
		f.family = RZ_AF_INET6;
		__builtin_memcpy(f.ipv6_src, p->saddr, 16);
		__builtin_memcpy(f.ipv6_dst, p->daddr, 16);
	}
	r = bpf_fib_lookup(skb, &f, sizeof(f), 0);
	if (r == BPF_FIB_LKUP_RET_NOT_FWDED || r == BPF_FIB_LKUP_RET_FWD_DISABLED)
		return 1;
	*oif = (r == BPF_FIB_LKUP_RET_SUCCESS || r == BPF_FIB_LKUP_RET_NO_NEIGH) ? f.ifindex : 0;
	return 0;
}

/* Широковещательный или групповой пакет: ядро его не пересылает — это входящий.
 * (DHCP OFFER на 255.255.255.255, объявления маршрутизатора и обнаружение соседей IPv6 на ff02::…) */
static __always_inline int rz_is_bcast_mcast(const struct __sk_buff *skb, const struct rz_pkt *p)
{
	if (skb->pkt_type == RZ_PACKET_BROADCAST || skb->pkt_type == RZ_PACKET_MULTICAST)
		return 1;
	if (p->family == 4)
		return p->daddr[0] >= 224;        /* 224.0.0.0/4 и 240.0.0.0/4 вместе с 255.255.255.255 */
	return p->daddr[0] == 0xff;           /* ff00::/8 */
}

SEC("tc")
int tc_ingress(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct rz_pkt p = {};
	__u32 oif = 0;
	__u8 hook;
	int st;

	if (rz_is_reply(skb))
		return TC_ACT_OK;
	if (rz_parse(data, data_end, &p) != RZ_OK) {
		rz_count(RZ_CNT_TC_NONIP, skb->len);
		return TC_ACT_OK;
	}
	p.len = skb->len;
	if (rz_is_local(&p) || rz_is_bcast_mcast(skb, &p) || rz_fib_oif(skb, &p, &oif)) {
		hook = RZ_HOOK_INPUT;
		oif = 0;
		rz_count(RZ_CNT_TC_INPUT, p.len);
	} else {
		hook = RZ_HOOK_FORWARD;
		rz_count(RZ_CNT_TC_FORWARD, p.len);
	}
	/* чёрный список (этап 12): источник — всегда и молча; назначение — у транзита,
	 * клиенту за шлюзом — отказ (RST), чтобы его программа сразу получила ошибку */
	if (rz_bl_hit(p.family, p.saddr))
		return rz_tc_stop(skb, &p, hook, 0, RZ_CNT_TC_DROP_BL);
	if (hook == RZ_HOOK_FORWARD && rz_bl_hit(p.family, p.daddr))
		return rz_tc_stop(skb, &p, hook, 1, RZ_CNT_TC_DROP_BL);
	st = rz_ct_process(data, data_end, &p, hook, skb->ifindex);
	if (st == RZ_CT_KILLED)
		return rz_tc_stop(skb, &p, hook, 1, RZ_CNT_CT_KILLED);
	rz_count_ct(st, p.len);

	int dom = RZ_DOM_NONE;

	if (hook == RZ_HOOK_FORWARD) {
		dom = rz_dom_step(skb, &p, hook, st);
		if (dom == RZ_DOM_WAIT)
			return TC_ACT_SHOT;
		if (dom == RZ_DOM_BLOCK)
			return rz_tc_block(skb, &p, hook, 1);
	}

	int v = rz_tc_verdict(skb, &p, rz_filter_dom(&p, hook, st, skb->ifindex, oif, skb->mark, skb->ifindex,
						     dom == RZ_DOM_OK), hook);

	if (v == TC_ACT_OK && hook == RZ_HOOK_FORWARD)
		skb->mark |= RZ_MARK_FWD; /* на egress выходного интерфейса — не повторять */
	return v;
}

SEC("tc")
int tc_egress(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct rz_pkt p = {};
	int st;

	if (skb->mark & RZ_MARK_FWD) {
		skb->mark &= ~RZ_MARK_FWD;
		return TC_ACT_OK; /* транзит уже проверен на входе */
	}
	if (rz_is_reply(skb))
		return TC_ACT_OK;
	if (rz_parse(data, data_end, &p) != RZ_OK) {
		rz_count(RZ_CNT_TC_NONIP, skb->len);
		return TC_ACT_OK;
	}
	p.len = skb->len;
	rz_count(RZ_CNT_TC_OUTPUT, p.len);
	if (rz_bl_hit(p.family, p.daddr))
		return rz_tc_stop(skb, &p, RZ_HOOK_OUTPUT, rz_is_local_addr(p.family, p.saddr), RZ_CNT_TC_DROP_BL);
	st = rz_ct_process(data, data_end, &p, RZ_HOOK_OUTPUT, skb->ifindex);
	if (st == RZ_CT_KILLED)
		return rz_tc_stop(skb, &p, RZ_HOOK_OUTPUT, rz_is_local_addr(p.family, p.saddr), RZ_CNT_CT_KILLED);
	rz_count_ct(st, p.len);

	int dom = rz_dom_step(skb, &p, RZ_HOOK_OUTPUT, st);

	if (dom == RZ_DOM_WAIT)
		return TC_ACT_SHOT;
	if (dom == RZ_DOM_BLOCK)
		return rz_tc_block(skb, &p, RZ_HOOK_OUTPUT, rz_is_local_addr(p.family, p.saddr));
	return rz_tc_verdict(skb, &p, rz_filter_dom(&p, RZ_HOOK_OUTPUT, st, 0, skb->ifindex, skb->mark,
						     skb->ifindex, dom == RZ_DOM_OK), RZ_HOOK_OUTPUT);
}

char LICENSE[] SEC("license") = "GPL";
