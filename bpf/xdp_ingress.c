// SPDX-License-Identifier: GPL-2.0
/* xdp_ingress — ранний отсев на приёме (раздел 4.2): битые пакеты,
 * чёрный список источников (LPM), ограничение SYN на источник. */
#include "maps.h"
#include "parse.h"

#define RZ_NS 1000000000ULL

/* 1 — источник в чёрном списке (и срок не истёк). */
static __always_inline int rz_blacklisted(const struct rz_pkt *p)
{
	struct rz_bl_val *v;

	if (p->family == 4) {
		struct rz_lpm4 k = { .prefixlen = 32 };

		__builtin_memcpy(k.addr, p->saddr, 4);
		v = bpf_map_lookup_elem(&blacklist_v4, &k);
	} else {
		struct rz_lpm6 k = { .prefixlen = 128 };

		__builtin_memcpy(k.addr, p->saddr, 16);
		v = bpf_map_lookup_elem(&blacklist_v6, &k);
	}
	if (!v)
		return 0;
	if (v->expires && v->expires < bpf_ktime_get_boot_ns())
		return 0;
	/* Значение в LPM_TRIE лежит сразу за ключом и может быть не выровнено: атомарная
	 * операция через границу строки кэша = «split lock», ядро на Intel падает (Oops).
	 * Поэтому — обычное увеличение (при гонке возможна потеря единицы в статистике). */
	v->hits++;
	return 1;
}

/* Корзина токенов: 1 — SYN можно пропустить. */
static __always_inline int rz_syn_allowed(const struct rz_pkt *p, const struct rz_config *cfg)
{
	struct rz_src key = { .family = p->family };
	struct rz_bucket *b;
	__u64 now = bpf_ktime_get_ns();
	__u64 burst = cfg->syn_burst ? cfg->syn_burst : cfg->syn_rate;
	__u64 cap = burst * RZ_NS;
	__u64 tokens, el;

	__builtin_memcpy(key.addr, p->saddr, 16);
	b = bpf_map_lookup_elem(&syn_limit, &key);
	if (!b) {
		struct rz_bucket nb = { .tokens = cap - RZ_NS, .last = now };

		bpf_map_update_elem(&syn_limit, &key, &nb, BPF_ANY);
		return 1;
	}
	el = now - b->last;
	tokens = b->tokens;
	if (el >= 64 * RZ_NS)
		tokens = cap;
	else
		tokens += el * cfg->syn_rate;
	if (tokens > cap)
		tokens = cap;
	b->last = now;
	if (tokens < RZ_NS) {
		b->tokens = tokens;
		return 0;
	}
	b->tokens = tokens - RZ_NS;
	return 1;
}

SEC("xdp")
int xdp_ingress(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct rz_pkt p = {};
	struct rz_config *cfg = rz_cfg();
	int r;

	rz_count(RZ_CNT_XDP_TOTAL, data_end - data);
	if (!cfg)
		return XDP_PASS;

	r = rz_parse(data, data_end, &p);
	if (r == RZ_SKIP) {
		rz_count(RZ_CNT_XDP_NONIP, p.len);
		return XDP_PASS;
	}
	if (r == RZ_BAD) {
		if (cfg->flags & RZ_CFG_DROP_BAD) {
			rz_count(RZ_CNT_XDP_DROP_BAD, p.len);
			return XDP_DROP;
		}
		rz_count(RZ_CNT_XDP_PASS, p.len);
		return XDP_PASS;
	}

	if (rz_blacklisted(&p)) {
		rz_count(RZ_CNT_XDP_DROP_BL, p.len);
		return XDP_DROP;
	}

	if (p.l4proto == RZ_IPPROTO_TCP && !p.frag) {
		if ((cfg->flags & RZ_CFG_DROP_BAD) && rz_tcp_flags_bad(p.tcp_flags)) {
			rz_count(RZ_CNT_XDP_DROP_BAD, p.len);
			return XDP_DROP;
		}
		if (cfg->syn_rate && (p.tcp_flags & (RZ_TCP_SYN | RZ_TCP_ACK)) == RZ_TCP_SYN &&
		    !rz_syn_allowed(&p, cfg)) {
			rz_count(RZ_CNT_XDP_DROP_SYN, p.len);
			return XDP_DROP;
		}
	}

	rz_count(RZ_CNT_XDP_PASS, p.len);
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
