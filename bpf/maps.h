/* Общие карты eBPF «Рубежа» (раздел 4.3 архитектуры). */
#pragma once
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

/* ---------- счётчики ---------- */
struct rz_counter {
	__u64 packets;
	__u64 bytes;
};

/* Номера служебных счётчиков; счётчики правил пойдут с RZ_CNT_RULES. */
enum {
	RZ_CNT_XDP_TOTAL = 0,
	RZ_CNT_XDP_DROP_BL = 1,
	RZ_CNT_XDP_DROP_BAD = 2,
	RZ_CNT_XDP_DROP_SYN = 3,
	RZ_CNT_XDP_PASS = 4,
	RZ_CNT_XDP_NONIP = 5,
	RZ_CNT_TC_INPUT = 8,
	RZ_CNT_TC_FORWARD = 9,
	RZ_CNT_TC_OUTPUT = 10,
	RZ_CNT_TC_NONIP = 11,
	RZ_CNT_CT_NEW = 12, /* + (ct state - 1): NEW, EST, REL, INV, UNTRACKED */
	RZ_CNT_TC_DROP_BL = 18, /* TC: адрес из чёрного списка (этап 12) */
	RZ_CNT_CT_KILLED = 19,  /* TC: пакет разорванного соединения (этап 12) */
	RZ_CNT_VERDICT = 24, /* + (хук - 1) * 3 + (вердикт - 1): accept, drop, reject */
	RZ_CNT_RULES = 64,
	RZ_CNT_MAX = 4096,
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, RZ_CNT_MAX);
	__type(key, __u32);
	__type(value, struct rz_counter);
} counters SEC(".maps");

static __always_inline void rz_count(__u32 id, __u64 len)
{
	struct rz_counter *c = bpf_map_lookup_elem(&counters, &id);

	if (c) {
		c->packets++;
		c->bytes += len;
	}
}

/* ---------- настройки ---------- */
#define RZ_CFG_DROP_BAD 0x1
#define RZ_CFG_LEARNING 0x2   /* режим обучения: ask = accept + событие */
#define RZ_CFG_STRICT   0x4   /* строгий режим: ask = drop без запроса */

struct rz_config {
	__u32 active_gen; /* активное поколение правил (этап 6) */
	__u32 flags;      /* RZ_CFG_* */
	__u32 syn_rate;   /* SYN в секунду на источник, 0 — выкл. */
	__u32 syn_burst;  /* запас корзины */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rz_config);
} rz_config SEC(".maps");

static __always_inline struct rz_config *rz_cfg(void)
{
	__u32 k = 0;

	return bpf_map_lookup_elem(&rz_config, &k);
}

/* ---------- чёрный список (LPM) ---------- */
struct rz_lpm4 {
	__u32 prefixlen;
	__u8  addr[4];
};

struct rz_lpm6 {
	__u32 prefixlen;
	__u8  addr[16];
};

struct rz_bl_val {
	__u64 expires; /* CLOCK_BOOTTIME, нс; 0 — бессрочно */
	__u64 hits;
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 262144);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct rz_lpm4);
	__type(value, struct rz_bl_val);
} blacklist_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 262144);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct rz_lpm6);
	__type(value, struct rz_bl_val);
} blacklist_v6 SEC(".maps");

/* 1 — адрес в чёрном списке (и срок не истёк). Общая проверка для XDP и TC.
 * Значение в LPM_TRIE лежит сразу за ключом и может быть не выровнено: атомарная
 * операция через границу строки кэша = «split lock», ядро на Intel падает (Oops).
 * Поэтому счётчик — обычное увеличение (при гонке возможна потеря единицы в статистике). */
static __always_inline int rz_bl_hit(__u8 family, const __u8 *addr)
{
	struct rz_bl_val *v;

	if (family == 4) {
		struct rz_lpm4 k = { .prefixlen = 32 };

		__builtin_memcpy(k.addr, addr, 4);
		v = bpf_map_lookup_elem(&blacklist_v4, &k);
	} else {
		struct rz_lpm6 k = { .prefixlen = 128 };

		__builtin_memcpy(k.addr, addr, 16);
		v = bpf_map_lookup_elem(&blacklist_v6, &k);
	}
	if (!v)
		return 0;
	if (v->expires && v->expires < bpf_ktime_get_boot_ns())
		return 0;
	v->hits++;
	return 1;
}

/* ---------- ограничение SYN на источник ---------- */
struct rz_src {
	__u8 family;
	__u8 pad[3];
	__u8 addr[16];
};

struct rz_bucket {
	__u64 tokens; /* в «нанотокенах»: 1 SYN = 1e9 */
	__u64 last;   /* bpf_ktime_get_ns */
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct rz_src);
	__type(value, struct rz_bucket);
} syn_limit SEC(".maps");
