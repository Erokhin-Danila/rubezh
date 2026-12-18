/* Собственный трекер соединений (раздел 4.4 архитектуры). */
#pragma once
#include "maps.h"
#include "parse.h"

#define RZ_SEC 1000000000ULL

/* Состояние для правил (ct state) */
enum {
	RZ_CT_NEW = 1,
	RZ_CT_ESTABLISHED = 2,
	RZ_CT_RELATED = 3,
	RZ_CT_INVALID = 4,
	RZ_CT_UNTRACKED = 5, /* прочие протоколы и служебные ICMP */
	RZ_CT_KILLED = 6,    /* соединение разорвано оператором (этап 12): правила не исполняются */
};

/* Внутренний автомат TCP */
enum {
	RZ_TCP_NONE = 0,
	RZ_TCP_SYN_SENT = 1,
	RZ_TCP_SYN_RECV = 2,
	RZ_TCP_ESTABLISHED = 3,
	RZ_TCP_FIN_WAIT = 4,
	RZ_TCP_TIME_WAIT = 5,
	RZ_TCP_CLOSE = 6,
};

/* Хук, на котором запись создана */
enum { RZ_HOOK_INPUT = 1, RZ_HOOK_FORWARD = 2, RZ_HOOK_OUTPUT = 3 };

#define RZ_CTF_PICKUP 0x1 /* подхвачено посреди соединения */
#define RZ_CTF_DOMDONE 0x2 /* имя сайта соединения обработано (этап 18) */
#define RZ_CTF_DOMWAIT 0x4 /* соединение ждёт решения оператора по сайту: разбирать повторы без ограничения */

struct rz_ct_key {
	__u8  family;
	__u8  proto;
	__u16 port_lo;
	__u16 port_hi;
	__u16 pad;
	__u8  addr_lo[16];
	__u8  addr_hi[16];
};

struct rz_ct {
	__u64 created;  /* CLOCK_BOOTTIME, нс */
	__u64 last;
	__u64 pkts[2];  /* [0] — от инициатора, [1] — ответ */
	__u64 bytes[2];
	__u32 ifindex;
	__u32 pid;      /* программа-владелец (этап 7) */
	__u8  tcp_state;
	__u8  orig_dir; /* сторона-инициатор: 0 — «lo», 1 — «hi» ключа */
	__u8  seen_reply;
	__u8  hook;
	__u8  flags;
	__u8  pad[3];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 262144);
	__type(key, struct rz_ct_key);
	__type(value, struct rz_ct);
} ct_table SEC(".maps");

/* Разорванные оператором соединения (этап 12): ключ conntrack → срок (CLOCK_BOOTTIME, нс).
 * Пакеты такого соединения отбрасываются (TCP — сброс), новый SYN с тем же ключом снимает отметку. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct rz_ct_key);
	__type(value, __u64);
} ct_killed SEC(".maps");

struct rz_addr_key {
	__u8 family;
	__u8 pad[3];
	__u8 addr[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct rz_addr_key);
	__type(value, __u32); /* ifindex */
} local_addrs SEC(".maps");

/* Рабочая область conntrack: крупные временные структуры вне стека
 * (стек цепочки подпрограмм eBPF ограничен 512 байтами). */
struct rz_ct_scratch {
	struct rz_ct_key k;  /* ключ текущего пакета */
	struct rz_ct     n;  /* новая запись */
	struct rz_ct_key rk; /* ключ из ICMP-ошибки */
	__u8 sa[16];
	__u8 da[16];
	/* для фильтра сайтов (этап 18): пакет от инициатора, его номер в этом направлении, флаги записи */
	__u8  orig;
	__u8  cflags;
	__u16 pad;
	__u32 npk;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rz_ct_scratch);
} ct_scratch SEC(".maps");

static __always_inline struct rz_ct_scratch *rz_scratch(void)
{
	__u32 z = 0;

	return bpf_map_lookup_elem(&ct_scratch, &z);
}

static __always_inline int rz_is_local_addr(__u8 family, const __u8 *addr)
{
	struct rz_addr_key k = { .family = family };

	__builtin_memcpy(k.addr, addr, 16);
	return bpf_map_lookup_elem(&local_addrs, &k) != NULL;
}

static __always_inline int rz_is_local(const struct rz_pkt *p)
{
	return rz_is_local_addr(p->family, p->daddr);
}

static __always_inline int rz_addr_cmp(const __u8 *a, const __u8 *b)
{
#pragma unroll
	for (int i = 0; i < 16; i++) {
		if (a[i] < b[i])
			return -1;
		if (a[i] > b[i])
			return 1;
	}
	return 0;
}

static __always_inline int rz_icmp_echo(__u8 proto, __u8 type)
{
	if (proto == RZ_IPPROTO_ICMP)
		return type == 8 || type == 0;
	return type == 128 || type == 129;
}

static __always_inline int rz_icmp_echo_request(__u8 proto, __u8 type)
{
	return proto == RZ_IPPROTO_ICMP ? type == 8 : type == 128;
}

/* ICMP-ошибки, несущие заголовок исходного пакета */
static __always_inline int rz_icmp_error(__u8 proto, __u8 type)
{
	if (proto == RZ_IPPROTO_ICMP)
		return type == 3 || type == 11 || type == 12;
	return type >= 1 && type <= 4;
}

/* Нормализованный ключ; возвращает направление пакета: 0 — от «lo», 1 — от «hi». */
static __always_inline __u8 rz_ct_make_key(__u8 family, __u8 proto, const __u8 *sa, const __u8 *da,
					   __u16 sp, __u16 dp, struct rz_ct_key *k)
{
	int c = rz_addr_cmp(sa, da);

	k->family = family;
	k->proto = proto;
	if (c < 0 || (c == 0 && sp <= dp)) {
		__builtin_memcpy(k->addr_lo, sa, 16);
		__builtin_memcpy(k->addr_hi, da, 16);
		k->port_lo = sp;
		k->port_hi = dp;
		return 0;
	}
	__builtin_memcpy(k->addr_lo, da, 16);
	__builtin_memcpy(k->addr_hi, sa, 16);
	k->port_lo = dp;
	k->port_hi = sp;
	return 1;
}

static __always_inline __u64 rz_ct_timeout(const struct rz_ct_key *k, const struct rz_ct *e)
{
	if (k->proto == RZ_IPPROTO_TCP) {
		switch (e->tcp_state) {
		case RZ_TCP_ESTABLISHED:
			return 432000 * RZ_SEC;
		case RZ_TCP_CLOSE:
			return 10 * RZ_SEC;
		default:
			return 120 * RZ_SEC;
		}
	}
	if (k->proto == RZ_IPPROTO_UDP)
		return (e->seen_reply ? 180 : 30) * RZ_SEC;
	return 30 * RZ_SEC;
}

/* Поиск соединения по заголовку, вложенному в ICMP-ошибку → RELATED/INVALID. */
static __noinline int rz_ct_related(void *data, void *data_end, const struct rz_pkt *p)
{
	struct rz_ct_scratch *s = rz_scratch();
	__u32 off = (p->l4off + 8) & 0x1fff;
	__u8 *in = data + off;
	__u8 proto;
	__u16 sp = 0, dp = 0;
	__u32 hl;

	if (!s)
		return RZ_CT_INVALID;
	__builtin_memset(s->sa, 0, 16);
	__builtin_memset(s->da, 0, 16);
	if (p->family == 4) {
		if ((void *)(in + 20) > data_end)
			return RZ_CT_INVALID;
		hl = (in[0] & 0x0f) * 4;
		if (hl < 20)
			return RZ_CT_INVALID;
		proto = in[9];
		__builtin_memcpy(s->sa, in + 12, 4);
		__builtin_memcpy(s->da, in + 16, 4);
	} else {
		if ((void *)(in + 40) > data_end)
			return RZ_CT_INVALID;
		hl = 40;
		proto = in[6];
		__builtin_memcpy(s->sa, in + 8, 16);
		__builtin_memcpy(s->da, in + 24, 16);
	}
	__u8 *l4 = data + ((off + hl) & 0x1fff);

	if ((void *)(l4 + 8) > data_end)
		return RZ_CT_INVALID;
	if (proto == RZ_IPPROTO_TCP || proto == RZ_IPPROTO_UDP) {
		sp = ((__u16)l4[0] << 8) | l4[1];
		dp = ((__u16)l4[2] << 8) | l4[3];
	} else if (proto == RZ_IPPROTO_ICMP || proto == RZ_IPPROTO_ICMPV6) {
		sp = dp = ((__u16)l4[4] << 8) | l4[5];
	} else {
		return RZ_CT_INVALID;
	}

	__builtin_memset(&s->rk, 0, sizeof(s->rk));
	rz_ct_make_key(p->family, proto, s->sa, s->da, sp, dp, &s->rk);
	return bpf_map_lookup_elem(&ct_table, &s->rk) ? RZ_CT_RELATED : RZ_CT_INVALID;
}

static __always_inline void rz_tcp_advance(struct rz_ct *e, __u8 f, int reply)
{
	if (f & RZ_TCP_RST) {
		e->tcp_state = RZ_TCP_CLOSE;
		return;
	}
	switch (e->tcp_state) {
	case RZ_TCP_SYN_SENT:
		if (reply && (f & RZ_TCP_SYN) && (f & RZ_TCP_ACK))
			e->tcp_state = RZ_TCP_SYN_RECV;
		break;
	case RZ_TCP_SYN_RECV:
		if (!reply && (f & RZ_TCP_ACK) && !(f & RZ_TCP_SYN))
			e->tcp_state = RZ_TCP_ESTABLISHED;
		break;
	case RZ_TCP_ESTABLISHED:
		if (f & RZ_TCP_FIN)
			e->tcp_state = RZ_TCP_FIN_WAIT;
		break;
	case RZ_TCP_FIN_WAIT:
		if (f & RZ_TCP_FIN)
			e->tcp_state = RZ_TCP_TIME_WAIT;
		break;
	}
}

/* Основная функция: обновить conntrack и вернуть ct state пакета. */
/* __noinline: отдельная подпрограмма eBPF со своим кадром стека (лимит 512 байт на кадр). */
static __noinline int rz_ct_process(void *data, void *data_end, const struct rz_pkt *p,
					 __u8 hook, __u32 ifindex)
{
	__u8 proto = p->l4proto;
	__u16 sp = p->sport, dp = p->dport;
	int icmp = proto == RZ_IPPROTO_ICMP || proto == RZ_IPPROTO_ICMPV6;

	if (p->frag)
		return RZ_CT_UNTRACKED;
	if (icmp) {
		if (rz_icmp_error(proto, p->icmp_type))
			return rz_ct_related(data, data_end, p);
		if (!rz_icmp_echo(proto, p->icmp_type))
			return RZ_CT_UNTRACKED;
		dp = sp; /* обе стороны эхо — по идентификатору */
	} else if (proto != RZ_IPPROTO_TCP && proto != RZ_IPPROTO_UDP) {
		return RZ_CT_UNTRACKED;
	}

	struct rz_ct_scratch *s = rz_scratch();

	if (!s)
		return RZ_CT_UNTRACKED;
	struct rz_ct_key *k = &s->k;

	__builtin_memset(k, 0, sizeof(*k));
	__u8 dir = rz_ct_make_key(p->family, proto, p->saddr, p->daddr, sp, dp, k);

	s->orig = 1;
	s->cflags = 0;
	s->npk = 1;
	__u64 now = bpf_ktime_get_boot_ns();
	__u8 f = p->tcp_flags;
	__u64 *kill = bpf_map_lookup_elem(&ct_killed, k);

	if (kill) {
		if (*kill < now)
			bpf_map_delete_elem(&ct_killed, k);              /* срок вышел */
		else if (proto == RZ_IPPROTO_TCP && (f & (RZ_TCP_SYN | RZ_TCP_ACK)) == RZ_TCP_SYN)
			bpf_map_delete_elem(&ct_killed, k);              /* новое соединение с тем же набором */
		else
			return RZ_CT_KILLED;
	}
	struct rz_ct *e = bpf_map_lookup_elem(&ct_table, k);

	if (e && now - e->last > rz_ct_timeout(k, e)) {
		bpf_map_delete_elem(&ct_table, k);
		e = NULL;
	}
	/* Новый SYN на закрытое соединение — начать заново */
	if (e && proto == RZ_IPPROTO_TCP && (f & (RZ_TCP_SYN | RZ_TCP_ACK)) == RZ_TCP_SYN &&
	    (e->tcp_state == RZ_TCP_TIME_WAIT || e->tcp_state == RZ_TCP_CLOSE)) {
		bpf_map_delete_elem(&ct_table, k);
		e = NULL;
	}

	if (!e) {
		struct rz_ct *n = &s->n;
		int st = RZ_CT_NEW;

		__builtin_memset(n, 0, sizeof(*n));
		n->created = now;
		n->last = now;
		n->ifindex = ifindex;
		n->orig_dir = dir;
		n->hook = hook;
		n->pkts[0] = 1;
		n->bytes[0] = p->len;
		if (proto == RZ_IPPROTO_TCP) {
			if ((f & (RZ_TCP_SYN | RZ_TCP_ACK)) == RZ_TCP_SYN) {
				n->tcp_state = RZ_TCP_SYN_SENT;
			} else if ((f & RZ_TCP_ACK) && !(f & (RZ_TCP_RST | RZ_TCP_SYN | RZ_TCP_FIN))) {
				n->tcp_state = RZ_TCP_ESTABLISHED; /* подхват */
				n->seen_reply = 1;
				n->flags = RZ_CTF_PICKUP;
				st = RZ_CT_ESTABLISHED;
			} else {
				return RZ_CT_INVALID;
			}
		} else if (icmp && !rz_icmp_echo_request(proto, p->icmp_type)) {
			return RZ_CT_INVALID; /* эхо-ответ без запроса */
		}
		bpf_map_update_elem(&ct_table, k, n, BPF_ANY);
		return st;
	}

	int reply = dir != e->orig_dir;

	s->orig = !reply;
	s->cflags = e->flags;
	s->npk = __sync_fetch_and_add(&e->pkts[reply & 1], 1) + 1;
	__sync_fetch_and_add(&e->bytes[reply & 1], p->len);
	e->last = now;
	if (reply)
		e->seen_reply = 1;
	if (proto == RZ_IPPROTO_TCP)
		rz_tcp_advance(e, f, reply);
	return e->seen_reply ? RZ_CT_ESTABLISHED : RZ_CT_NEW;
}
