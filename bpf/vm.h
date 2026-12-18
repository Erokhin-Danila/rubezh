/* Байт-код «Рубежа» и его интерпретатор (раздел 5.3 архитектуры).
 * Аналог виртуальной машины nf_tables, но исполняется программой eBPF. */
#pragma once
#include "maps.h"
#include "parse.h"
#include "conntrack.h"

#define RZ_PROG_MAX     4096   /* инструкций в одном поколении */
#define RZ_VM_STACK     16     /* глубина jump */
#define RZ_CHAIN_NONE   0xffffffff

/* ---------- инструкции ---------- */
enum {
	RZ_OP_NOP = 0,
	RZ_OP_LD = 1,      /* r[dreg] ← поле arg */
	RZ_OP_CMP = 2,     /* r[sreg].lo  <flags>  imm; нет → pc = arg */
	RZ_OP_CMP16 = 3,   /* r[sreg] ==/!= DATA (16 байт в следующей инструкции) */
	RZ_OP_AND = 4,     /* r[dreg].lo &= imm */
	RZ_OP_AND16 = 5,   /* r[dreg] &= DATA */
	RZ_OP_RANGE = 6,   /* lo ≤ r[sreg].lo ≤ hi; imm = lo | hi << 32; flags&1 — отрицание */
	RZ_OP_LOOKUP = 7,  /* r[sreg] ∈ набор imm; flags: 1 — отрицание, 2 — набор портов */
	RZ_OP_COUNTER = 8, /* counters[RZ_CNT_RULES + arg] */
	RZ_OP_LIMIT = 9,   /* корзина dreg|sreg<<8: imm = rate | burst << 32; flags: 1 — over, 2 — per saddr; нет → pc = arg */
	RZ_OP_LOG = 10,    /* событие в кольцевой буфер; arg — номер префикса, flags — вердикт правила */
	RZ_OP_VERDICT = 11,/* flags — вердикт, arg — цель jump/goto */
	RZ_OP_DATA = 12,   /* 16 байт константы для CMP16/AND16 */
};

enum {
	RZ_F_FAMILY = 1, RZ_F_L4PROTO, RZ_F_SADDR, RZ_F_DADDR, RZ_F_SPORT, RZ_F_DPORT,
	RZ_F_TCPFLAGS, RZ_F_ICMPTYPE, RZ_F_ICMPCODE, RZ_F_LEN, RZ_F_IIF, RZ_F_OIF,
	RZ_F_CTSTATE, RZ_F_MARK, RZ_F_HOOK,
	/* программа (только хук connect, cgroup): inode и устройство исполняемого файла,
	 * пользователь, группа, процесс, «известна ли» (разрешена оператором), имя команды (16 байт) */
	RZ_F_APPINO, RZ_F_APPDEV, RZ_F_UID, RZ_F_GID, RZ_F_PID, RZ_F_APPKNOWN, RZ_F_COMM,
	/* сайт (этап 18, хуки output/forward): есть ли имя, категория (1 опасный, 2 подозрительный,
	 * 3 DoH, 4 исключение, 5 обычный) */
	RZ_F_DOMHAS, RZ_F_DOMCAT,
};

enum { RZ_CMP_EQ = 0, RZ_CMP_NE, RZ_CMP_LT, RZ_CMP_LE, RZ_CMP_GT, RZ_CMP_GE };

enum {
	RZ_V_CONTINUE = 0, RZ_V_ACCEPT = 1, RZ_V_DROP = 2, RZ_V_REJECT = 3,
	RZ_V_JUMP = 4, RZ_V_GOTO = 5, RZ_V_RETURN = 6,
	RZ_V_ASK = 7,      /* спросить оператора (раздел 6): решение есть → оно, нет → drop + событие */
};

#define RZ_HOOK_CONNECT 4  /* cgroup connect/sendmsg — правила «app …» цепочки output */
#define RZ_HOOKS        8  /* записей chain_index на поколение */

#define RZ_LK_INV      1
#define RZ_LK_PORT     2
#define RZ_LK_DOM      4    /* набор имён: хэши полного имени и суффиксов, ключ — хэш в addr[0..7] */
#define RZ_DOM_HASHES  9
#define RZ_LIM_OVER    1
#define RZ_LIM_PERSRC  2
#define RZ_LIM_MINUTE  4    /* единица rate: 0 — секунда, 4 — минута, 8 — час */
#define RZ_LIM_HOUR    8

struct rz_insn {
	__u8  op;
	__u8  dreg;
	__u8  sreg;
	__u8  flags;
	__u32 arg;
	__u64 imm;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2 * RZ_PROG_MAX); /* два поколения */
	__type(key, __u32);
	__type(value, struct rz_insn);
} rz_prog SEC(".maps");

struct rz_chain {
	__u32 start;  /* RZ_CHAIN_NONE — цепочки нет */
	__u32 policy; /* RZ_V_ACCEPT / RZ_V_DROP; 0 — цепочки нет */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2 * RZ_HOOKS); /* поколение · 8 + хук */
	__type(key, __u32);
	__type(value, struct rz_chain);
} chain_index SEC(".maps");

/* ---------- наборы ---------- */
struct rz_set_addr_key {
	__u32 prefixlen; /* 32 + длина подсети */
	__u8  set[4];    /* номер набора, сетевой порядок */
	__u8  addr[16];
};

struct rz_set_val {
	__u64 expires;   /* CLOCK_BOOTTIME, 0 — бессрочно */
	__u64 hits;
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 262144);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct rz_set_addr_key);
	__type(value, struct rz_set_val);
} set_addr SEC(".maps");

struct rz_set_port_key {
	__u32 set;
	__u32 port;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct rz_set_port_key);
	__type(value, struct rz_set_val);
} set_port SEC(".maps");

/* ---------- лимиты ---------- */
struct rz_limit_key {
	__u32 id;
	__u8  family;
	__u8  pad[3];
	__u8  addr[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct rz_limit_key);
	__type(value, struct rz_bucket);
} limits SEC(".maps");

/* ---------- события ---------- */
struct rz_event {
	__u64 ts;        /* CLOCK_BOOTTIME */
	__u32 log_id;
	__u32 ifindex;
	__u32 len;
	__u8  hook;
	__u8  verdict;
	__u8  family;
	__u8  proto;
	__u16 sport;
	__u16 dport;
	__u8  ct_state;
	__u8  kind;      /* 0 — log, 1 — ask (запрос решения) */
	__u8  pad[2];
	__u8  saddr[16];
	__u8  daddr[16];
	/* контекст процесса — только хук connect */
	__u32 pid;
	__u32 uid;
	__u32 app_dev;
	__u32 pad2;
	__u64 app_ino;
	char  comm[16];
};

enum { RZ_EV_LOG = 0, RZ_EV_ASK = 1 };

/* ---------- решения по запросам ask ---------- */
struct rz_ask_key {
	__u8  kind;      /* 1 — входящее (источник + порт), 2 — программа (устройство + inode) */
	__u8  family;
	__u16 port;
	__u32 app_dev;
	__u64 app_ino;
	__u8  addr[16];
};

struct rz_ask_dec {
	__u64 expires;   /* CLOCK_BOOTTIME, 0 — бессрочно */
	__u32 verdict;   /* RZ_V_ACCEPT / RZ_V_DROP */
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct rz_ask_key);
	__type(value, struct rz_ask_dec);
} ask_dec SEC(".maps");

/* когда последний раз спрашивали (не чаще раза в RZ_ASK_EVERY на ключ) */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct rz_ask_key);
	__type(value, __u64);
} ask_seen SEC(".maps");

#define RZ_ASK_EVERY (5ULL * 1000000000ULL)

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

/* ---------- состояние ВМ ---------- */
struct rz_vm {
	struct rz_pkt pkt;
	__u64 r[8][2];
	__u32 stack[RZ_VM_STACK];
	__u32 pc;
	__u32 sp;
	__u32 base;
	__u32 verdict;
	__u32 policy;
	__u32 hook;
	__u32 iif;
	__u32 oif;
	__u32 ct_state;
	__u32 mark;
	__u32 ifindex;
	__u32 app_dev;
	__u64 app_ino;
	__u32 uid;
	__u32 gid;
	__u32 pid;
	__u32 pad;
	char  comm[16];
	struct rz_ask_key ak;   /* рабочая область (стек eBPF мал) */
	__u64 dh[RZ_DOM_HASHES];/* имя сайта: [0] — полное, далее суффиксы (этап 18) */
	__u32 ndom;
	__u32 domcat;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rz_vm);
} vm_state SEC(".maps");

struct rz_loop_ctx {
	struct rz_vm *vm;
};

#define RZ_NSEC 1000000000ULL

static __always_inline int rz_cmp(__u64 a, __u64 b, __u8 op)
{
	switch (op) {
	case RZ_CMP_EQ: return a == b;
	case RZ_CMP_NE: return a != b;
	case RZ_CMP_LT: return a < b;
	case RZ_CMP_LE: return a <= b;
	case RZ_CMP_GT: return a > b;
	case RZ_CMP_GE: return a >= b;
	}
	return 0;
}

static __always_inline void rz_vm_load(struct rz_vm *vm, __u32 d, __u32 field)
{
	__u64 *r = vm->r[d & 7];

	r[0] = 0;
	r[1] = 0;
	switch (field) {
	case RZ_F_FAMILY:   r[0] = vm->pkt.family; break;
	case RZ_F_L4PROTO:  r[0] = vm->pkt.l4proto; break;
	case RZ_F_SADDR:    __builtin_memcpy(r, vm->pkt.saddr, 16); break;
	case RZ_F_DADDR:    __builtin_memcpy(r, vm->pkt.daddr, 16); break;
	case RZ_F_SPORT:    r[0] = vm->pkt.sport; break;
	case RZ_F_DPORT:    r[0] = vm->pkt.dport; break;
	case RZ_F_TCPFLAGS: r[0] = vm->pkt.tcp_flags; break;
	case RZ_F_ICMPTYPE: r[0] = vm->pkt.icmp_type; break;
	case RZ_F_ICMPCODE: r[0] = vm->pkt.icmp_code; break;
	case RZ_F_LEN:      r[0] = vm->pkt.len; break;
	case RZ_F_IIF:      r[0] = vm->iif; break;
	case RZ_F_OIF:      r[0] = vm->oif; break;
	case RZ_F_CTSTATE:  r[0] = 1ULL << (vm->ct_state & 7); break;
	case RZ_F_MARK:     r[0] = vm->mark; break;
	case RZ_F_HOOK:     r[0] = vm->hook; break;
	case RZ_F_APPINO:   r[0] = vm->app_ino; break;
	case RZ_F_APPDEV:   r[0] = vm->app_dev; break;
	case RZ_F_UID:      r[0] = vm->uid; break;
	case RZ_F_GID:      r[0] = vm->gid; break;
	case RZ_F_PID:      r[0] = vm->pid; break;
	case RZ_F_APPKNOWN: {
		struct rz_ask_dec *d;

		__builtin_memset(&vm->ak, 0, sizeof(vm->ak));
		vm->ak.kind = 2;
		vm->ak.app_dev = vm->app_dev;
		vm->ak.app_ino = vm->app_ino;
		d = bpf_map_lookup_elem(&ask_dec, &vm->ak);
		/* «известна» = оператор её разрешил; запрещённая остаётся «неизвестной», и правило
		 * «app unknown … ask» применяет к ней сохранённое решение drop */
		r[0] = d && d->verdict == RZ_V_ACCEPT && (!d->expires || d->expires > bpf_ktime_get_boot_ns());
		break;
	}
	case RZ_F_COMM:     __builtin_memcpy(r, vm->comm, 16); break;
	case RZ_F_DOMHAS:   r[0] = vm->ndom > 0; break;
	case RZ_F_DOMCAT:   r[0] = vm->domcat; break;
	}
}

/* Корзина токенов: 1 — пакет укладывается в лимит. */
/* Корзина токенов: один пакет стоит unit_ns (1 с, 1 мин или 1 ч в наносекундах),
 * за каждую наносекунду добавляется rate. */
static __always_inline int rz_limit_allow(struct rz_limit_key *k, __u32 rate, __u32 burst, __u64 unit_ns)
{
	__u64 now = bpf_ktime_get_ns();
	__u64 cap = (__u64)(burst ? burst : rate) * unit_ns;
	struct rz_bucket *b = bpf_map_lookup_elem(&limits, k);
	__u64 tokens, el;

	if (!b) {
		struct rz_bucket nb = { .tokens = cap > unit_ns ? cap - unit_ns : 0, .last = now };

		bpf_map_update_elem(&limits, k, &nb, BPF_ANY);
		return cap >= unit_ns;
	}
	el = now - b->last;
	tokens = b->tokens;
	if (!rate || el >= cap / rate)          /* корзина успела наполниться (и нет переполнения el * rate) */
		tokens = cap;
	else
		tokens += el * rate;
	if (tokens > cap)
		tokens = cap;
	b->last = now;
	if (tokens < unit_ns) {
		b->tokens = tokens;
		return 0;
	}
	b->tokens = tokens - unit_ns;
	return 1;
}

static __always_inline void rz_vm_log(struct rz_vm *vm, __u32 id, __u8 verdict, __u8 kind)
{
	struct rz_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);

	if (!ev)
		return;
	ev->ts = bpf_ktime_get_boot_ns();
	ev->log_id = id;
	ev->ifindex = vm->ifindex;
	ev->len = vm->pkt.len;
	ev->hook = vm->hook;
	ev->verdict = verdict;
	ev->family = vm->pkt.family;
	ev->proto = vm->pkt.l4proto;
	ev->sport = vm->pkt.sport;
	ev->dport = vm->pkt.dport;
	ev->ct_state = vm->ct_state;
	ev->kind = kind;
	ev->pad[0] = ev->pad[1] = 0;
	__builtin_memcpy(ev->saddr, vm->pkt.saddr, 16);
	__builtin_memcpy(ev->daddr, vm->pkt.daddr, 16);
	ev->pid = vm->pid;
	ev->uid = vm->uid;
	ev->app_dev = vm->app_dev;
	ev->pad2 = 0;
	ev->app_ino = vm->app_ino;
	__builtin_memcpy(ev->comm, vm->comm, 16);
	bpf_ringbuf_submit(ev, 0);
}

/* Один шаг интерпретатора (обратный вызов bpf_loop). 1 — остановиться. */
static long rz_vm_step(__u64 i, void *data)
{
	struct rz_loop_ctx *c = data;
	struct rz_vm *vm = c->vm;
	struct rz_insn *in, *dt;
	__u32 pc, idx, d, s, nx;
	__u64 *r;

	if (!vm)
		return 1;
	pc = vm->pc;
	if (pc >= RZ_PROG_MAX)
		goto policy;
	idx = vm->base + pc;
	in = bpf_map_lookup_elem(&rz_prog, &idx);
	if (!in)
		goto policy;
	d = in->dreg & 7;
	s = in->sreg & 7;

	switch (in->op) {
	case RZ_OP_NOP:
		vm->pc = pc + 1;
		return 0;
	case RZ_OP_LD:
		rz_vm_load(vm, d, in->arg);
		vm->pc = pc + 1;
		return 0;
	case RZ_OP_CMP:
		vm->pc = rz_cmp(vm->r[s][0], in->imm, in->flags) ? pc + 1 : in->arg;
		return 0;
	case RZ_OP_AND:
		vm->r[d][0] &= in->imm;
		vm->pc = pc + 1;
		return 0;
	case RZ_OP_CMP16:
	case RZ_OP_AND16: {
		nx = idx + 1;
		dt = bpf_map_lookup_elem(&rz_prog, &nx);
		if (!dt)
			goto policy;
		__u64 c0, c1;

		__builtin_memcpy(&c0, dt, 8);
		__builtin_memcpy(&c1, (__u8 *)dt + 8, 8);
		if (in->op == RZ_OP_AND16) {
			vm->r[d][0] &= c0;
			vm->r[d][1] &= c1;
			vm->pc = pc + 2;
			return 0;
		}
		r = vm->r[s];
		int eq = r[0] == c0 && r[1] == c1;

		if (in->flags == RZ_CMP_NE)
			eq = !eq;
		vm->pc = eq ? pc + 2 : in->arg;
		return 0;
	}
	case RZ_OP_RANGE: {
		__u64 v = vm->r[s][0];
		int ok = v >= (in->imm & 0xffffffff) && v <= (in->imm >> 32);

		if (in->flags & 1)
			ok = !ok;
		vm->pc = ok ? pc + 1 : in->arg;
		return 0;
	}
	case RZ_OP_LOOKUP: {
		struct rz_set_val *v;
		__u32 set = (__u32)in->imm;
		int hit;

		if (in->flags & RZ_LK_DOM) {
			struct rz_set_addr_key ak = { .prefixlen = 32 + 128 };

			ak.set[0] = set >> 24;
			ak.set[1] = set >> 16;
			ak.set[2] = set >> 8;
			ak.set[3] = set;
			v = NULL;
#pragma unroll
			for (int j = 0; j < RZ_DOM_HASHES; j++) {
				if (j >= vm->ndom)
					break;
				__builtin_memcpy(ak.addr, &vm->dh[j], 8);
				v = bpf_map_lookup_elem(&set_addr, &ak);
				if (v)
					break;
			}
		} else if (in->flags & RZ_LK_PORT) {
			struct rz_set_port_key pk = { .set = set, .port = (__u32)vm->r[s][0] };

			v = bpf_map_lookup_elem(&set_port, &pk);
		} else {
			struct rz_set_addr_key ak = { .prefixlen = 32 + 128 };

			ak.set[0] = set >> 24;
			ak.set[1] = set >> 16;
			ak.set[2] = set >> 8;
			ak.set[3] = set;
			__builtin_memcpy(ak.addr, vm->r[s], 16);
			v = bpf_map_lookup_elem(&set_addr, &ak);
		}
		hit = v && (!v->expires || v->expires >= bpf_ktime_get_boot_ns());
		if (hit)
			v->hits++; /* без атомарности: см. rz_blacklisted() в xdp_ingress.c */
		if (in->flags & RZ_LK_INV)
			hit = !hit;
		vm->pc = hit ? pc + 1 : in->arg;
		return 0;
	}
	case RZ_OP_COUNTER:
		if (in->arg < RZ_CNT_MAX - RZ_CNT_RULES)
			rz_count(RZ_CNT_RULES + in->arg, vm->pkt.len);
		vm->pc = pc + 1;
		return 0;
	case RZ_OP_LIMIT: {
		/* номер корзины — dreg | sreg << 8 (arg занят переходом при несовпадении) */
		struct rz_limit_key lk = { .id = in->dreg | ((__u32)in->sreg << 8) };
		int ok;

		if (in->flags & RZ_LIM_PERSRC) {
			lk.family = vm->pkt.family;
			__builtin_memcpy(lk.addr, vm->pkt.saddr, 16);
		}
		ok = rz_limit_allow(&lk, (__u32)in->imm, (__u32)(in->imm >> 32),
				    in->flags & RZ_LIM_HOUR ? 3600 * RZ_NSEC :
				    in->flags & RZ_LIM_MINUTE ? 60 * RZ_NSEC : RZ_NSEC);
		if (in->flags & RZ_LIM_OVER)
			ok = !ok;
		vm->pc = ok ? pc + 1 : in->arg;
		return 0;
	}
	case RZ_OP_LOG:
		rz_vm_log(vm, in->arg, in->flags, RZ_EV_LOG);
		vm->pc = pc + 1;
		return 0;
	case RZ_OP_VERDICT:
		switch (in->flags) {
		case RZ_V_ACCEPT:
		case RZ_V_DROP:
		case RZ_V_REJECT:
		case RZ_V_ASK:
			vm->verdict = in->flags;
			return 1;
		case RZ_V_CONTINUE:
			vm->pc = pc + 1;
			return 0;
		case RZ_V_JUMP:
			if (vm->sp >= RZ_VM_STACK)
				goto policy;
			vm->stack[vm->sp & (RZ_VM_STACK - 1)] = pc + 1;
			vm->sp++;
			vm->pc = in->arg;
			return 0;
		case RZ_V_GOTO:
			vm->pc = in->arg;
			return 0;
		case RZ_V_RETURN:
			if (vm->sp == 0)
				goto policy;
			vm->sp--;
			vm->pc = vm->stack[vm->sp & (RZ_VM_STACK - 1)];
			return 0;
		}
		goto policy;
	}
policy:
	vm->verdict = vm->policy;
	return 1;
}

/* Вердикт ask: есть решение оператора (и срок не истёк) — оно; иначе drop и событие-запрос,
 * не чаще раза в RZ_ASK_EVERY на ключ. Входящее: ключ — источник и порт назначения;
 * программа (хук connect): ключ — устройство и inode исполняемого файла. */
#define RZ_LOG_LEARN 0xFFFFFFFFu   /* номер префикса событий режима обучения */

static __noinline int rz_ask(struct rz_vm *vm)
{
	struct rz_ask_key *k;
	struct rz_ask_dec *d;
	struct rz_config *cfg = rz_cfg();
	__u64 now = bpf_ktime_get_boot_ns(), *seen;
	__u32 mode = cfg ? cfg->flags : 0;

	if (!vm)
		return RZ_V_DROP;
	if (mode & RZ_CFG_STRICT)      /* строгий: запросов нет, решения не учитываются */
		return RZ_V_DROP;
	k = &vm->ak;
	__builtin_memset(k, 0, sizeof(*k));
	if (vm->hook == RZ_HOOK_CONNECT) {
		k->kind = 2;
		k->app_dev = vm->app_dev;
		k->app_ino = vm->app_ino;
	} else {
		k->kind = 1;
		k->family = vm->pkt.family;
		k->port = vm->pkt.dport;
		__builtin_memcpy(k->addr, vm->pkt.saddr, 16);
	}
	d = bpf_map_lookup_elem(&ask_dec, k);
	if (d && (!d->expires || d->expires > now))
		return d->verdict == RZ_V_ACCEPT ? RZ_V_ACCEPT : RZ_V_DROP;
	seen = bpf_map_lookup_elem(&ask_seen, k);
	if (!seen || now - *seen > RZ_ASK_EVERY) {
		bpf_map_update_elem(&ask_seen, k, &now, BPF_ANY);
		/* обучение: пропустить и записать в журнал (вердикт accept, префикс «обучение») */
		if (mode & RZ_CFG_LEARNING)
			rz_vm_log(vm, RZ_LOG_LEARN, RZ_V_ACCEPT, RZ_EV_LOG);
		else
			rz_vm_log(vm, 0, RZ_V_ASK, RZ_EV_ASK);
	}
	return mode & RZ_CFG_LEARNING ? RZ_V_ACCEPT : RZ_V_DROP;
}

/* Исполнить цепочку хука. Возвращает RZ_V_ACCEPT / RZ_V_DROP / RZ_V_REJECT. */
static __noinline int rz_vm_run(struct rz_vm *vm)
{
	struct rz_loop_ctx c = { .vm = vm };

	bpf_loop(RZ_PROG_MAX, rz_vm_step, &c, 0);
	if (vm->verdict == RZ_V_CONTINUE)
		vm->verdict = vm->policy;
	if (vm->verdict == RZ_V_ASK)
		vm->verdict = rz_ask(vm);
	return vm->verdict;
}

/* Подготовить состояние ВМ для хука; NULL — цепочки нет (пропустить пакет). */
static __always_inline struct rz_vm *rz_vm_prepare(const struct rz_pkt *p, __u8 hook, int ct_state,
						   __u32 iif, __u32 oif, __u32 mark, __u32 ifindex)
{
	__u32 z = 0, key;
	struct rz_vm *vm = bpf_map_lookup_elem(&vm_state, &z);
	struct rz_config *cfg = rz_cfg();
	struct rz_chain *ch;
	__u32 gen;

	if (!vm || !cfg)
		return NULL;
	gen = cfg->active_gen & 1; /* поколение читается один раз на пакет */
	key = gen * RZ_HOOKS + (hook & (RZ_HOOKS - 1));
	ch = bpf_map_lookup_elem(&chain_index, &key);
	/* policy = 0 — запись не заполнена (ARRAY обнулён): цепочки нет, пропуск */
	if (!ch || ch->policy == 0 || ch->start == RZ_CHAIN_NONE)
		return NULL;
	__builtin_memcpy(&vm->pkt, p, sizeof(*p));
	vm->pc = ch->start;
	vm->policy = ch->policy;
	vm->base = gen * RZ_PROG_MAX;
	vm->sp = 0;
	vm->verdict = RZ_V_CONTINUE;
	vm->hook = hook;
	vm->iif = iif;
	vm->oif = oif;
	vm->ct_state = ct_state;
	vm->mark = mark;
	vm->ifindex = ifindex;
	vm->app_dev = vm->uid = vm->gid = vm->pid = 0;
	vm->app_ino = 0;
	__builtin_memset(vm->comm, 0, sizeof(vm->comm));
	vm->ndom = 0;
	vm->domcat = 0;
	return vm;
}

/* Прогнать правила хука по пакету (TC). */
static __always_inline int rz_filter(const struct rz_pkt *p, __u8 hook, int ct_state,
				     __u32 iif, __u32 oif, __u32 mark, __u32 ifindex)
{
	struct rz_vm *vm = rz_vm_prepare(p, hook, ct_state, iif, oif, mark, ifindex);

	return vm ? rz_vm_run(vm) : RZ_V_ACCEPT;
}
