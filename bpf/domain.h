/* Фильтрация по доменным именам (этап 18, specs/18-domains.md).
 *
 * Имя сайта извлекается из первых пакетов соединения от инициатора:
 *   — запрос DNS (UDP, порт 53): QNAME — только учёт и правила языка, без блокировки по категории;
 *   — TLS ClientHello (любой порт TCP, по содержимому): расширение server_name (SNI);
 *   — HTTP/1.x (любой порт TCP, по методу запроса): заголовок Host.
 * Имя приводится к нижнему регистру и хэшируется FNV-1a 64 по перевёрнутой строке; по пути
 * запоминаются хэши суффиксов («com», «example.com», …). Решение ищется в карте dom_dec:
 * сначала полное имя, затем суффиксы от длинного к короткому — первое совпадение.
 * Содержимое трафика не расшифровывается и не сохраняется: в учёт попадает только имя. */
#pragma once
#include "maps.h"
#include "parse.h"
#include "conntrack.h"
#include "vm.h"

#define RZ_CFG_DOMAINS  0x8    /* фильтр сайтов включён */
#define RZ_CFG_NOQUIC   0x10   /* запрет QUIC (UDP 443) — браузер переходит на TCP, где виден SNI */
#define RZ_CFG_DOMRULES 0x20   /* в правилах есть «domain …»: имена разбираются и без фильтра */

enum {
	RZ_CNT_DOM_SEEN = 20,   /* соединений с распознанным именем */
	RZ_CNT_DOM_BLOCK = 21,  /* заблокировано по категории или исключению */
	RZ_CNT_DOM_WAIT = 22,   /* задержано до решения оператора */
	RZ_CNT_QUIC_BLOCK = 23, /* отклонено пакетов QUIC */
};

enum { RZ_DCAT_NONE = 0, RZ_DCAT_LISTED = 1, RZ_DCAT_SUSP = 2, RZ_DCAT_DOH = 3, RZ_DCAT_ADMIN = 4 };
enum { RZ_DSRC_DNS = 1, RZ_DSRC_TLS = 2, RZ_DSRC_HTTP = 3 };
#define RZ_DF_ECH   1   /* в ClientHello есть Encrypted ClientHello: SNI — внешнее имя */
#define RZ_DF_TRUNC 2   /* имя длиннее 128 символов, сохранён хвост */
#define RZ_DF_LEARN 4   /* режим обучения: пропущено, решение было бы «спросить» */
#define RZ_DF_DNS   8
#define RZ_DF_NEW   16  /* категория не определена — служба классифицирует имя */
#define RZ_DF_HELD  32  /* соединение придержано до классификации (разрывать его не нужно) */

enum { RZ_DOM_NONE = 0, RZ_DOM_OK = 1, RZ_DOM_WAIT = 2, RZ_DOM_BLOCK = 3 };

#define RZ_LOG_DOMAIN 0xFFFFFFFEu   /* номер префикса событий фильтра сайтов */
#define RZ_EV_DOMAIN  2             /* блокировка / обучение */
#define RZ_EV_DOMASK  3             /* запрос решения по сайту */

#define RZ_DOM_BUF   4096
#define RZ_DOM_NMAX  253
#define RZ_DOM_NAME  128
#define RZ_DOM_LVL   8              /* суффиксов, кроме полного имени */
#define RZ_DOM_PKTS  10             /* разбираются первые пакеты инициатора */

#define RZ_FNV_OFF   0xcbf29ce484222325ULL
#define RZ_FNV_PRIME 0x100000001b3ULL

#define RZ_DOM_KNOWN   (1ULL << 63)   /* dom_known: имя классифицировано службой */
#define RZ_DOM_HOLD_NS 2000000000ULL  /* сколько ждать классификации, затем пропустить (служба не отвечает) */

/* ---------- карты ---------- */
struct rz_dom_dec {
	__u8  cat;      /* RZ_DCAT_* */
	__u8  action;   /* RZ_V_ACCEPT / RZ_V_DROP / RZ_V_ASK */
	__u16 pad;
	__u32 src;      /* номер списка-источника (для журнала) */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1 << 20);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, __u64);
	__type(value, struct rz_dom_dec);
} dom_dec SEC(".maps");

/* Имена, уже проверенные службой (и ждущие проверки). Значение — время первой встречи (нс)
 * или RZ_DOM_KNOWN | время. Незнакомое имя придерживается, пока служба его не классифицирует:
 * иначе первое соединение к подозрительному сайту успевает пройти (и, например, получить перенаправление). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, __u64);
} dom_known SEC(".maps");

struct rz_dom_key {
	__u64 hash;     /* полное имя */
	__u8  family;
	__u8  src;
	__u8  hook;
	__u8  pad[5];
	__u8  client[16]; /* адрес источника: узел (output) или клиент сети (forward) */
};

struct rz_dom_stat {
	__u64 n;
	__u64 denied;
	__u64 last;     /* CLOCK_BOOTTIME */
	__u8  daddr[16];
	__u16 dport;
	__u8  cat;
	__u8  action;   /* итог: RZ_V_ACCEPT / RZ_V_DROP / RZ_V_ASK (ожидание) */
	__u8  flags;
	__u8  name_len;
	__u16 pad;
	char  name[RZ_DOM_NAME];
};

/* учёт посещений: служба читает и удаляет раз в 5 с */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct rz_dom_key);
	__type(value, struct rz_dom_stat);
} dom_seen SEC(".maps");

/* ClientHello в нескольких сегментах TCP: где продолжить разбор расширений */
struct rz_dom_pend {
	__u32 seq;      /* номер следующего байта потока */
	__u32 skip;     /* смещение заголовка расширения в следующем сегменте */
	__u32 ext_left; /* до конца списка расширений, от начала следующего сегмента */
	__u32 flags;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct rz_ct_key);
	__type(value, struct rz_dom_pend);
} dom_pend SEC(".maps");

struct rz_dom_event {
	struct rz_event e;   /* общий префикс (104 байта), kind = RZ_EV_DOMAIN / RZ_EV_DOMASK */
	__u64 hash;          /* полное имя */
	__u64 hit;           /* ключ dom_dec, давший решение (для запроса — ключ решения оператора) */
	__u8  src;
	__u8  cat;
	__u8  flags;
	__u8  name_len;
	__u32 pad;
	char  name[RZ_DOM_NAME];
};

struct rz_dom_scratch {
	__u8  buf[RZ_DOM_BUF + 64];
	char  name[RZ_DOM_NMAX + 11];   /* 264: запас для копирования хвоста по 128 байт */
	__u64 dh[RZ_DOM_LVL + 1];       /* [0] — полное имя, далее суффиксы от длинного к короткому */
	__u64 sfx[RZ_DOM_LVL];
	__u64 h;
	__u64 hit;
	__u32 blen;     /* байт данных в buf */
	__u32 plen;     /* всего байт данных в пакете */
	__u32 nlen;
	__u32 ndom;
	__u32 nsfx;
	__u32 pos;
	__u32 end;
	__u32 lab;
	__u32 sni_off;
	__u32 sni_len;
	__u32 seq;
	__u32 ifindex;
	__u8  src;
	__u8  cat;
	__u8  action;
	__u8  flags;
	__u8  bad;
	__u8  pend;     /* разбор не закончен — продолжение в следующем сегменте */
	__u8  emit;     /* rz_dom_ask: пора отправить событие */
	__u8  pad;
	struct rz_dom_key  sk;
	struct rz_dom_stat sv;
	struct rz_ask_key  ak;
	struct rz_dom_pend pd;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rz_dom_scratch);
} dom_scratch SEC(".maps");

struct rz_dom_ctx {
	struct rz_dom_scratch *s;
};

static __always_inline struct rz_dom_scratch *rz_dom_s(void)
{
	__u32 z = 0;

	return bpf_map_lookup_elem(&dom_scratch, &z);
}

#define RZ_B(s, i) ((s)->buf[(i) & (RZ_DOM_BUF - 1)])

static __always_inline __u32 rz_be16(struct rz_dom_scratch *s, __u32 i)
{
	return ((__u32)RZ_B(s, i) << 8) | RZ_B(s, i + 1);
}

/* Символ имени: латиница (в нижний регистр), цифры, «-», «_», «.»; 0 — недопустимый. */
static __always_inline char rz_dom_char(__u8 c)
{
	if (c >= 'A' && c <= 'Z')
		return c + 32;
	if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')
		return c;
	return 0;
}

static __always_inline int rz_dom_put(struct rz_dom_scratch *s, char c)
{
	__u32 n = s->nlen;

	if (n >= RZ_DOM_NMAX)
		return -1;
	if (c == '.' && (n == 0 || s->name[(n - 1) & 0xff] == '.'))
		return -1;                    /* пустая метка */
	s->name[n & 0xff] = c;
	s->nlen = n + 1;
	return 0;
}

/* ---------- DNS: QNAME «3www6google3com0» → «www.google.com» ---------- */
static long rz_dns_step(__u64 i, void *data)
{
	struct rz_dom_scratch *s = ((struct rz_dom_ctx *)data)->s;
	__u32 p;
	__u8 c;

	if (!s)
		return 1;
	p = s->pos;
	if (p >= s->blen) {
		s->bad = 1;
		return 1;
	}
	c = RZ_B(s, p);
	s->pos = p + 1;
	if (s->lab == 0) {
		if (c == 0) {
			s->end = 1;           /* имя закончено */
			return 1;
		}
		if (c > 63 || (s->nlen && rz_dom_put(s, '.'))) {
			s->bad = 1;
			return 1;
		}
		s->lab = c;
		return 0;
	}
	s->lab--;
	c = rz_dom_char(c);
	if (!c || c == '.' || rz_dom_put(s, c)) {
		s->bad = 1;
		return 1;
	}
	return 0;
}

/* ---------- копирование имени из buf[pos, end) (SNI, Host) ---------- */
static long rz_copy_step(__u64 i, void *data)
{
	struct rz_dom_scratch *s = ((struct rz_dom_ctx *)data)->s;
	__u32 p;
	__u8 c;
	char ch;

	if (!s)
		return 1;
	p = s->pos;
	if (p >= s->end || p >= s->blen)
		return 1;
	c = RZ_B(s, p);
	s->pos = p + 1;
	if (c == '\r' || c == '\n' || c == ':' || c == ' ' || c == '\t' || c == '/')
		return 1;                     /* конец значения Host (порт, пробел, перевод строки) */
	ch = rz_dom_char(c);
	if (!ch || rz_dom_put(s, ch)) {
		s->bad = 1;
		return 1;
	}
	return 0;
}

/* ---------- расширения ClientHello ---------- */
static long rz_ext_step(__u64 i, void *data)
{
	struct rz_dom_scratch *s = ((struct rz_dom_ctx *)data)->s;
	__u32 p, type, len;

	if (!s)
		return 1;
	p = s->pos;
	if (p >= s->end)
		return 1;                     /* список расширений кончился */
	if (p + 4 > s->blen) {
		/* заголовок расширения — в следующем сегменте; на стыке — отказ */
		if (p >= s->blen && s->blen == s->plen && !s->sni_len)
			s->pend = 1;
		return 1;
	}
	type = rz_be16(s, p);
	len = rz_be16(s, p + 2);
	if (type == 0 && !s->sni_len) {
		/* server_name: длина списка (2), тип имени (1) = 0, длина имени (2), имя */
		if (len >= 5 && RZ_B(s, p + 6) == 0) {
			__u32 nl = rz_be16(s, p + 7);

			if (nl && nl <= RZ_DOM_NMAX && p + 9 + nl <= s->blen) {
				s->sni_off = p + 9;
				s->sni_len = nl;
			} else {
				s->bad = 1;           /* имя на стыке сегментов — не разбираем */
				return 1;
			}
		}
	} else if (type == 0xfe0d) {
		s->flags |= RZ_DF_ECH;
	}
	s->pos = p + 4 + len;
	return 0;
}

/* ---------- поиск «\nHost:» в запросе HTTP ---------- */
static long rz_host_step(__u64 i, void *data)
{
	struct rz_dom_scratch *s = ((struct rz_dom_ctx *)data)->s;
	__u32 p = (__u32)i;

	if (!s)
		return 1;
	if (p + 6 >= s->blen)
		return 1;
	if (RZ_B(s, p) != '\n' || (RZ_B(s, p + 1) | 0x20) != 'h' || (RZ_B(s, p + 2) | 0x20) != 'o' ||
	    (RZ_B(s, p + 3) | 0x20) != 's' || (RZ_B(s, p + 4) | 0x20) != 't' || RZ_B(s, p + 5) != ':')
		return 0;
	p += 6;
	if (RZ_B(s, p) == ' ' || RZ_B(s, p) == '\t')
		p++;
	if (RZ_B(s, p) == ' ' || RZ_B(s, p) == '\t')
		p++;
	s->sni_off = p;
	s->sni_len = 1;
	return 1;
}

/* ---------- хэш перевёрнутого имени и суффиксов ---------- */
static long rz_hash_step(__u64 i, void *data)
{
	struct rz_dom_scratch *s = ((struct rz_dom_ctx *)data)->s;
	__u32 n, k;
	__u8 c;

	if (!s)
		return 1;
	n = s->nlen;
	if (i >= n)
		return 1;
	c = s->name[(n - 1 - (__u32)i) & 0xff];
	if (c == '.') {
		k = s->nsfx;
		if (k < RZ_DOM_LVL) {
			s->sfx[k & (RZ_DOM_LVL - 1)] = s->h;
			s->nsfx = k + 1;
		}
	}
	s->h = (s->h ^ c) * RZ_FNV_PRIME;
	return 0;
}

static __always_inline void rz_dom_hash(struct rz_dom_scratch *s, struct rz_dom_ctx *c)
{
	__u32 n;

	s->h = RZ_FNV_OFF;
	s->nsfx = 0;
	bpf_loop(RZ_DOM_NMAX + 1, rz_hash_step, c, 0);
	s->dh[0] = s->h;
	n = s->nsfx;
#pragma unroll
	for (int j = 0; j < RZ_DOM_LVL; j++) {
		if (j < n)
			s->dh[j + 1] = s->sfx[(n - 1 - j) & (RZ_DOM_LVL - 1)];
	}
	s->ndom = 1 + (n > RZ_DOM_LVL ? RZ_DOM_LVL : n);
}

/* Решение по категории: полное имя, затем суффиксы — первое совпадение; но исключение администратора
 * на любом уровне важнее списков («разрешить example.com» снимает и «bad.example.com» из списка). */
static __always_inline void rz_dom_classify(struct rz_dom_scratch *s)
{
	struct rz_dom_dec *d;

	s->cat = RZ_DCAT_NONE;
	s->action = RZ_V_ACCEPT;
	s->hit = 0;
#pragma unroll
	for (int j = 0; j < RZ_DOM_LVL + 1; j++) {
		if (j >= s->ndom)
			break;
		d = bpf_map_lookup_elem(&dom_dec, &s->dh[j]);
		if (!d)
			continue;
		if (d->cat == RZ_DCAT_ADMIN || !s->hit) {
			s->cat = d->cat;
			s->action = d->action;
			s->hit = s->dh[j];
			if (d->cat == RZ_DCAT_ADMIN)
				return;
		}
	}
}

/* Хвост имени (до 128 символов) в dst. */
static __always_inline __u8 rz_dom_tail(struct rz_dom_scratch *s, char *dst)
{
	__u32 n = s->nlen, off = n > RZ_DOM_NAME ? n - RZ_DOM_NAME : 0;

	bpf_probe_read_kernel(dst, RZ_DOM_NAME, s->name + (off & 0x7f));
	return n > RZ_DOM_NAME ? RZ_DOM_NAME : n;
}

/* info: хук | вердикт << 8 | вид события << 16 | состояние ct << 24; интерфейс — s->ifindex */
static __noinline void rz_dom_event(struct rz_dom_scratch *s, const struct rz_pkt *p, __u32 info)
{
	struct rz_dom_event *ev;

	if (!s || !p)
		return;
	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev)
		return;
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->e.ts = bpf_ktime_get_boot_ns();
	ev->e.log_id = RZ_LOG_DOMAIN;
	ev->e.ifindex = s->ifindex;
	ev->e.len = p->len;
	ev->e.hook = info & 0xff;
	ev->e.verdict = (info >> 8) & 0xff;
	ev->e.family = p->family;
	ev->e.proto = p->l4proto;
	ev->e.sport = p->sport;
	ev->e.dport = p->dport;
	ev->e.ct_state = info >> 24;
	ev->e.kind = (info >> 16) & 0xff;
	__builtin_memcpy(ev->e.saddr, p->saddr, 16);
	__builtin_memcpy(ev->e.daddr, p->daddr, 16);
	ev->hash = s->dh[0];
	ev->hit = s->hit;
	ev->src = s->src;
	ev->cat = s->cat;
	ev->flags = s->flags;
	ev->name_len = rz_dom_tail(s, ev->name);
	bpf_ringbuf_submit(ev, 0);
}

/* Учёт посещения; 1 — запись новая (первое обращение за период опроса службы). */
static __noinline int rz_dom_account(struct rz_dom_scratch *s, const struct rz_pkt *p, __u8 hook,
				     __u8 action, int denied)
{
	struct rz_dom_stat *v;
	__u64 now = bpf_ktime_get_boot_ns();

	if (!s || !p)
		return 0;
	__builtin_memset(&s->sk, 0, sizeof(s->sk));
	s->sk.hash = s->dh[0];
	s->sk.family = p->family;
	s->sk.src = s->src;
	s->sk.hook = hook;
	__builtin_memcpy(s->sk.client, p->saddr, 16);
	v = bpf_map_lookup_elem(&dom_seen, &s->sk);
	if (v) {
		v->n++;
		if (denied)
			v->denied++;
		v->last = now;
		v->action = action;
		v->flags |= s->flags;
		__builtin_memcpy(v->daddr, p->daddr, 16);
		v->dport = p->dport;
		return 0;
	}
	__builtin_memset(&s->sv, 0, sizeof(s->sv));
	s->sv.n = 1;
	s->sv.denied = denied ? 1 : 0;
	s->sv.last = now;
	__builtin_memcpy(s->sv.daddr, p->daddr, 16);
	s->sv.dport = p->dport;
	s->sv.cat = s->cat;
	s->sv.action = action;
	s->sv.flags = s->flags | (s->nlen > RZ_DOM_NAME ? RZ_DF_TRUNC : 0);
	s->sv.name_len = rz_dom_tail(s, s->sv.name);
	bpf_map_update_elem(&dom_seen, &s->sk, &s->sv, BPF_ANY);
	return 1;
}

/* Извлечь имя из пакета в s->name. 1 — имя есть. */
static __noinline int rz_dom_extract(struct __sk_buff *skb, const struct rz_pkt *p,
				     struct rz_dom_scratch *s, struct rz_ct_key *ck)
{
	struct rz_dom_ctx c = { .s = s };
	struct rz_dom_pend *pd = NULL;
	__u32 off, end, n;
	__u8 hb[16];

	if (!s || !p || !ck)
		return 0;
	s->plen = 0;
	s->pend = 0;
	/* границы данных: длина IP-пакета, заголовок TCP — по doff */
	if (bpf_skb_load_bytes(skb, p->l3off, hb, 8))
		return 0;
	if (p->family == 4)
		end = p->l3off + (((__u32)hb[2] << 8) | hb[3]);
	else
		end = p->l3off + 40 + (((__u32)hb[4] << 8) | hb[5]);
	if (end > skb->len)
		end = skb->len;
	if (p->l4proto == RZ_IPPROTO_TCP) {
		if (bpf_skb_load_bytes(skb, p->l4off + 4, hb, 12))
			return 0;
		s->seq = ((__u32)hb[0] << 24) | ((__u32)hb[1] << 16) | ((__u32)hb[2] << 8) | hb[3];
		off = p->l4off + ((hb[8] >> 4) * 4);
	} else {
		off = p->l4off + 8;
	}
	if (off >= end)
		return 0;
	s->plen = end - off;
	n = s->plen;
	if (n > RZ_DOM_BUF)
		n = RZ_DOM_BUF;
	n = ((n - 1) & (RZ_DOM_BUF - 1)) + 1;   /* 1…4096 — для верификатора */
	if (bpf_skb_load_bytes(skb, off, s->buf, n))
		return 0;
	s->blen = n;
	s->nlen = 0;
	s->bad = 0;
	s->pend = 0;
	s->flags = 0;
	s->sni_off = s->sni_len = 0;

	/* DNS: запрос (QR = 0), хотя бы один вопрос */
	if (p->l4proto == RZ_IPPROTO_UDP) {
		if (n < 17 || (s->buf[2] & 0x80) || !(s->buf[4] | s->buf[5]))
			return 0;
		s->src = RZ_DSRC_DNS;
		s->flags = RZ_DF_DNS;
		s->pos = 12;
		s->lab = 0;
		s->end = 0;
		bpf_loop(RZ_DOM_NMAX + 70, rz_dns_step, &c, 0);
		return !s->bad && s->end && s->nlen;
	}

	/* продолжение ClientHello из прошлого сегмента */
	pd = bpf_map_lookup_elem(&dom_pend, ck);
	if (pd) {
		if (pd->seq != s->seq)
			return 0;            /* повтор или чужой сегмент: ждём нужный */
		s->pos = pd->skip;
		s->end = pd->ext_left;
		s->flags = pd->flags;
		bpf_map_delete_elem(&dom_pend, ck);
		s->src = RZ_DSRC_TLS;
		goto ext;
	}

	if (s->buf[0] == 0x16 && s->buf[1] == 3 && s->buf[5] == 1) {
		/* TLS: запись (5) + рукопожатие (4) + версия (2) + random (32) → длина session id */
		__u32 q = 43;

		s->src = RZ_DSRC_TLS;
		q += 1 + RZ_B(s, q);                    /* session id */
		if (q + 2 > n)
			return 0;
		q += 2 + rz_be16(s, q);                 /* шифры */
		if (q + 1 > n)
			return 0;
		q += 1 + RZ_B(s, q);                    /* сжатие */
		if (q + 2 > n)
			return 0;
		s->end = q + 2 + rz_be16(s, q);         /* конец расширений */
		s->pos = q + 2;
		goto ext;
	}

	/* HTTP: метод запроса */
	{
		__u32 m = ((__u32)s->buf[0] << 24) | ((__u32)s->buf[1] << 16) | ((__u32)s->buf[2] << 8) | s->buf[3];

		if (n < 16)
			return 0;
		if (m != 0x47455420 /* GET  */ && m != 0x504f5354 /* POST */ && m != 0x48454144 /* HEAD */ &&
		    m != 0x50555420 /* PUT  */ && m != 0x44454c45 /* DELE */ && m != 0x4f505449 /* OPTI */ &&
		    m != 0x50415443 /* PATC */ && m != 0x434f4e4e /* CONN */)
			return 0;
		s->src = RZ_DSRC_HTTP;
		bpf_loop(2048, rz_host_step, &c, 0);
		if (!s->sni_len)
			return 0;
		s->pos = s->sni_off;
		s->end = s->blen;
		bpf_loop(RZ_DOM_NMAX + 1, rz_copy_step, &c, 0);
		goto done;
	}

ext:
	bpf_loop(128, rz_ext_step, &c, 0);
	if (s->bad)
		return 0;
	if (!s->sni_len) {
		if (s->pend && s->end > s->blen) {
			s->pd.seq = s->seq + s->blen;
			s->pd.skip = s->pos - s->blen;
			s->pd.ext_left = s->end - s->blen;
			s->pd.flags = s->flags;
			bpf_map_update_elem(&dom_pend, ck, &s->pd, BPF_ANY);
			s->pend = 1;
		}
		return 0;
	}
	s->pos = s->sni_off;
	s->end = s->sni_off + s->sni_len;
	bpf_loop(RZ_DOM_NMAX + 1, rz_copy_step, &c, 0);
done:
	if (s->bad || !s->nlen)
		return 0;
	if (s->name[(s->nlen - 1) & 0xff] == '.')
		s->nlen--;                         /* «example.com.» */
	return s->nlen > 0;
}

/* Отметить соединение: RZ_CTF_DOMDONE — имя обработано, дальше пакеты не разбирать;
 * RZ_CTF_DOMWAIT — ждёт решения: повторы ClientHello разбираются и после первых RZ_DOM_PKTS пакетов,
 * иначе задержанное соединение прошло бы без проверки, когда повторов станет больше лимита. */
static __always_inline void rz_dom_mark(struct rz_ct_key *ck, __u8 flag)
{
	struct rz_ct *e = bpf_map_lookup_elem(&ct_table, ck);

	if (e)
		e->flags |= flag;
}

/* «По режиму работы» для сайта (подозрительный, исключение «ask»). Этап 20: оператора по сайтам не
 * спрашивают — в интерактивном и строгом режиме сайт сразу сбрасывается (запись в журнал); в режиме
 * «Обучение» — пропускается и записывается (не чаще раза в RZ_ASK_EVERY на имя). */
static __noinline int rz_dom_ask(struct rz_dom_scratch *s, __u32 mode)
{
	struct rz_ask_dec *d;
	__u64 now = bpf_ktime_get_boot_ns(), *seen;

	if (!s)
		return RZ_V_DROP;
	if (!(mode & RZ_CFG_LEARNING))
		return RZ_V_REJECT;
	__builtin_memset(&s->ak, 0, sizeof(s->ak));
	s->ak.kind = 3;
	s->ak.app_ino = s->hit;
	d = bpf_map_lookup_elem(&ask_dec, &s->ak);
	if (d && (!d->expires || d->expires > now))
		return d->verdict == RZ_V_ACCEPT ? RZ_V_ACCEPT : RZ_V_REJECT;
	/* событие (запрос или запись обучения) — не чаще раза в RZ_ASK_EVERY на имя */
	seen = bpf_map_lookup_elem(&ask_seen, &s->ak);
	if (!seen || now - *seen > RZ_ASK_EVERY) {
		bpf_map_update_elem(&ask_seen, &s->ak, &now, BPF_ANY);
		s->emit = 1;
	}
	if (mode & RZ_CFG_LEARNING) {
		s->flags |= RZ_DF_LEARN;
		return RZ_V_ACCEPT;
	}
	return s->emit ? RZ_V_ASK : RZ_V_DROP;   /* RZ_V_ASK — ждать и спросить, RZ_V_DROP — ждать */
}

/* Незнакомое имя: 0 — пропустить (проверено или служба не ответила за RZ_DOM_HOLD_NS),
 * 1 — придержать, 2 — придержать и сообщить службе (первая встреча). */
static __noinline int rz_dom_hold(struct rz_dom_scratch *s)
{
	__u64 now = bpf_ktime_get_boot_ns(), v, *k;

	if (!s)
		return 0;
	k = bpf_map_lookup_elem(&dom_known, &s->dh[0]);
	if (k && (*k & RZ_DOM_KNOWN))
		return 0;
	if (!k) {
		bpf_map_update_elem(&dom_known, &s->dh[0], &now, BPF_ANY);
		return 2;
	}
	if (now - *k < RZ_DOM_HOLD_NS)
		return 1;
	v = now | RZ_DOM_KNOWN;           /* служба молчит — не держать сеть */
	bpf_map_update_elem(&dom_known, &s->dh[0], &v, BPF_ANY);
	return 0;
}

/* Шаг фильтра сайтов для пакета хука output / forward (после conntrack).
 * RZ_DOM_NONE — имени нет; RZ_DOM_OK — имя есть, правила исполняются с полями domain;
 * RZ_DOM_WAIT — молча отбросить (ждём решения оператора, TCP повторит пакет);
 * RZ_DOM_BLOCK — отказ (RST / ICMP). */
static __noinline int rz_dom_step(struct __sk_buff *skb, const struct rz_pkt *p, __u8 hook, int st)
{
	struct rz_config *cfg = rz_cfg();
	struct rz_ct_scratch *cs = rz_scratch();
	struct rz_dom_scratch *s = rz_dom_s();
	__u32 mode, info;
	int v, fresh;

	if (!cfg || !cs || !s || !p)
		return RZ_DOM_NONE;
	mode = cfg->flags;
	if (!(mode & (RZ_CFG_DOMAINS | RZ_CFG_DOMRULES)))
		return RZ_DOM_NONE;
	if (p->frag || (st != RZ_CT_NEW && st != RZ_CT_ESTABLISHED))
		return RZ_DOM_NONE;
	if (p->l4proto == RZ_IPPROTO_UDP) {
		if (p->dport == 443 && (mode & RZ_CFG_DOMAINS) && (mode & RZ_CFG_NOQUIC)) {
			rz_count(RZ_CNT_QUIC_BLOCK, p->len);
			return RZ_DOM_BLOCK;
		}
		if (p->dport != 53)
			return RZ_DOM_NONE;
	} else if (p->l4proto != RZ_IPPROTO_TCP) {
		return RZ_DOM_NONE;
	}
	/* только от инициатора, только первые пакеты, только пока имя не обработано */
	if (!cs->orig || (cs->cflags & RZ_CTF_DOMDONE) ||
	    (cs->npk > RZ_DOM_PKTS && !(cs->cflags & RZ_CTF_DOMWAIT)))
		return RZ_DOM_NONE;
	if (!rz_dom_extract(skb, p, s, &cs->k)) {
		/* у TCP с данными, но без имени (SSH, …) — больше не смотреть, если не ждём продолжения */
		if (p->l4proto == RZ_IPPROTO_TCP && s->plen && !s->pend && cs->npk > 1 &&
		    !(cs->cflags & RZ_CTF_DOMWAIT))
			rz_dom_mark(&cs->k, RZ_CTF_DOMDONE);
		return RZ_DOM_NONE;
	}
	rz_count(RZ_CNT_DOM_SEEN, p->len);
	s->ifindex = skb->ifindex;
	s->emit = 0;
	info = hook | (__u32)(st & 0xff) << 24;
	{
		struct rz_dom_ctx c = { .s = s };

		rz_dom_hash(s, &c);
	}
	rz_dom_classify(s);

	/* DNS — только учёт и правила; категория не блокирует запрос */
	if (s->src == RZ_DSRC_DNS || !(mode & RZ_CFG_DOMAINS)) {
		fresh = rz_dom_account(s, p, hook, RZ_V_ACCEPT, 0);
		if (fresh && s->cat == RZ_DCAT_NONE && (mode & RZ_CFG_DOMAINS)) {
			s->flags |= RZ_DF_NEW;   /* заранее классифицировать имя, пока идёт ответ DNS */
			rz_dom_event(s, p, info | RZ_V_ACCEPT << 8 | RZ_EV_DOMAIN << 16);
		}
		return RZ_DOM_OK;
	}
	/* незнакомое имя (не обучение): придержать, пока служба не определит категорию */
	if (s->cat == RZ_DCAT_NONE && !(mode & RZ_CFG_LEARNING)) {
		int h = rz_dom_hold(s);

		if (h) {
			if (p->l4proto == RZ_IPPROTO_TCP)
				rz_dom_mark(&cs->k, RZ_CTF_DOMWAIT);
			rz_count(RZ_CNT_DOM_WAIT, p->len);
			if (h == 2) {
				s->flags |= RZ_DF_NEW | RZ_DF_HELD;
				rz_dom_event(s, p, info | RZ_V_ACCEPT << 8 | RZ_EV_DOMAIN << 16);
			}
			return RZ_DOM_WAIT;
		}
	}
	v = s->action;
	if (v == RZ_V_ASK)
		v = rz_dom_ask(s, mode);
	else if (v == RZ_V_DROP)
		v = RZ_V_REJECT;
	else
		v = RZ_V_ACCEPT;

	if ((v == RZ_V_ASK || v == RZ_V_DROP) && p->l4proto == RZ_IPPROTO_TCP)
		rz_dom_mark(&cs->k, RZ_CTF_DOMWAIT);
	if (v == RZ_V_ASK) {             /* первый раз: запрос оператору */
		rz_count(RZ_CNT_DOM_WAIT, p->len);
		rz_dom_account(s, p, hook, RZ_V_ASK, 1);
		rz_dom_event(s, p, info | RZ_V_ASK << 8 | RZ_EV_DOMASK << 16);
		return RZ_DOM_WAIT;
	}
	if (v == RZ_V_DROP) {            /* решения ещё нет — ждём */
		rz_count(RZ_CNT_DOM_WAIT, p->len);
		rz_dom_account(s, p, hook, RZ_V_ASK, 1);
		return RZ_DOM_WAIT;
	}
	if (p->l4proto == RZ_IPPROTO_TCP)
		rz_dom_mark(&cs->k, RZ_CTF_DOMDONE);
	if (v == RZ_V_REJECT) {
		rz_count(RZ_CNT_DOM_BLOCK, p->len);
		fresh = rz_dom_account(s, p, hook, RZ_V_DROP, 1);
		if (fresh)
			rz_dom_event(s, p, info | RZ_V_REJECT << 8 | RZ_EV_DOMAIN << 16);
		return RZ_DOM_BLOCK;
	}
	fresh = rz_dom_account(s, p, hook, RZ_V_ACCEPT, 0);
	if ((fresh && s->cat == RZ_DCAT_NONE) || ((s->flags & RZ_DF_LEARN) && s->emit)) {
		if (s->cat == RZ_DCAT_NONE)
			s->flags |= RZ_DF_NEW;
		rz_dom_event(s, p, info | RZ_V_ACCEPT << 8 | RZ_EV_DOMAIN << 16);
	}
	return RZ_DOM_OK;
}

/* Передать имя в ВМ правил (поля domain). */
static __always_inline void rz_dom_to_vm(struct rz_vm *vm)
{
	struct rz_dom_scratch *s = rz_dom_s();

	if (!s || !vm)
		return;
	__builtin_memcpy(vm->dh, s->dh, sizeof(vm->dh));
	vm->ndom = s->ndom;
	vm->domcat = s->cat ? s->cat : 5;   /* 5 — обычный (в карте не записан) */
}

static __always_inline int rz_filter_dom(const struct rz_pkt *p, __u8 hook, int ct_state, __u32 iif,
					 __u32 oif, __u32 mark, __u32 ifindex, int dom)
{
	struct rz_vm *vm = rz_vm_prepare(p, hook, ct_state, iif, oif, mark, ifindex);

	if (!vm)
		return RZ_V_ACCEPT;
	if (dom)
		rz_dom_to_vm(vm);
	return rz_vm_run(vm);
}
