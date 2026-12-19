// SPDX-License-Identifier: GPL-2.0
/* cg_connect4/6, cg_sendmsg4/6 — правила по программам (раздел 4.1–4.2, 6 архитектуры).
 *
 * Хуки cgroup срабатывают в контексте процесса до отправки первого пакета: известны
 * исполняемый файл (устройство + inode), пользователь, PID, имя команды. Здесь исполняется
 * цепочка хука connect — правила «app …» из цепочки output. Отказ — ошибка EPERM в connect()
 * или sendmsg(); сам пакет так и не создаётся. */
/* общие заголовки содержат функции conntrack, которые здесь не нужны */
#pragma clang diagnostic ignored "-Wunused-function"
#include "maps.h"
#include "parse.h"
#include "conntrack.h"
#include "vm.h"
#include <bpf/bpf_core_read.h>

#define RZ_CG_ALLOW 1
#define RZ_CG_DENY  0

/* Учёт программ (этап 17): кто, от какого пользователя и куда подключается. Запись — на каждый
 * connect()/sendmsg() независимо от правил; служба раз в 5 с читает карту и сводит её в БД. */
struct rz_seen_key {
	__u64 ino;       /* inode исполняемого файла */
	__u32 dev;       /* устройство (s_dev) */
	__u32 uid;
	__u8  daddr[16]; /* IPv4 — первые 4 байта */
	__u16 dport;
	__u8  proto;
	__u8  family;
	__u32 pad;
};

struct rz_seen_val {
	__u64 n;         /* попыток подключения */
	__u64 denied;    /* из них отказано */
	__u64 last;      /* CLOCK_BOOTTIME последней попытки */
	__u32 pid;
	__u32 pad;
	char  comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct rz_seen_key);
	__type(value, struct rz_seen_val);
} app_seen SEC(".maps");

/* «Рубеж» не блокирует сам себя (0.19.1). Служба записывает сюда свой PID и порт веб-API. Запрет
 * программы не действует (1) на подключения самой службы — скачивание списков, отправка в SIEM — и
 * (2) на подключения к её API на петле (127.0.0.0/8, ::1): иначе запрет интерпретатора (python3),
 * на котором написаны служба и приложение rubezh-gui, отрезал бы управление межсетевым экраном.
 * API без входа ничего не отдаёт, так что исключение не открывает доступа к чему-либо ещё. */
struct rz_self_cfg {
	__u32 tgid;      /* PID службы rubezhd, 0 — не задан */
	__u16 api_port;  /* порт веб-API (порядок байтов узла), 0 — не задан */
	__u16 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rz_self_cfg);
} rz_self SEC(".maps");

/* Поля контекста читаются в точке входа постоянными смещениями: верификатор запрещает
 * арифметику над указателем контекста, которую компилятор делает в подпрограммах. */
struct rz_cg_in {
	__u32 ip[4];
	__u32 port;
	__u32 proto;
	__u8  family;
};

static __noinline int rz_seen(struct rz_cg_in *in, __u32 dev, __u64 ino, int allowed)
{
	struct rz_seen_key k = {};
	struct rz_seen_val nv = {}, *s;
	__u64 now = bpf_ktime_get_boot_ns();

	if (!in)
		return 0;
	k.ino = ino;
	k.dev = dev;
	k.uid = (__u32)bpf_get_current_uid_gid();
	__builtin_memcpy(k.daddr, in->ip, 16);
	k.dport = bpf_ntohs((__u16)in->port);
	k.proto = in->proto;
	k.family = in->family;
	s = bpf_map_lookup_elem(&app_seen, &k);
	if (s) {
		__sync_fetch_and_add(&s->n, 1);
		if (!allowed)
			__sync_fetch_and_add(&s->denied, 1);
		s->last = now;
		s->pid = bpf_get_current_pid_tgid() >> 32;
		return 0;
	}
	nv.n = 1;
	nv.denied = !allowed;
	nv.last = now;
	nv.pid = bpf_get_current_pid_tgid() >> 32;
	bpf_get_current_comm(nv.comm, sizeof(nv.comm));
	bpf_map_update_elem(&app_seen, &k, &nv, BPF_NOEXIST);
	return 0;
}

static __noinline int rz_is_self(struct rz_cg_in *in)
{
	struct rz_self_cfg *s;
	__u32 k = 0;

	if (!in)
		return 0;
	s = bpf_map_lookup_elem(&rz_self, &k);
	if (!s)
		return 0;
	if (s->tgid && (__u32)(bpf_get_current_pid_tgid() >> 32) == s->tgid)
		return 1;
	if (!s->api_port || bpf_ntohs((__u16)in->port) != s->api_port)
		return 0;
	if (in->family == 4)
		return (bpf_ntohl(in->ip[0]) >> 24) == 127;
	return !in->ip[0] && !in->ip[1] && !in->ip[2] && in->ip[3] == bpf_htonl(1);
}

static __noinline int rz_cg(struct rz_cg_in *in)
{
	struct rz_pkt p = {};
	struct task_struct *task;
	struct file *exe;
	struct rz_vm *vm;
	__u64 ug, ino = 0;
	__u32 dev = 0;
	int v;

	if (!in)
		return RZ_CG_ALLOW;
	if (rz_is_self(in))
		return RZ_CG_ALLOW;
	task = bpf_get_current_task_btf();
	exe = BPF_CORE_READ(task, mm, exe_file);
	if (exe) {
		ino = BPF_CORE_READ(exe, f_inode, i_ino);
		dev = BPF_CORE_READ(exe, f_inode, i_sb, s_dev);
	}
	p.family = in->family;
	p.l4proto = in->proto;
	p.dport = bpf_ntohs((__u16)in->port);
	if (in->family == 4)
		__builtin_memcpy(p.daddr, in->ip, 4);
	else
		__builtin_memcpy(p.daddr, in->ip, 16);

	vm = rz_vm_prepare(&p, RZ_HOOK_CONNECT, RZ_CT_NEW, 0, 0, 0, 0);
	if (!vm) {                      /* правил app нет — только учёт */
		rz_seen(in, dev, ino, 1);
		return RZ_CG_ALLOW;
	}
	ug = bpf_get_current_uid_gid();
	vm->uid = (__u32)ug;
	vm->gid = ug >> 32;
	vm->pid = bpf_get_current_pid_tgid() >> 32;
	bpf_get_current_comm(vm->comm, sizeof(vm->comm));
	vm->app_ino = ino;
	vm->app_dev = dev;

	v = rz_vm_run(vm);
	if (v >= RZ_V_ACCEPT && v <= RZ_V_REJECT)
		rz_count(RZ_CNT_VERDICT + (RZ_HOOK_CONNECT - 1) * 3 + (v - 1), 0);
	rz_seen(in, dev, ino, v == RZ_V_ACCEPT);
	return v == RZ_V_ACCEPT ? RZ_CG_ALLOW : RZ_CG_DENY;
}

#define RZ_CG4(ctx) ({ struct rz_cg_in in = { .family = 4 };				in.ip[0] = (ctx)->user_ip4; in.port = (ctx)->user_port;				in.proto = (ctx)->protocol; rz_cg(&in); })
#define RZ_CG6(ctx) ({ struct rz_cg_in in = { .family = 6 };				in.ip[0] = (ctx)->user_ip6[0]; in.ip[1] = (ctx)->user_ip6[1];			in.ip[2] = (ctx)->user_ip6[2]; in.ip[3] = (ctx)->user_ip6[3];			in.port = (ctx)->user_port; in.proto = (ctx)->protocol; rz_cg(&in); })

SEC("cgroup/connect4")
int cg_connect4(struct bpf_sock_addr *ctx)
{
	return RZ_CG4(ctx);
}

SEC("cgroup/connect6")
int cg_connect6(struct bpf_sock_addr *ctx)
{
	return RZ_CG6(ctx);
}

SEC("cgroup/sendmsg4")
int cg_sendmsg4(struct bpf_sock_addr *ctx)
{
	return RZ_CG4(ctx);
}

SEC("cgroup/sendmsg6")
int cg_sendmsg6(struct bpf_sock_addr *ctx)
{
	return RZ_CG6(ctx);
}

char LICENSE[] SEC("license") = "GPL";
