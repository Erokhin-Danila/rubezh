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

/* Поля контекста читаются в точке входа постоянными смещениями: верификатор запрещает
 * арифметику над указателем контекста, которую компилятор делает в подпрограммах. */
struct rz_cg_in {
	__u32 ip[4];
	__u32 port;
	__u32 proto;
	__u8  family;
};

static __noinline int rz_cg(struct rz_cg_in *in)
{
	struct rz_pkt p = {};
	struct task_struct *task;
	struct file *exe;
	struct rz_vm *vm;
	__u64 ug;
	int v;

	if (!in)
		return RZ_CG_ALLOW;
	p.family = in->family;
	p.l4proto = in->proto;
	p.dport = bpf_ntohs((__u16)in->port);
	if (in->family == 4)
		__builtin_memcpy(p.daddr, in->ip, 4);
	else
		__builtin_memcpy(p.daddr, in->ip, 16);

	vm = rz_vm_prepare(&p, RZ_HOOK_CONNECT, RZ_CT_NEW, 0, 0, 0, 0);
	if (!vm)
		return RZ_CG_ALLOW;
	ug = bpf_get_current_uid_gid();
	vm->uid = (__u32)ug;
	vm->gid = ug >> 32;
	vm->pid = bpf_get_current_pid_tgid() >> 32;
	bpf_get_current_comm(vm->comm, sizeof(vm->comm));
	task = bpf_get_current_task_btf();
	exe = BPF_CORE_READ(task, mm, exe_file);
	if (exe) {
		vm->app_ino = BPF_CORE_READ(exe, f_inode, i_ino);
		vm->app_dev = BPF_CORE_READ(exe, f_inode, i_sb, s_dev);
	}

	v = rz_vm_run(vm);
	if (v >= RZ_V_ACCEPT && v <= RZ_V_REJECT)
		rz_count(RZ_CNT_VERDICT + (RZ_HOOK_CONNECT - 1) * 3 + (v - 1), 0);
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
