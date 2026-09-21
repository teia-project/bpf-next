// SPDX-License-Identifier: GPL-2.0-only
/* 64-bit system call dispatch */

#include <linux/linkage.h>
#include <linux/bpf-cgroup.h>
#include <linux/eps.h>
#include <linux/filter.h>
#include <linux/sys.h>
#include <linux/cache.h>
#include <linux/syscalls.h>
#include <linux/entry-common.h>
#include <linux/nospec.h>
#include <asm/syscall.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/gfp.h>

#define __SYSCALL(nr, sym) extern long __x64_##sym(const struct pt_regs *);
#define __SYSCALL_NORETURN(nr, sym) extern long __noreturn __x64_##sym(const struct pt_regs *);
#include <asm/syscalls_64.h>
#ifdef CONFIG_X86_X32_ABI
#include <asm/syscalls_x32.h>
#endif
#undef  __SYSCALL

#undef  __SYSCALL_NORETURN
#define __SYSCALL_NORETURN __SYSCALL

/*
 * The sys_call_table[] is no longer used for system calls, but
 * kernel/trace/trace_syscalls.c still wants to know the system
 * call address.
 */
#define __SYSCALL(nr, sym) __x64_##sym,
const sys_call_ptr_t sys_call_table[] = {
#include <asm/syscalls_64.h>
};
#undef  __SYSCALL

#define __SYSCALL(nr, sym) case nr: return __x64_##sym(regs);
long x64_sys_call(const struct pt_regs *regs, unsigned int nr)
{
	switch (nr) {
	#include <asm/syscalls_64.h>
	default: return __x64_sys_ni_syscall(regs);
	}
}

#ifdef CONFIG_X86_X32_ABI
long x32_sys_call(const struct pt_regs *regs, unsigned int nr)
{
	switch (nr) {
	#include <asm/syscalls_x32.h>
	default: return __x64_sys_ni_syscall(regs);
	}
}
#endif

/*
 * Upper bound on how many times an EPS exit program may request that the
 * syscall body be re-run via BPF_SYSCALL_AGAIN. Only CAP_SYS_ADMIN can load
 * EPS programs, but a bound keeps a buggy program from wedging the syscall
 * path in an unbounded in-kernel loop.
 */
#define EPS_SYSCALL_AGAIN_MAX 1024

/*
 * Slow path: at least one EPS program is attached somewhere on the system.
 *
 * Kept out of line so the EPS context never lands in do_syscall_64()'s frame.
 * The context is now just the register aliases and the snapshot window --
 * argument data lives in per-task snapshots taken by bpf_eps_watch(), not in a
 * fixed buffer carried on the kernel stack of every syscall.
 */
static noinline bool do_syscall_x64_eps(struct pt_regs *regs, int nr)
{
	unsigned int unr;
	bool ret = false;
	int enter_ret = BPF_SYSCALL_PASS;
	bool eps_enter = cgroup_bpf_enabled(CGROUP_SYSCALL_ENTER);
	bool eps_exit = cgroup_bpf_enabled(CGROUP_SYSCALL_EXIT);
	struct bpf_cg_syscall_enter_kern eps_ctx = {};

	eps_ctx.nr = (unsigned int *)&nr;
#ifdef CONFIG_X86_64
	eps_ctx.arg0 = &regs->di;
	eps_ctx.arg1 = &regs->si;
	eps_ctx.arg2 = &regs->dx;
	eps_ctx.arg3 = &regs->r10;
	eps_ctx.arg4 = &regs->r8;
	eps_ctx.arg5 = &regs->r9;
	eps_ctx.ret  = &regs->ax;
#else
#error unsupported arch for EPS
#endif

	if (eps_enter)
		enter_ret = __cgroup_bpf_run_filter_syscall_enter(&eps_ctx);

	/*
	 * BPF_SYSCALL_EXIT from the entry hook means the program either rejected
	 * the call or fully implemented it in eBPF (it has set ctx->ret, i.e.
	 * regs->ax, already). Skip the kernel syscall body and the exit hook and
	 * return straight to userspace */
	if (enter_ret == BPF_SYSCALL_EXIT) {
		ret = true;
	} else {
		int again = 0;

		/*
		 * Recompute the dispatch index AFTER the entry hook so a program
		 * that rewrote ctx->nr switches which syscall runs */
		unr = nr;
		if (likely(unr < NR_syscalls)) {
			unr = array_index_nospec(unr, NR_syscalls);
			regs->ax = x64_sys_call(regs, unr);
			ret = true;
		}

		/*
		 * While the exit hook returns BPF_SYSCALL_AGAIN, re-invoke the
		 * syscall body (re-reading ctx->nr each time) so the logic of
		 * multiple system calls can run in a single user<->kernel
		 * transition, The loop is bounded to keep a
		 * buggy program from wedging the syscall path.
		 */
		while (eps_exit &&
		       __cgroup_bpf_run_filter_syscall_exit(&eps_ctx) ==
			       BPF_SYSCALL_AGAIN &&
		       ++again <= EPS_SYSCALL_AGAIN_MAX) {
			unr = nr;
			if (likely(unr < NR_syscalls)) {
				unr = array_index_nospec(unr, NR_syscalls);
				regs->ax = x64_sys_call(regs, unr);
				ret = true;
			}
		}
	}

	/*
	 * Push any output the exit hook staged, then drop this syscall's
	 * snapshots. The buffers stay with the task, so a process making the
	 * same call in a loop allocates once, not per call.
	 */
	eps_flush_out();
	eps_watch_reset();

	return ret;
}

static __always_inline bool do_syscall_x64(struct pt_regs *regs, int nr)
{
	/*
	 * Convert negative numbers to very high and thus out of range
	 * numbers for comparisons.
	 */
	unsigned int unr;

	if (unlikely(cgroup_bpf_enabled(CGROUP_SYSCALL_ENTER) ||
		     cgroup_bpf_enabled(CGROUP_SYSCALL_EXIT)))
		return do_syscall_x64_eps(regs, nr);

	unr = nr;
	if (likely(unr < NR_syscalls)) {
		unr = array_index_nospec(unr, NR_syscalls);
		regs->ax = x64_sys_call(regs, unr);
		return true;
	}
	return false;
}

static __always_inline bool do_syscall_x32(struct pt_regs *regs, int nr)
{
	/*
	 * Adjust the starting offset of the table, and convert numbers
	 * < __X32_SYSCALL_BIT to very high and thus out of range
	 * numbers for comparisons.
	 */
	unsigned int xnr = nr - __X32_SYSCALL_BIT;

	if (IS_ENABLED(CONFIG_X86_X32_ABI) && likely(xnr < X32_NR_syscalls)) {
		xnr = array_index_nospec(xnr, X32_NR_syscalls);
		regs->ax = x32_sys_call(regs, xnr);
		return true;
	}
	return false;
}

/* Returns true to return using SYSRET, or false to use IRET */
__visible noinstr bool do_syscall_64(struct pt_regs *regs, int nr)
{
	nr = syscall_enter_from_user_mode(regs, nr);

	instrumentation_begin();
	add_random_kstack_offset();

	if (!do_syscall_x64(regs, nr) && !do_syscall_x32(regs, nr) && nr != -1) {
		/* Invalid system call, but still a system call. */
		regs->ax = __x64_sys_ni_syscall(regs);
	}

	instrumentation_end();
	syscall_exit_to_user_mode(regs);

	/*
	 * Check that the register state is valid for using SYSRET to exit
	 * to userspace.  Otherwise use the slower but fully capable IRET
	 * exit path.
	 */

	/* XEN PV guests always use the IRET path */
	if (cpu_feature_enabled(X86_FEATURE_XENPV))
		return false;

	/* SYSRET requires RCX == RIP and R11 == EFLAGS */
	if (unlikely(regs->cx != regs->ip || regs->r11 != regs->flags))
		return false;

	/* CS and SS must match the values set in MSR_STAR */
	if (unlikely(regs->cs != __USER_CS || regs->ss != __USER_DS))
		return false;

	/*
	 * On Intel CPUs, SYSRET with non-canonical RCX/RIP will #GP
	 * in kernel space.  This essentially lets the user take over
	 * the kernel, since userspace controls RSP.
	 *
	 * TASK_SIZE_MAX covers all user-accessible addresses other than
	 * the deprecated vsyscall page.
	 */
	if (unlikely(regs->ip >= TASK_SIZE_MAX))
		return false;

	/*
	 * SYSRET cannot restore RF.  It can restore TF, but unlike IRET,
	 * restoring TF results in a trap from userspace immediately after
	 * SYSRET.
	 */
	if (unlikely(regs->flags & (X86_EFLAGS_RF | X86_EFLAGS_TF)))
		return false;

	/* Use SYSRET to exit to userspace */
	return true;
}
