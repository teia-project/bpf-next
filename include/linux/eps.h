/* SPDX-License-Identifier: GPL-2.0 */
/*
 * EPS (eBPF Programmable Syscalls): argument snapshotting and replay.
 *
 * An EPS entry program declares the user ranges it wants to look at by calling
 * bpf_eps_watch(). The kernel snapshots each range into a per-task buffer and
 * exposes it to the program as a bounded window (ctx->snap .. ctx->snap_end),
 * so the program's policy decision is made *before* the syscall body runs, on
 * kernel-resident bytes that no user thread can reach.
 *
 * When the body later copies a watched range in from userspace, the copy is
 * replayed from the snapshot, so the body provably consumes the bytes the
 * program validated. A racing thread cannot change them: whatever it writes is
 * simply overwritten again on the way in.
 *
 * Because syscall arguments keep their original *user* addresses, nothing in
 * the uaccess path has to tolerate a kernel pointer. access_ok(),
 * user_access_begin() and the masked-access fast paths all work unmodified --
 * which is what lets this cover iovec-style arguments that the old
 * pointer-redirection scheme could not reach at all.
 *
 * Pointers found inside a snapshot can themselves be watched, so an argument
 * graph of arbitrary depth is walked one level per bpf_eps_watch() call.
 */
#ifndef _LINUX_EPS_H
#define _LINUX_EPS_H

#include <linux/types.h>
#include <linux/limits.h>
#include <linux/jump_label.h>
#include <linux/sched.h>

/* Flags for bpf_eps_watch(). */
#define EPS_WATCH_EAGER		0x0	/*
					 * Snapshot now, decide before the body
					 * runs, replay at the point of use.
					 */
#define EPS_WATCH_LAZY		0x1	/*
					 * Do not snapshot. Fire the transfer
					 * hook when the body copies this range,
					 * and let the program inspect/rewrite
					 * the kernel-side destination in place.
					 * For bulk data a policy does not gate
					 * on -- there is no decision left to
					 * preserve, so nothing is copied up
					 * front.
					 */
#define EPS_WATCH_FLAGS_MASK	(EPS_WATCH_LAZY)

/*
 * Internal, set by bpf_eps_stage_out() rather than by a program's flags: the
 * range is an output buffer. It is snapshotted like any other watch, so the
 * staging buffer starts out holding what userspace already has there; the
 * body's writes to the range are absorbed into it instead of reaching
 * userspace; the exit hook inspects and rewrites it; and only then is the whole
 * range flushed out. Userspace therefore never observes the pre-rewrite bytes,
 * which is the difference between sanitizing output and racing to overwrite it.
 */
#define EPS_WATCH_OUT		0x100

/* Most watched ranges a single syscall may have outstanding. */
#define EPS_WATCH_MAX		8
/* Largest range a single bpf_eps_watch() call may snapshot. */
#define EPS_SNAP_MAX		(64 * 1024)

/*
 * Returned by eps_replay_strncpy() when the range is not covered by a snapshot
 * and the caller should fall through to the ordinary user copy.
 */
#define EPS_REPLAY_MISS		LONG_MIN

struct eps_watch {
	unsigned long	uaddr;	/* start of the watched user range */
	u32		len;	/* bytes watched */
	u32		flags;	/* EPS_WATCH_* */
	void		*buf;	/* snapshot; NULL for a lazy watch */
	u32		cap;	/* allocated capacity of @buf */
	bool		dirty;	/* body wrote into a staged-out range */
	bool		pending; /*
				  * Requested in-hook but not snapshotted yet,
				  * because it needed to allocate or to fault.
				  * Serviced outside the program, which is then
				  * re-run. Never replayed from while set.
				  */
};

/*
 * Per-task, allocated on a task's first bpf_eps_watch() and kept for its
 * lifetime. Snapshot buffers are cached with it and only grow, so a steady
 * stream of syscalls through the same program allocates nothing.
 */
struct eps_watch_set {
	u8			count;	/* watches live for this syscall */
	s8			active;	/* window currently exposed, -1 for none */
	struct eps_watch	w[EPS_WATCH_MAX];
};

#ifdef CONFIG_CGROUP_BPF

/*
 * Enabled while at least one EPS program is attached anywhere. Keeps the
 * replay test out of the uaccess fast path entirely on systems not using EPS.
 */
DECLARE_STATIC_KEY_FALSE(eps_watch_key);

void eps_replay_from_user(void *to, const void __user *from, unsigned long n);
long eps_replay_strncpy(char *dst, const char __user *src, long count);
void eps_watch_set_free(struct task_struct *tsk);
void eps_watch_reset(void);
int eps_watch_set_ensure(void);
int eps_service_pending(void);
void eps_key_update(int atype, int delta);
bool eps_absorb_to_user(void __user *to, const void *from, unsigned long n);
void eps_flush_out(void);

static __always_inline bool eps_watch_active(void)
{
	return static_branch_unlikely(&eps_watch_key) &&
	       current->eps_watch && current->eps_watch->count;
}

/*
 * Replay hook for the bulk copy path. Called *after* a successful
 * copy_from_user(): the real copy has already happened at a genuine user
 * address, and any part of it that overlaps a watched range is then restored
 * from the snapshot.
 */
static __always_inline void eps_replay(void *to, const void __user *from,
				       unsigned long n)
{
	if (unlikely(eps_watch_active()))
		eps_replay_from_user(to, from, n);
}

#else /* !CONFIG_CGROUP_BPF */

static inline bool eps_watch_active(void) { return false; }
static inline void eps_replay(void *to, const void __user *from,
			      unsigned long n) { }
static inline void eps_watch_set_free(struct task_struct *tsk) { }
static inline void eps_watch_reset(void) { }
static inline int eps_watch_set_ensure(void) { return 0; }
static inline int eps_service_pending(void) { return 0; }
static inline void eps_key_update(int atype, int delta) { }
static inline bool eps_absorb_to_user(void __user *to, const void *from,
				      unsigned long n) { return false; }
static inline void eps_flush_out(void) { }
static inline long eps_replay_strncpy(char *dst, const char __user *src,
				      long count) { return EPS_REPLAY_MISS; }

#endif /* CONFIG_CGROUP_BPF */

#endif /* _LINUX_EPS_H */
