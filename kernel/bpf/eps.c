// SPDX-License-Identifier: GPL-2.0-only
/*
 * EPS (eBPF Programmable Syscalls): argument snapshots and replay.
 *
 * See include/linux/eps.h for the model. In short: an entry program watches a
 * user range, the kernel snapshots it so the program decides on kernel-resident
 * bytes before the syscall body runs, and the body is later handed those same
 * bytes back. Arguments are never redirected, so the uaccess fast paths are
 * untouched and a watched range works no matter which of them the body uses.
 */
#include <linux/bpf.h>
#include <linux/bpf-cgroup.h>
#include <linux/eps.h>
#include <linux/filter.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

DEFINE_STATIC_KEY_FALSE(eps_watch_key);
EXPORT_SYMBOL_GPL(eps_watch_key);

/*
 * Programs hand-roll struct bpf_cg_syscall_enter (see
 * intercept-all/src/bpf/common.h) rather than pulling in the uapi header, and
 * cg_syscall_convert_ctx_access() keys off these offsets. Pin them here so a
 * layout change breaks the build instead of quietly reading the wrong field.
 */
static void __maybe_unused eps_abi_checks(void)
{
	BUILD_BUG_ON(offsetof(struct bpf_cg_syscall_enter, nr)       != 0);
	BUILD_BUG_ON(offsetof(struct bpf_cg_syscall_enter, arg0)     != 8);
	BUILD_BUG_ON(offsetof(struct bpf_cg_syscall_enter, arg5)     != 48);
	BUILD_BUG_ON(offsetof(struct bpf_cg_syscall_enter, ret)      != 56);
	BUILD_BUG_ON(offsetof(struct bpf_cg_syscall_enter, snap)     != 64);
	BUILD_BUG_ON(offsetof(struct bpf_cg_syscall_enter, snap_end) != 72);
	BUILD_BUG_ON(offsetof(struct bpf_cg_syscall_enter, snap_len) != 80);
	BUILD_BUG_ON(offsetof(struct bpf_cg_syscall_enter, snap_off) != 84);
	BUILD_BUG_ON(sizeof(struct bpf_cg_syscall_enter)             != 88);
}

/* Internal: a watch that is recorded but has no usable snapshot yet. */
static bool eps_watch_usable(const struct eps_watch *w)
{
	return w->buf && !w->pending && !(w->flags & EPS_WATCH_LAZY);
}

/*
 * Toggle the replay fast path along with cgroup_bpf_enabled_key[]. Only the two
 * EPS attach types matter; everything else leaves the uaccess path alone.
 */
void eps_key_update(int atype, int delta)
{
	if (atype != CGROUP_SYSCALL_ENTER && atype != CGROUP_SYSCALL_EXIT)
		return;

	if (delta > 0)
		static_branch_inc(&eps_watch_key);
	else
		static_branch_dec(&eps_watch_key);
}

/*
 * Allocate this task's watch set. Called from the dispatcher before a program
 * runs, where sleeping is allowed -- the helper itself runs under RCU with
 * migration disabled and cannot allocate.
 */
int eps_watch_set_ensure(void)
{
	struct eps_watch_set *ws;

	if (likely(current->eps_watch))
		return 0;

	ws = kzalloc(sizeof(*ws), GFP_KERNEL);
	if (!ws)
		return -ENOMEM;
	ws->active = -1;
	current->eps_watch = ws;
	return 0;
}

void eps_watch_set_free(struct task_struct *tsk)
{
	struct eps_watch_set *ws = tsk->eps_watch;
	int i;

	if (!ws)
		return;
	for (i = 0; i < EPS_WATCH_MAX; i++)
		kvfree(ws->w[i].buf);
	kfree(ws);
	tsk->eps_watch = NULL;
}

/*
 * End of a syscall: the snapshots are no longer valid, but their buffers are
 * kept so the next syscall through the same program allocates nothing.
 */
void eps_watch_reset(void)
{
	struct eps_watch_set *ws = current->eps_watch;
	int i;

	if (!ws || !ws->count)
		return;
	for (i = 0; i < ws->count; i++) {
		ws->w[i].pending = false;
		ws->w[i].dirty = false;
	}
	ws->count = 0;
	ws->active = -1;
}

/*
 * Service the watches that could not be taken from inside the program. Runs
 * outside the RCU section, so it may allocate and may fault.
 *
 * ws->count is parked at zero for the duration: the copies below go through
 * copy_from_user(), which carries the replay hook, and a snapshot must be
 * filled from userspace rather than from a neighbouring snapshot.
 */
int eps_service_pending(void)
{
	struct eps_watch_set *ws = current->eps_watch;
	u8 saved;
	int i, ret = 0;

	if (!ws || !ws->count)
		return 0;

	saved = ws->count;
	ws->count = 0;

	for (i = 0; i < saved; i++) {
		struct eps_watch *w = &ws->w[i];

		if (!w->pending)
			continue;

		if (w->cap < w->len) {
			void *buf = kvmalloc(w->len, GFP_KERNEL);

			if (!buf) {
				ret = -ENOMEM;
				break;
			}
			kvfree(w->buf);
			w->buf = buf;
			w->cap = w->len;
		}

		if (copy_from_user(w->buf, (const void __user *)w->uaddr,
				   w->len)) {
			ret = -EFAULT;
			break;
		}
		w->pending = false;
	}

	ws->count = saved;
	return ret;
}

/* Point the context's window at watch @idx. */
static void eps_select_window(struct bpf_cg_syscall_enter_kern *ctx,
			      struct eps_watch_set *ws, int idx)
{
	struct eps_watch *w = &ws->w[idx];

	if (!eps_watch_usable(w)) {
		ctx->snap = NULL;
		ctx->snap_end = NULL;
		ctx->snap_len = 0;
		ctx->snap_off = 0;
		return;
	}

	ws->active = idx;
	ctx->snap = w->buf;
	ctx->snap_end = w->buf + w->len;
	ctx->snap_len = w->len;
	ctx->snap_off = 0;
}

static int eps_watch_find(struct eps_watch_set *ws, unsigned long uaddr,
			  u32 len, u32 flags)
{
	int i;

	for (i = 0; i < ws->count; i++) {
		struct eps_watch *w = &ws->w[i];

		/*
		 * Compare the whole flag word, EPS_WATCH_OUT included: the exit
		 * hook re-calls bpf_eps_stage_out() with the same arguments to
		 * get back at what the entry hook staged, and masking that bit
		 * off here would hand it a fresh watch -- one whose snapshot is
		 * the untouched user buffer, since the body's output was
		 * absorbed into the original.
		 */
		if (w->uaddr == uaddr && w->len == len && w->flags == flags)
			return i;
	}
	return -1;
}

/*
 * bpf_eps_watch(ctx, uaddr, len, flags)
 *
 * Snapshot [uaddr, uaddr+len) so the program can inspect it now and the syscall
 * body is handed the same bytes later. Returns the watch index, which
 * bpf_eps_select() takes, and leaves ctx->snap pointing at the new snapshot.
 *
 * Returns -EAGAIN when the snapshot cannot be taken without allocating or
 * faulting, which is not allowed from inside a program. The request is recorded
 * and the program should return BPF_SYSCALL_RESNAP; the dispatcher then takes
 * the snapshot and runs the program again, at which point the same call
 * succeeds. This is the cold path: a range that is already sized and resident
 * -- the normal case for a syscall argument userspace just wrote -- is
 * snapshotted in-hook with no round trip.
 */
static int eps_watch_add(struct bpf_cg_syscall_enter_kern *ctx, u64 uaddr,
			 u32 len, u32 flags)
{
	struct eps_watch_set *ws = current->eps_watch;
	struct eps_watch *w;
	int idx;

	if (unlikely(!ws))
		return -ENOMEM;
	if (unlikely(!len || len > EPS_SNAP_MAX))
		return -EINVAL;
	if (unlikely(!access_ok((const void __user *)(unsigned long)uaddr, len)))
		return -EFAULT;

	idx = eps_watch_find(ws, uaddr, len, flags);
	if (idx >= 0) {
		w = &ws->w[idx];
		if (w->pending)
			return -EAGAIN;
		eps_select_window(ctx, ws, idx);
		return idx;
	}

	if (unlikely(ws->count >= EPS_WATCH_MAX))
		return -E2BIG;

	idx = ws->count++;
	w = &ws->w[idx];
	w->uaddr = uaddr;
	w->len = len;
	w->flags = flags;
	w->pending = false;
	w->dirty = false;

	if (flags & EPS_WATCH_LAZY) {
		/*
		 * Not wired up yet: a lazy watch needs a hook that runs at the
		 * copy itself, which is a second mechanism (its own attach type,
		 * and a program invoked from inside the uaccess path). Refuse it
		 * rather than accept a watch that would quietly do nothing.
		 */
		ws->count--;
		return -EOPNOTSUPP;
	}

	if (w->cap < len || !w->buf ||
	    copy_from_user_nofault(w->buf, (const void __user *)(unsigned long)uaddr,
				   len)) {
		w->pending = true;
		return -EAGAIN;
	}

	eps_select_window(ctx, ws, idx);
	return idx;
}

BPF_CALL_4(bpf_eps_watch, struct bpf_cg_syscall_enter_kern *, ctx, u64, uaddr,
	   u32, len, u64, flags)
{
	if (unlikely(flags & ~(u64)EPS_WATCH_FLAGS_MASK))
		return -EINVAL;

	return eps_watch_add(ctx, uaddr, len, (u32)flags);
}

const struct bpf_func_proto bpf_eps_watch_proto = {
	.func		= bpf_eps_watch,
	.gpl_only	= true,
	.ret_type	= RET_INTEGER,
	.arg1_type	= ARG_PTR_TO_CTX,
	.arg2_type	= ARG_ANYTHING,
	.arg3_type	= ARG_ANYTHING,
	.arg4_type	= ARG_ANYTHING,
};

/*
 * bpf_eps_select(ctx, idx)
 *
 * Re-point ctx->snap at an earlier watch, so a program can walk back up an
 * argument graph it has already snapshotted.
 */
BPF_CALL_2(bpf_eps_select, struct bpf_cg_syscall_enter_kern *, ctx, u32, idx)
{
	struct eps_watch_set *ws = current->eps_watch;

	if (unlikely(!ws || idx >= ws->count))
		return -EINVAL;
	if (unlikely(!eps_watch_usable(&ws->w[idx])))
		return -ENOENT;

	eps_select_window(ctx, ws, idx);
	return idx;
}

const struct bpf_func_proto bpf_eps_select_proto = {
	.func		= bpf_eps_select,
	.gpl_only	= true,
	.ret_type	= RET_INTEGER,
	.arg1_type	= ARG_PTR_TO_CTX,
	.arg2_type	= ARG_ANYTHING,
};

/*
 * bpf_eps_stage_out(ctx, uaddr, len)
 *
 * Called from the entry hook to claim an output range. The body's writes to it
 * are absorbed into a staging buffer rather than reaching userspace; the exit
 * hook selects the same index to read and rewrite what the syscall produced;
 * the range is flushed out once, after that hook has run. Userspace never sees
 * the bytes the program meant to change.
 *
 * Returns and retries exactly like bpf_eps_watch(), which it shares its
 * snapshot path with -- staging starts from the buffer's current contents, so
 * the bytes the body does not write survive the flush unchanged.
 */
BPF_CALL_3(bpf_eps_stage_out, struct bpf_cg_syscall_enter_kern *, ctx, u64,
	   uaddr, u32, len)
{
	return eps_watch_add(ctx, uaddr, len, EPS_WATCH_OUT);
}

const struct bpf_func_proto bpf_eps_stage_out_proto = {
	.func		= bpf_eps_stage_out,
	.gpl_only	= true,
	.ret_type	= RET_INTEGER,
	.arg1_type	= ARG_PTR_TO_CTX,
	.arg2_type	= ARG_ANYTHING,
	.arg3_type	= ARG_ANYTHING,
};

/*
 * Divert a copy_to_user() that falls entirely inside a staged-out range.
 * Returns true when the write was absorbed, in which case nothing reaches
 * userspace yet. A write that only partly overlaps is left alone: splitting it
 * would let half the output land early, which is the leak staging exists to
 * prevent.
 */
bool eps_absorb_to_user(void __user *to, const void *from, unsigned long n)
{
	struct eps_watch_set *ws = current->eps_watch;
	unsigned long start = (unsigned long)to;
	unsigned long end = start + n;
	int i;

	if (unlikely(end < start))
		return false;

	for (i = 0; i < ws->count; i++) {
		struct eps_watch *w = &ws->w[i];

		if (!(w->flags & EPS_WATCH_OUT) || !w->buf || w->pending)
			continue;
		if (start < w->uaddr || end > w->uaddr + w->len)
			continue;

		memcpy(w->buf + (start - w->uaddr), from, n);
		w->dirty = true;
		return true;
	}
	return false;
}
EXPORT_SYMBOL_GPL(eps_absorb_to_user);

/*
 * Push staged output to userspace. Runs after the exit hook, so what lands is
 * what the program left in the staging buffer.
 *
 * ws->count is parked at zero so the copies below are not absorbed straight
 * back into the buffers they came from.
 */
void eps_flush_out(void)
{
	struct eps_watch_set *ws = current->eps_watch;
	u8 saved;
	int i;

	if (!ws || !ws->count)
		return;

	saved = ws->count;
	ws->count = 0;

	for (i = 0; i < saved; i++) {
		struct eps_watch *w = &ws->w[i];

		if (!(w->flags & EPS_WATCH_OUT) || !w->dirty || w->pending)
			continue;
		(void)copy_to_user((void __user *)w->uaddr, w->buf, w->len);
		w->dirty = false;
	}

	ws->count = saved;
}

/*
 * Restore any part of a completed copy_from_user() that an entry program
 * snapshotted. The body reads the validated bytes, so a thread that rewrote the
 * range between the check and here simply loses.
 */
void eps_replay_from_user(void *to, const void __user *from, unsigned long n)
{
	struct eps_watch_set *ws = current->eps_watch;
	unsigned long start = (unsigned long)from;
	unsigned long end = start + n;
	int i;

	if (unlikely(end < start))
		return;

	for (i = 0; i < ws->count; i++) {
		struct eps_watch *w = &ws->w[i];
		unsigned long w_end, ov_start, ov_end;

		if (!eps_watch_usable(w))
			continue;

		w_end = w->uaddr + w->len;
		ov_start = max(start, w->uaddr);
		ov_end = min(end, w_end);
		if (ov_start >= ov_end)
			continue;

		memcpy(to + (ov_start - start),
		       w->buf + (ov_start - w->uaddr),
		       ov_end - ov_start);
	}
}
EXPORT_SYMBOL_GPL(eps_replay_from_user);

/*
 * strncpy_from_user() equivalent of the above. A snapshot only covers the
 * string if it contains the terminator; a watch that stops short returns
 * EPS_REPLAY_MISS and the caller falls back to copying from userspace.
 */
long eps_replay_strncpy(char *dst, const char __user *src, long count)
{
	struct eps_watch_set *ws = current->eps_watch;
	unsigned long addr = (unsigned long)src;
	int i;

	/*
	 * Newest first. eps_replay_from_user() applies overlapping watches in
	 * order, so the last one established wins there; picking the last
	 * covering watch here keeps a program that re-watches a range at a
	 * different length from seeing two different answers.
	 */
	for (i = ws->count - 1; i >= 0; i--) {
		struct eps_watch *w = &ws->w[i];
		const char *s;
		long avail, j;

		if (!eps_watch_usable(w))
			continue;
		if (addr < w->uaddr || addr >= w->uaddr + w->len)
			continue;

		s = (const char *)w->buf + (addr - w->uaddr);
		avail = w->len - (addr - w->uaddr);
		if (avail > count)
			avail = count;

		for (j = 0; j < avail; j++) {
			dst[j] = s[j];
			if (!s[j])
				return j;
		}
		if (avail == count)
			return count;

		/* Terminator is past the end of the snapshot. */
		return EPS_REPLAY_MISS;
	}
	return EPS_REPLAY_MISS;
}
EXPORT_SYMBOL_GPL(eps_replay_strncpy);
