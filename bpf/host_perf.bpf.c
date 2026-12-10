// SPDX-License-Identifier: MIT
// Lightweight always-on host performance eBPF collector for hurld.
//
// Design:
// - High-frequency VFS/exec/lock counters are aggregated in-kernel in perf_counts
//   keyed by (cgroup_id, op, comm) and drained periodically from userspace via
//   drainBatch() — zero per-event ringbuf traffic and zero paths/argv/secrets.
// - Uninterruptible D-state stalls >= 50ms are emitted on stall_rb so userspace
//   records exact stall counts and max stall durations per (cgroup_id, comm).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

#define TASK_COMM_LEN 16
#define TASK_UNINTERRUPTIBLE 0x0002
#define STALL_THRESHOLD_NS (50ULL * 1000000ULL)

enum perf_op {
	PERF_OP_UNLINK      = 1,
	PERF_OP_RENAME      = 2,
	PERF_OP_CREATE      = 3,
	PERF_OP_EXEC        = 4,
	PERF_OP_FSYNC       = 5,
	PERF_OP_BTRFS_WLOCK = 6,
};

struct perf_key {
	u64 cgroup_id;
	u32 op;
	u32 _pad;
	char comm[TASK_COMM_LEN];
};

struct perf_stall_event {
	u64 cgroup_id;
	u32 pid;
	u32 duration_ms;
	char comm[TASK_COMM_LEN];
};

// Keep structs in BTF so yeet:bpf decodes map keys and ringbuf records by name.
const struct perf_key *unused_perf_key __attribute__((unused));
const struct perf_stall_event *unused_perf_stall_event __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct perf_key);
	__type(value, u64);
} perf_counts SEC(".maps");

struct dstate_val {
	u64 start_ns;
	u64 cgroup_id;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32768);
	__type(key, u32);
	__type(value, struct dstate_val);
} dstate_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} stall_rb SEC(".maps");

static __always_inline void bump_counter(u32 op)
{
	struct perf_key key = {};
	key.cgroup_id = bpf_get_current_cgroup_id();
	key.op = op;
	bpf_get_current_comm(&key.comm, sizeof(key.comm));

	u64 *val = bpf_map_lookup_elem(&perf_counts, &key);
	if (val) {
		__sync_fetch_and_add(val, 1);
	} else {
		u64 init = 1;
		bpf_map_update_elem(&perf_counts, &key, &init, BPF_NOEXIST);
	}
}

SEC("kprobe/vfs_unlink")
int kp_vfs_unlink(struct pt_regs *ctx)
{
	bump_counter(PERF_OP_UNLINK);
	return 0;
}

SEC("kprobe/vfs_rename")
int kp_vfs_rename(struct pt_regs *ctx)
{
	bump_counter(PERF_OP_RENAME);
	return 0;
}

SEC("kprobe/vfs_create")
int kp_vfs_create(struct pt_regs *ctx)
{
	bump_counter(PERF_OP_CREATE);
	return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int tp_sched_process_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	bump_counter(PERF_OP_EXEC);
	return 0;
}

SEC("kprobe/vfs_fsync_range")
int kp_vfs_fsync_range(struct pt_regs *ctx)
{
	bump_counter(PERF_OP_FSYNC);
	return 0;
}

SEC("kprobe/btrfs_tree_lock_nested")
int kp_btrfs_tree_lock_nested(struct pt_regs *ctx)
{
	bump_counter(PERF_OP_BTRFS_WLOCK);
	return 0;
}

SEC("tracepoint/sched/sched_switch")
int tp_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
	u64 now = bpf_ktime_get_ns();

	// Track entering uninterruptible D-state (current == prev, so cgroup_id is prev's).
	if (ctx->prev_state & TASK_UNINTERRUPTIBLE) {
		u32 prev_pid = (u32)ctx->prev_pid;
		if (prev_pid > 0) {
			struct dstate_val dv = {
				.start_ns = now,
				.cgroup_id = bpf_get_current_cgroup_id(),
			};
			bpf_map_update_elem(&dstate_start, &prev_pid, &dv, BPF_ANY);
		}
	}

	// Track waking/resuming from D-state.
	u32 next_pid = (u32)ctx->next_pid;
	if (next_pid > 0) {
		struct dstate_val *dv = bpf_map_lookup_elem(&dstate_start, &next_pid);
		if (dv) {
			u64 delta_ns = now > dv->start_ns ? now - dv->start_ns : 0;
			u64 cg_id = dv->cgroup_id;
			bpf_map_delete_elem(&dstate_start, &next_pid);
			if (delta_ns >= STALL_THRESHOLD_NS) {
				struct perf_stall_event *ev = bpf_ringbuf_reserve(&stall_rb, sizeof(*ev), 0);
				if (ev) {
					ev->cgroup_id = cg_id;
					ev->pid = next_pid;
					ev->duration_ms = (u32)(delta_ns / 1000000ULL);
					__builtin_memcpy(ev->comm, ctx->next_comm, TASK_COMM_LEN);
					bpf_ringbuf_submit(ev, 0);
				}
			}
		}
	}

	return 0;
}
