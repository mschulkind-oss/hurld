// SPDX-License-Identifier: MIT
// Stage 2 on-alarm cgroup-scoped perf_event CPU stack sampler for hurld.
//
// Captures the interrupted PC (kernel or user) plus up to 32 user stack frames
// into a ringbuf on each cpu_clock sample. Optional in-kernel cgroup_id filter
// via target_cgroup_id (0 = accept all tasks attached to the perf_event target).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

#ifndef BPF_F_USER_STACK
#define BPF_F_USER_STACK (1ULL << 8)
#endif

#define MAX_USER_FRAMES 32
#define TASK_COMM_LEN 16

// Optional in-kernel cgroup_id filter; 0 accepts every task.
// Patched from userspace via DataSec before subscribing.
volatile __u64 target_cgroup_id = 0;

struct deep_sample {
	__u64 ts;
	__u64 cgroup_id;
	__u64 pc;
	__u32 pid;
	__u32 tid;
	__u32 depth;
	__u32 _pad;
	char comm[TASK_COMM_LEN];
	__u64 ips[MAX_USER_FRAMES];
};

// Keep struct in BTF so yeet:bpf decodes ringbuf records by name.
const struct deep_sample *unused_deep_sample __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} samples SEC(".maps");

SEC("perf_event")
int on_sample(struct bpf_perf_event_data *ctx)
{
	__u64 cg_id = bpf_get_current_cgroup_id();
	if (target_cgroup_id && cg_id != target_cgroup_id) {
		return 0;
	}

	struct deep_sample *e = bpf_ringbuf_reserve(&samples, sizeof(*e), 0);
	if (!e) {
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));

	e->pc = PT_REGS_IP((struct pt_regs *)&ctx->regs);

	long n = bpf_get_stack(ctx, e->ips, sizeof(e->ips), BPF_F_USER_STACK);
	e->depth = n > 0 ? (__u32)n / sizeof(__u64) : 0;

	if (!e->pc && !e->depth) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	e->ts = bpf_ktime_get_ns();
	e->cgroup_id = cg_id;
	e->pid = (__u32)(pid_tgid >> 32);
	e->tid = (__u32)pid_tgid;
	e->_pad = 0;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	bpf_ringbuf_submit(e, 0);
	return 0;
}
