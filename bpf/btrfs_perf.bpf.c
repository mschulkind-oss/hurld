// SPDX-License-Identifier: MIT
// Optional btrfs write-lock contention eBPF collector for hurld.
// Loaded separately from host_perf.bpf.o so non-btrfs hosts (ext4/xfs/zfs)
// run cleanly when btrfs_tree_lock_nested is absent from /proc/kallsyms.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

#define TASK_COMM_LEN 16
#define PERF_OP_BTRFS_WLOCK 6

struct perf_key {
	u64 cgroup_id;
	u32 op;
	u32 _pad;
	char comm[TASK_COMM_LEN];
};

// Keep struct in BTF so yeet:bpf decodes map keys by name.
const struct perf_key *unused_perf_key __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct perf_key);
	__type(value, u64);
} perf_counts SEC(".maps");

SEC("kprobe/btrfs_tree_lock_nested")
int kp_btrfs_tree_lock_nested(struct pt_regs *ctx)
{
	char comm[TASK_COMM_LEN] = {};
	bpf_get_current_comm(&comm, sizeof(comm));

	struct perf_key key = {};
	key.cgroup_id = bpf_get_current_cgroup_id();
	key.op = PERF_OP_BTRFS_WLOCK;
	bpf_probe_read_kernel(key.comm, TASK_COMM_LEN, comm);

	u64 one = 1;
	u64 *val = bpf_map_lookup_elem(&perf_counts, &key);
	if (val) {
		__sync_fetch_and_add(val, one);
	} else if (bpf_map_update_elem(&perf_counts, &key, &one, BPF_NOEXIST) != 0) {
		val = bpf_map_lookup_elem(&perf_counts, &key);
		if (val) {
			__sync_fetch_and_add(val, one);
		}
	}
	return 0;
}
