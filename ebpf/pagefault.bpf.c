#define BPF_NO_GLOBAL_DATA 1

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <stdbool.h>

struct trace_entry {
	__u16 type;
	__u8 flags;
	__u8 preempt_count;
	__s32 pid;
};

struct trace_event_page_fault {
	struct trace_entry ent;
	unsigned long address;
	unsigned long ip;
	unsigned long error_code;
};

struct trace_event_handle_mm_fault {
	struct trace_entry ent;
	unsigned long mm;
	unsigned long vma;
	unsigned long address;
	unsigned int flags;
	int ret;
};

#if defined(__TARGET_ARCH_arm64)
struct pt_regs {
	__u64 regs[31];
	__u64 sp;
	__u64 pc;
	__u64 pstate;
};
#endif

#if defined(__TARGET_ARCH_arm64)
struct user_pt_regs {
	__u64 regs[31];
	__u64 sp;
	__u64 pc;
	__u64 pstate;
};
#endif

struct fault_event {
	__u64 timestamp_ns;
	__u64 address;
	__u64 ip;
	__u32 pid;
	__u32 tid;
	__u32 error_code;
	__u32 reserved;
};

struct config {
	__u32 target_tgid;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct config);
} config_map SEC(".maps");

static __always_inline bool should_trace(__u32 tgid)
{
	__u32 key = 0;
	const struct config *cfg = bpf_map_lookup_elem(&config_map, &key);
	if (!cfg)
		return false;
	if (cfg->target_tgid == 0)
		return true;
	return cfg->target_tgid == tgid;
}

SEC("tracepoint/exceptions/page_fault_user")
int handle_page_fault(struct trace_event_page_fault *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32;
	__u32 tid = pid_tgid;

	if (!should_trace(tgid))
		return 0;

	struct fault_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	e->timestamp_ns = bpf_ktime_get_ns();
	e->address = ctx->address;
	e->ip = ctx->ip;
	e->pid = tgid;
	e->tid = tid;
	e->error_code = ctx->error_code;
	e->reserved = 0;

	bpf_ringbuf_submit(e, 0);
	return 0;
}

#if defined(__TARGET_ARCH_arm64)
SEC("kprobe/do_page_fault")
int handle_page_fault_kprobe(struct pt_regs *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32;
	__u32 tid = pid_tgid;

	if (!should_trace(tgid))
		return 0;

	unsigned long address = (unsigned long)PT_REGS_PARM1(ctx);
	unsigned long esr = (unsigned long)PT_REGS_PARM2(ctx);

	struct fault_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	e->timestamp_ns = bpf_ktime_get_ns();
	e->address = address;
	e->ip = PT_REGS_IP(ctx);
	e->pid = tgid;
	e->tid = tid;
	e->error_code = esr;
	e->reserved = 0;

	bpf_ringbuf_submit(e, 0);
	return 0;
}
#endif

SEC("kprobe/handle_mm_fault")
int handle_mm_fault_kprobe(struct pt_regs *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32;
	__u32 tid = pid_tgid;

	if (!should_trace(tgid))
		return 0;

	unsigned long address = (unsigned long)PT_REGS_PARM2(ctx);
	unsigned long flags = (unsigned long)PT_REGS_PARM3(ctx);

	struct fault_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	e->timestamp_ns = bpf_ktime_get_ns();
	e->address = address;
	e->ip = 0;
	e->pid = tgid;
	e->tid = tid;
	e->error_code = flags;
	e->reserved = 0;

	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/mm/handle_mm_fault")
int handle_mm_fault_tp(struct trace_event_handle_mm_fault *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32;
	__u32 tid = pid_tgid;

	if (!should_trace(tgid))
		return 0;

	struct fault_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	e->timestamp_ns = bpf_ktime_get_ns();
	e->address = ctx->address;
	e->ip = 0;
	e->pid = tgid;
	e->tid = tid;
	e->error_code = ctx->flags;
	e->reserved = (unsigned int)ctx->ret;

	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
