// pagesnoop.bpf.c
// eBPF (CO-RE) program attaching to page alloc/free tracepoints.
// Build with clang -target bpf. Requires kernel BTF (present on Ubuntu 24.04).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

struct event_t {
    __u32 pid;
    char  comm[16];
    __u64 pfn;
    __u32 order;
    __u32 is_alloc; // 1 = alloc, 0 = free
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24); // 16 MB ring
} events SEC(".maps");

// kmem:mm_page_alloc (or mm_page_alloc on newer docs) has fields page, pfn, order, migratetype, gfp_flags
SEC("tracepoint/kmem/mm_page_alloc")
int tp_mm_page_alloc(struct trace_event_raw_mm_page_alloc *ctx)
{
    // Filter out kernel-thread context (no userspace MM): optional
    // current->mm == NULL implies kernel context; CO-RE read:
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task || !task->mm) {
        return 0; // skip pure kernel allocations
    }

    struct event_t *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;

    e->pid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->pfn = ctx->pfn;      // provided by the tracepoint
    e->order = ctx->order;  // order==0 means 1 page (4 KiB)
    e->is_alloc = 1;

    bpf_ringbuf_submit(e, 0);
    return 0;
}

// kmem:mm_page_free has fields page, pfn, order
SEC("tracepoint/kmem/mm_page_free")
int tp_mm_page_free(struct trace_event_raw_mm_page_free *ctx)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task || !task->mm) {
        // free on behalf of kernel context: optional skip
        return 0;
    }

    struct event_t *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;

    e->pid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->pfn = ctx->pfn;
    e->order = ctx->order;
    e->is_alloc = 0;

    bpf_ringbuf_submit(e, 0);
    return 0;
}