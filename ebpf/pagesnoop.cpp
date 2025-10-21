// pagesnoop.cpp
// User program using libbpf to load pagesnoop.bpf.o, read ringbuf events,
// and print a live table: PID/COMM -> PFNs currently attributed.
//
// Build:
//   g++ -O2 pagesnoop.cpp -o pagesnoop -lbpf -lelf -lz
//
// Run (needs CAP_BPF & CAP_PERFMON or root):
//   sudo ./pagesnoop
//
// Note: We treat "alloc" as adding PFNs to a process bucket, and "free" as removing.
// This approximates "which process triggered allocation of which PFN" at that moment.
// Some allocations may be on behalf of kernel or page cache; we filter kernel-only
// contexts (task->mm == NULL) in the BPF program to focus on user processes.

#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <unistd.h>
#include <signal.h>
#include <sys/resource.h>
#include <iostream>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <string>
#include <cstring>
#include <cstdio>

struct event_t {
    uint32_t pid;
    char     comm[16];
    uint64_t pfn;
    uint32_t order;
    uint32_t is_alloc; // 1 alloc, 0 free
};

static volatile bool stop = false;
static void handle_sigint(int) { stop = true; }

struct ProcKey {
    uint32_t pid;
    std::string comm;
    bool operator==(const ProcKey& o) const { return pid == o.pid && comm == o.comm; }
};
struct KeyHash {
    size_t operator()(ProcKey const& k) const {
        return std::hash<uint32_t>()(k.pid) ^ std::hash<std::string>()(k.comm);
    }
};

static std::unordered_map<ProcKey, std::unordered_set<uint64_t>, KeyHash> proc_to_pfns;

static int handle_event(void *ctx, void *data, size_t data_sz)
{
    (void)ctx;
    if (data_sz < sizeof(event_t)) return 0;
    const event_t *e = (const event_t*)data;

    ProcKey key{e->pid, std::string(e->comm)};
    auto &setref = proc_to_pfns[key];

    // Each order==n allocation is 2^n contiguous pages starting at PFN e->pfn.
    // Track each PFN individually for clarity (small n expected).
    uint64_t pages = (1ULL << e->order);
    if (pages > 1024) pages = 1024; // sanity cap

    if (e->is_alloc) {
        for (uint64_t i = 0; i < pages; ++i) setref.insert(e->pfn + i);
    } else {
        for (uint64_t i = 0; i < pages; ++i) setref.erase(e->pfn + i);
        if (setref.empty()) proc_to_pfns.erase(key);
    }

    return 0;
}

static void render_table()
{
    printf("\033[2J\033[H"); // clear screen
    printf("Process → Frames (PFNs). Tracked allocations by triggering process context.\n");
    printf("PID      COMM             #FRAMES   Sample PFNs...\n");
    printf("---------------------------------------------------------------\n");
    for (const auto& [key, pfns] : proc_to_pfns) {
        printf("%-8u %-16s %-9zu ", key.pid, key.comm.c_str(), pfns.size());
        int shown = 0;
        for (auto p : pfns) {
            printf("%llu ", (unsigned long long)p);
            if (++shown == 8) break;
        }
        printf("\n");
    }
    fflush(stdout);
}

int main(int argc, char** argv)
{
    (void)argc; (void)argv;

    // Bigger rlimit for BPF maps
    rlimit rl = {RLIM_INFINITY, RLIM_INFINITY};
    setrlimit(RLIMIT_MEMLOCK, &rl);

    // Open and load the BPF object compiled from pagesnoop.bpf.c
    struct bpf_object *obj = bpf_object__open_file("pagesnoop.bpf.o", NULL);
    if (!obj) { perror("bpf_object__open_file"); return 1; }
    if (bpf_object__load(obj)) { perror("bpf_object__load"); return 1; }

    // Find ringbuf map
    struct bpf_map *events = bpf_object__find_map_by_name(obj, "events");
    if (!events) { fprintf(stderr, "ringbuf map not found\n"); return 1; }
    int events_fd = bpf_map__fd(events);

    // Attach tracepoints
    // Sections already specify the tracepoints (libbpf auto-attaches for tp sections with bpf_program__attach_tracepoint)
    // But to be explicit:
    struct bpf_program *p_alloc = bpf_object__find_program_by_name(obj, "tp_mm_page_alloc");
    struct bpf_program *p_free  = bpf_object__find_program_by_name(obj, "tp_mm_page_free");
    if (!p_alloc || !p_free) { fprintf(stderr, "programs not found\n"); return 1; }

    struct bpf_link *l_alloc = bpf_program__attach_tracepoint(p_alloc, "kmem", "mm_page_alloc");
    if (!l_alloc) { fprintf(stderr, "attach alloc failed\n"); return 1; }
    struct bpf_link *l_free  = bpf_program__attach_tracepoint(p_free,  "kmem", "mm_page_free");
    if (!l_free) { fprintf(stderr, "attach free failed\n"); return 1; }

    // Ring buffer consumer
    struct ring_buffer *rb = ring_buffer__new(events_fd, handle_event, NULL, NULL);
    if (!rb) { fprintf(stderr, "ring_buffer__new failed\n"); return 1; }

    signal(SIGINT, handle_sigint);
    printf("pagesnoop running. Press Ctrl-C to stop.\n");

    // Main loop: poll ring buffer, render table every ~250ms
    uint64_t last_print = 0;
    while (!stop) {
        int ret = ring_buffer__poll(rb, 100 /* ms */);
        (void)ret;
        uint64_t now = (uint64_t) (clock() * 1000 / CLOCKS_PER_SEC);
        if (now - last_print > 250) {
            render_table();
            last_print = now;
        }
    }

    ring_buffer__free(rb);
    bpf_link__destroy(l_free);
    bpf_link__destroy(l_alloc);
    bpf_object__close(obj);
    return 0;
}