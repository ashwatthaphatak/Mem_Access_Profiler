# MemProf

Tooling to profile memory allocations, residence, and access patterns of Linux processes for robotics/IoT workloads.

## What I Have Done So Far
- Studied Linux virtual memory internals (page tables, page faults) and `/proc/[pid]/maps` + `/proc/[pid]/pagemap`.
- Built `v2p_monitor` to sample virtual-to-physical mappings, including present and swapped flags, for a live workload.
- Started an eBPF trace (`pagesnoop`) to stream `mm_page_alloc`/`mm_page_free` events; load logic is wired up but still under debugging before it runs end-to-end.
- Created `memcli`/`memtest` workloads to drive sequential, random, and stride access patterns while logging RSS and fault counts.

## Build
```
g++ -O2 memtest.cpp -o memtest
g++ -O2 memcli.cpp -o memcli
g++ -O2 v2p_monitor.cpp -o v2p_monitor
clang -O2 -target bpf ebpf/pagesnoop.bpf.c -c -o pagesnoop.bpf.o
g++ -O2 ebpf/pagesnoop.cpp -o pagesnoop -lbpf -lelf -lz
```

## Run
- Workload with perf counters:
  ```
  sudo perf stat -e page-faults,minor-faults,major-faults,task-clock,context-switches ./memtest
  ```
  Sample output:
  ```
  Allocating 800 MB...
  Touching pages sequentially...
  Sequential pass done in 0.10692 s
  Touching pages randomly...
  Random pass done in 5.67836 s
  Allocating & freeing small chunks...
  Heap churn done in 0.00204583 s
  Sleeping to observe memory residency (PID = 1379220)...
  Done.
  ```
- Custom workload with live RSS/fault summary:
  ```
  ./memcli --pattern rand --size 128 --stride 4096
  ```
  Sample output:
  ```
  PID: 1379618
  Allocated 128 MB (33554432 ints)
  Access pattern: random
  Stride: 4096 bytes

  Starting access...
  [#############                                                                   ] 131 MB  (bar refreshes in place)
  Done in 0.000545979 sec

  --- Summary ---
  RSS before: 130.875 MB
  RSS after : 131.223 MB
  Minor faults: 0
  Major faults: 0
  ```
- Launch workload and periodically sample VA→PFN mappings:
  ```
  sudo ./v2p_monitor ./memtest 2
  ```
  Sample output excerpt:
  ```
  Launched test process PID = 1379665

  Timestamp: 1762135688
  PID: 1379665
  VirtualRangeStart   PFN      Present  Swapped  Region
  ------------------------------------------------------
  0x0000bfc552b70000  0         no      no    /home/ubuntu/cpp_projects/MemProf/v2p_monitor
  0x0000bfc552b71000  0         no      no    /home/ubuntu/cpp_projects/MemProf/v2p_monitor
  ...
  Allocating 800 MB...
  Touching pages sequentially...
  ```
- (WIP) Live trace of page allocations/frees (requires CAP_BPF or root):
  ```
  sudo ./pagesnoop
  ```
  (currently compiling but not yet producing events; still debugging)
