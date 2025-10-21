Run this ->

`sudo perf stat -e page-faults,minor-faults,major-faults,task-clock,context-switches ./memtest`

To see an output like this ->

```
sudo perf stat -e page-faults,minor-faults,major-faults,task-clock,context-switches ./memtest
Allocating 800 MB...
Touching pages sequentially...
Sequential pass done in 0.0289377 s
Touching pages randomly...
Random pass done in 3.35466 s
Allocating & freeing small chunks...
Heap churn done in 0.00152204 s
Sleeping to observe memory residency (PID = 2930367)...
Done.

Performance counter stats for './memtest':

204917 page-faults # 51.005 K/sec
204917 minor-faults # 51.005 K/sec
0 major-faults # 0.000 /sec
4017.57 msec task-clock # 0.286 CPUs utilized
19 context-switches # 4.729 /sec

      14.024741674 seconds time elapsed

       3.414898000 seconds user
       0.603158000 seconds sys

```
