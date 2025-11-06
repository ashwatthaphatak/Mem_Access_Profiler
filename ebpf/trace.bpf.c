#define BPF_NO_GLOBAL_DATA 1

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

int print_pid(void *ctx){
    int pid = bpf_get_current_pid_tgid() >> 32;
    // bpf_get_current_pid_tgid -> get the thread group id which is the pid in kernel context
    bpf_printk("Saw syscall from PID %d\n", pid);
    return 0;
}

