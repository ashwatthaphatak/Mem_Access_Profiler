#include <bits/stdc++.h>
#include <unistd.h>
#include <sys/time.h>
#include <getopt.h>
using namespace std;

enum class Pattern { SEQ, RAND, STRIDE };

struct Options {
    size_t size_mb = 256;
    size_t stride = 4096;
    Pattern pattern = Pattern::SEQ;
    bool live = true;
};

// Utility: get current time in seconds
double now_sec() {
    struct timeval tv;
    gettimeofday(&tv, nullptr);
    return tv.tv_sec + tv.tv_usec / 1e6;
}

// Parse /proc/self/status to extract VmRSS, minor/major faults
struct MemStats {
    long vmrss_kb = 0;
    long minor_faults = 0;
    long major_faults = 0;
};

MemStats read_mem_stats() {
    MemStats m{};
    ifstream f("/proc/self/status");
    string key;
    while (f >> key) {
        if (key == "VmRSS:") f >> m.vmrss_kb;
        else if (key == "Majflt:") f >> m.major_faults;
        else if (key == "Minflt:") f >> m.minor_faults;
    }
    return m;
}

// Draw an ASCII bar for RSS
void draw_bar(long kb) {
    int mb = kb / 1024;
    int len = min(mb / 10, 80); // scale down for screen width
    cout << "[" << string(len, '#') << string(80 - len, ' ') << "] "
         << mb << " MB\r" << flush;
}

// Memory access patterns
void access_pattern(vector<int>& arr, const Options& opt) {
    size_t n = arr.size();
    vector<size_t> indices;

    if (opt.pattern == Pattern::SEQ) {
        for (size_t i = 0; i < n; i += opt.stride / sizeof(int))
            indices.push_back(i);
    } else if (opt.pattern == Pattern::RAND) {
        for (size_t i = 0; i < n; i += opt.stride / sizeof(int))
            indices.push_back(i);
        shuffle(indices.begin(), indices.end(), mt19937(42));
    } else { // STRIDE pattern = every Nth page, wrap around
        size_t step = opt.stride / sizeof(int);
        for (size_t i = 0; i < n; i += step * 4)
            indices.push_back(i);
    }

    double t0 = now_sec();
    for (size_t i = 0; i < indices.size(); ++i) {
        arr[indices[i]]++;
        if (i % 2048 == 0 && opt.live) {
            MemStats m = read_mem_stats();
            draw_bar(m.vmrss_kb);
        }
    }
    double elapsed = now_sec() - t0;
    cout << "\nDone in " << elapsed << " sec" << endl;
}

void usage() {
    cout << "Usage: ./memcli [--pattern seq|rand|stride] [--size MB] [--stride B]\n";
}

// Parse CLI arguments
Options parse_args(int argc, char** argv) {
    Options opt;
    static struct option long_opts[] = {
        {"pattern", required_argument, 0, 'p'},
        {"size", required_argument, 0, 's'},
        {"stride", required_argument, 0, 't'},
        {"no-live", no_argument, 0, 'n'},
        {0,0,0,0}
    };

    int c;
    while ((c = getopt_long(argc, argv, "p:s:t:n", long_opts, nullptr)) != -1) {
        switch (c) {
            case 'p':
                if (string(optarg) == "seq") opt.pattern = Pattern::SEQ;
                else if (string(optarg) == "rand") opt.pattern = Pattern::RAND;
                else if (string(optarg) == "stride") opt.pattern = Pattern::STRIDE;
                break;
            case 's': opt.size_mb = stoul(optarg); break;
            case 't': opt.stride = stoul(optarg); break;
            case 'n': opt.live = false; break;
            default: usage(); exit(1);
        }
    }
    return opt;
}

int main(int argc, char** argv) {
    ios::sync_with_stdio(false);
    Options opt = parse_args(argc, argv);

    size_t n = (opt.size_mb * 1024ULL * 1024ULL) / sizeof(int);
    vector<int> arr(n, 0);
    cout << "PID: " << getpid() << endl;
    cout << "Allocated " << opt.size_mb << " MB (" << n << " ints)\n";
    cout << "Access pattern: ";
    if (opt.pattern == Pattern::SEQ) cout << "sequential\n";
    else if (opt.pattern == Pattern::RAND) cout << "random\n";
    else cout << "stride\n";
    cout << "Stride: " << opt.stride << " bytes\n\n";

    cout << "Starting access...\n";
    MemStats before = read_mem_stats();
    access_pattern(arr, opt);
    MemStats after = read_mem_stats();

    cout << "\n--- Summary ---\n";
    cout << "RSS before: " << before.vmrss_kb / 1024.0 << " MB\n";
    cout << "RSS after : " << after.vmrss_kb / 1024.0 << " MB\n";
    cout << "Minor faults: " << (after.minor_faults - before.minor_faults) << endl;
    cout << "Major faults: " << (after.major_faults - before.major_faults) << endl;

    // RSS stands for Resident Set Size: the portion of a process’s memory that is currently loaded in physical RAM (i.e., not swapped out).

    return 0;
}