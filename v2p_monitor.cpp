#include <bits/stdc++.h>
#include <unistd.h>
#include <sys/wait.h>
#include <fcntl.h>

using namespace std;

// Constants
static const size_t ENTRY_SIZE = 8;  // bytes in pagemap entry
static const unsigned long PAGE_SIZE = 4096ul;

// Structure to hold mapping info
struct VRange {
    unsigned long start;
    unsigned long end;
    string perms;
    string path;
};

// Parse /proc/[pid]/maps and return ranges
vector<VRange> parse_maps(pid_t pid) {
    vector<VRange> ranges;
    string maps_path = "/proc/" + to_string(pid) + "/maps";
    ifstream maps_file(maps_path);
    if (!maps_file.is_open()) {
        perror("open maps");
        return ranges;
    }
    string line;
    while (getline(maps_file, line)) {
        unsigned long start, end;
        char dash;
        string perms, dev, mapname;
        unsigned long offset;
        int inode;
        string path = "";

        stringstream ss(line);
        ss >> hex >> start >> dash >> end;
        ss >> perms >> offset >> dev >> inode;
        if (ss >> path) {
            // path present
        }
        VRange vr{start, end, perms, path};
        ranges.push_back(vr);
    }
    return ranges;
}

// Read one pagemap entry for virtual page index
bool read_pagemap_entry(pid_t pid, unsigned long vpn_index, uint64_t &entry) {
    string pm_path = "/proc/" + to_string(pid) + "/pagemap";
    int fd = open(pm_path.c_str(), O_RDONLY);
    if (fd < 0) return false;
    off_t offset = vpn_index * ENTRY_SIZE;
    if (lseek(fd, offset, SEEK_SET) != offset) {
        close(fd);
        return false;
    }
    uint64_t val;
    ssize_t s = read(fd, &val, ENTRY_SIZE);
    close(fd);
    if (s != ENTRY_SIZE) return false;
    entry = val;
    return true;
}

// Decode entry
void decode_entry(uint64_t entry, unsigned long &pfn, bool &present, bool &swapped) {
    present = entry & (1ULL << 63);
    swapped = entry & (1ULL << 62);
    pfn = entry & ((1ULL << 55) - 1);
}

int main(int argc, char** argv) {
    if (argc < 2) {
        cerr << "Usage: " << argv[0] << " <test_executable> [interval_seconds]\n";
        return 1;
    }
    string test_exec = argv[1];
    int interval = 5;
    if (argc >= 3) interval = stoi(argv[2]);

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        // child
        execl(test_exec.c_str(), test_exec.c_str(), (char*)NULL);
        perror("execl");
        exit(1);
    }
    // parent
    cout << "Launched test process PID = " << pid << "\n";

    while (true) {
        vector<VRange> ranges = parse_maps(pid);
        cout << "\nTimestamp: " << time(nullptr) << "\n";
        cout << "PID: " << pid << "\n";
        cout << "VirtualRangeStart   PFN      Present  Swapped  Region\n";
        cout << "------------------------------------------------------\n";

        for (auto &vr : ranges) {
            // For brevity, scan first few pages of each region
            unsigned long va = vr.start;
            unsigned long end_va = vr.end;
            for (int i = 0; i < 5 && va < end_va; ++i, va += PAGE_SIZE) {
                unsigned long vpn_index = va / PAGE_SIZE;
                uint64_t entry;
                if (!read_pagemap_entry(pid, vpn_index, entry)) continue;
                unsigned long pfn;
                bool present, swapped;
                decode_entry(entry, pfn, present, swapped);
                printf("0x%016lx  %-8lu  %s     %s   %s\n",
                       va, pfn,
                       present ? "yes" : "no ",
                       swapped ? "yes" : "no ",
                       vr.path.c_str());
            }
        }

        // Sleep interval
        sleep(interval);

        // Check if process exited
        int status;
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            cout << "Test process exited.\n";
            break;
        }
    }

    return 0;
}
