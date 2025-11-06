#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <linux/kernel-page-flags.h>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr const char *kBpfObjectRelativePath = "ebpf/pagefault.bpf.o";

using Clock = std::chrono::steady_clock;

uint64_t now_ns()
{
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               Clock::now().time_since_epoch())
        .count();
}

enum class SegmentType {
    Heap,
    Stack,
    File,
    Anonymous,
    Other,
};

const char *segment_type_to_string(SegmentType type)
{
    switch (type) {
    case SegmentType::Heap:
        return "heap";
    case SegmentType::Stack:
        return "stack";
    case SegmentType::File:
        return "file";
    case SegmentType::Anonymous:
        return "anon";
    default:
        return "other";
    }
}

struct MemoryRegion {
    uint64_t start = 0;
    uint64_t end = 0;
    uint64_t offset = 0;
    std::string perms;
    std::string path;
    SegmentType type = SegmentType::Other;
};

SegmentType classify_segment(const std::string &path)
{
    if (path.empty())
        return SegmentType::Anonymous;
    if (path == "[heap]")
        return SegmentType::Heap;
    if (path == "[stack]" || path.rfind("[stack:", 0) == 0)
        return SegmentType::Stack;
    if (path == "[anon]" || path.rfind("[anon", 0) == 0)
        return SegmentType::Anonymous;
    if (!path.empty() && path[0] == '/')
        return SegmentType::File;
    return SegmentType::Other;
}

class MemoryMap {
public:
    explicit MemoryMap(pid_t pid) : pid_(pid) {}

    bool refresh()
    {
        std::ifstream file("/proc/" + std::to_string(pid_) + "/maps");
        if (!file.is_open()) {
            std::cerr << "[memprofd] Failed to open /proc/" << pid_
                      << "/maps: " << std::strerror(errno) << "\n";
            return false;
        }

        std::vector<MemoryRegion> regions;
        std::string line;
        while (std::getline(file, line)) {
            unsigned long long start = 0, end = 0, offset = 0;
            char perms[8] = {};
            char dev[16] = {};
            unsigned long inode = 0;
            int path_idx = 0;

            int scanned = std::sscanf(line.c_str(),
                "%llx-%llx %7s %llx %15s %lu %n",
                &start,
                &end,
                perms,
                &offset,
                dev,
                &inode,
                &path_idx);
            if (scanned < 6)
                continue;

            std::string path;
            if (path_idx > 0 && static_cast<size_t>(path_idx) < line.size()) {
                path = line.substr(path_idx);
                while (!path.empty() && path.front() == ' ')
                    path.erase(path.begin());
            }

            MemoryRegion region;
            region.start = start;
            region.end = end;
            region.offset = offset;
            region.perms = perms;
            region.path = path;
            region.type = classify_segment(path);

            regions.emplace_back(std::move(region));
        }

        {
            std::lock_guard<std::mutex> lock(mutex_);
            regions_.swap(regions);
        }
        return true;
    }

    std::optional<MemoryRegion> find(uint64_t address)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto &region : regions_) {
            if (address >= region.start && address < region.end)
                return region;
        }
        return std::nullopt;
    }

    std::vector<MemoryRegion> snapshot() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return regions_;
    }

private:
    pid_t pid_;
    mutable std::mutex mutex_;
    std::vector<MemoryRegion> regions_;
};

struct FaultEvent {
    uint64_t timestamp_ns;
    uint64_t address;
    uint64_t ip;
    uint32_t pid;
    uint32_t tid;
    uint32_t error_code;
    uint32_t reserved;
};

static_assert(sizeof(FaultEvent) == 40, "FaultEvent layout mismatch");

struct PageStats {
    uint64_t bucket_base = 0;
    SegmentType segment = SegmentType::Other;
    std::string file_path;
    uint64_t file_offset = 0;
    uint64_t fault_count = 0;
    uint64_t sample_count = 0;
    uint64_t first_fault_ns = 0;
    uint64_t last_fault_ns = 0;
    uint64_t last_sample_ns = 0;
};

struct PageSnapshot {
    uint64_t bucket_base;
    SegmentType segment;
    std::string file_path;
    uint64_t file_offset;
    uint64_t fault_count;
    uint64_t sample_count;
    uint64_t first_fault_ns;
    uint64_t last_fault_ns;
    uint64_t last_sample_ns;
};

class Aggregator {
public:
    Aggregator(MemoryMap &map, size_t max_pages, uint64_t bucket_size)
        : map_(map),
          max_pages_(max_pages),
          bucket_size_(bucket_size == 0 ? static_cast<uint64_t>(::getpagesize())
                                        : bucket_size),
          page_size_(static_cast<uint64_t>(::getpagesize()))
    {}

    void observe_fault(const FaultEvent &evt)
    {
        auto region = ensure_region(evt.address);
        if (!region)
            return;

        uint64_t bucket = bucket_base(evt.address);
        std::lock_guard<std::mutex> lock(mutex_);
        if (PageStats *stats = get_or_create(bucket, *region)) {
            stats->fault_count += 1;
            stats->last_fault_ns = evt.timestamp_ns;
            if (stats->first_fault_ns == 0)
                stats->first_fault_ns = evt.timestamp_ns;
        }
    }

    void observe_sample(uint64_t address, uint64_t timestamp_ns)
    {
        auto region = ensure_region(address);
        if (!region)
            return;

        uint64_t bucket = bucket_base(address);
        std::lock_guard<std::mutex> lock(mutex_);
        if (PageStats *stats = get_or_create(bucket, *region)) {
            stats->sample_count += 1;
            stats->last_sample_ns = timestamp_ns;
        }
    }

    std::vector<PageSnapshot> snapshot() const
    {
        std::vector<PageSnapshot> out;
        std::lock_guard<std::mutex> lock(mutex_);
        out.reserve(stats_.size());
        for (const auto &kv : stats_) {
            const PageStats &s = kv.second;
            out.push_back(PageSnapshot{
                s.bucket_base,
                s.segment,
                s.file_path,
                s.file_offset,
                s.fault_count,
                s.sample_count,
                s.first_fault_ns,
                s.last_fault_ns,
                s.last_sample_ns});
        }
        return out;
    }

private:
    std::optional<MemoryRegion> ensure_region(uint64_t address)
    {
        auto region = map_.find(address);
        if (!region) {
            if (!map_.refresh())
                return std::nullopt;
            region = map_.find(address);
        }
        return region;
    }

    PageStats *get_or_create(uint64_t bucket, const MemoryRegion &region)
    {
        auto it = stats_.find(bucket);
        if (it != stats_.end()) {
            PageStats &stats = it->second;
            if (stats.file_path.empty() && !region.path.empty())
                stats.file_path = region.path;
            return &stats;
        }

        if (stats_.size() >= max_pages_)
            return nullptr;

        PageStats stats;
        stats.bucket_base = bucket;
        stats.segment = region.type;
        stats.file_path = region.path;
        if (region.type == SegmentType::File && bucket >= region.start)
            stats.file_offset = region.offset + (bucket - region.start);
        else
            stats.file_offset = 0;

        auto [inserted_it, _] = stats_.emplace(bucket, std::move(stats));
        return &inserted_it->second;
    }

    uint64_t bucket_base(uint64_t address) const
    {
        uint64_t size = bucket_size_;
        if (size == 0)
            size = page_size_;
        return (address / size) * size;
    }

    MemoryMap &map_;
    size_t max_pages_;
    uint64_t bucket_size_;
    uint64_t page_size_;
    mutable std::mutex mutex_;
    std::unordered_map<uint64_t, PageStats> stats_;
};

enum class OutputFormat {
    NDJSON,
    CSV,
};

std::string escape_json(const std::string &input)
{
    std::string out;
    out.reserve(input.size() + 8);
    for (char c : input) {
        switch (c) {
        case '\\':
            out += "\\\\";
            break;
        case '"':
            out += "\\\"";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        case '\t':
            out += "\\t";
            break;
        default:
            if (static_cast<unsigned char>(c) < 0x20) {
                std::ostringstream oss;
                oss << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                    << static_cast<int>(static_cast<unsigned char>(c));
                out += oss.str();
            } else {
                out += c;
            }
        }
    }
    return out;
}

std::string sanitize_tag(const std::string &input)
{
    std::string out;
    out.reserve(input.size());
    char prev = '\0';
    for (char c : input) {
        unsigned char uc = static_cast<unsigned char>(c);
        char transformed;
        if (std::isalnum(uc)) {
            transformed = static_cast<char>(std::tolower(uc));
        } else {
            transformed = '_';
        }
        if (transformed == '_' && (out.empty() || prev == '_'))
            continue;
        out.push_back(transformed);
        prev = transformed;
    }
    while (!out.empty() && out.back() == '_')
        out.pop_back();
    if (out.empty())
        return "run";
    return out;
}

class Exporter {
public:
    Exporter(std::string output_dir, OutputFormat format, std::string tag = {})
        : output_dir_(std::move(output_dir)),
          format_(format),
          tag_(std::move(tag))
    {}

    bool open()
    {
        std::error_code ec;
        if (!output_dir_.empty())
            fs::create_directories(output_dir_, ec);
        if (ec) {
            std::cerr << "[memprofd] Failed to create output dir "
                      << output_dir_ << ": " << ec.message() << "\n";
            return false;
        }

        switch (format_) {
        case OutputFormat::NDJSON:
            file_path_ = fs::path(output_dir_) / make_filename("page_activity", ".ndjson");
            stream_.open(file_path_, std::ios::out | std::ios::app);
            break;
        case OutputFormat::CSV:
            file_path_ = fs::path(output_dir_) / make_filename("page_activity", ".csv");
            stream_.open(file_path_, std::ios::out | std::ios::app);
            if (stream_.tellp() == 0)
                write_csv_header();
            break;
        }

        if (!stream_.is_open()) {
            std::cerr << "[memprofd] Failed to open output file "
                      << file_path_ << "\n";
            return false;
        }
        return true;
    }

    void write_snapshot(const std::vector<PageSnapshot> &pages,
        uint64_t timestamp_ns)
    {
        if (!stream_.is_open())
            return;

        switch (format_) {
        case OutputFormat::NDJSON:
            write_ndjson(pages, timestamp_ns);
            break;
        case OutputFormat::CSV:
            write_csv(pages, timestamp_ns);
            break;
        }
        stream_.flush();
    }

    const fs::path &path() const { return file_path_; }

private:
    std::string make_filename(const std::string &base, const std::string &ext) const
    {
        if (tag_.empty())
            return base + ext;
        return base + "_" + tag_ + ext;
    }

    void write_ndjson(const std::vector<PageSnapshot> &pages,
        uint64_t timestamp_ns)
    {
        stream_ << "{\"timestamp_ns\":" << timestamp_ns << ",\"pages\":[";
        for (size_t i = 0; i < pages.size(); ++i) {
            const auto &p = pages[i];
            stream_ << "{\"bucket_base\":" << p.bucket_base
                    << ",\"segment\":\""
                    << segment_type_to_string(p.segment) << "\"";
            stream_ << ",\"file_path\":\"" << escape_json(p.file_path) << "\"";
            stream_ << ",\"file_offset\":" << p.file_offset;
            stream_ << ",\"fault_count\":" << p.fault_count;
            stream_ << ",\"sample_count\":" << p.sample_count;
            stream_ << ",\"first_fault_ns\":" << p.first_fault_ns;
            stream_ << ",\"last_fault_ns\":" << p.last_fault_ns;
            stream_ << ",\"last_sample_ns\":" << p.last_sample_ns << "}";
            if (i + 1 < pages.size())
                stream_ << ",";
        }
        stream_ << "]}\n";
    }

    void write_csv_header()
    {
        stream_ << "timestamp_ns,bucket_base,segment,file_path,file_offset,"
                   "fault_count,sample_count,first_fault_ns,last_fault_ns,"
                   "last_sample_ns\n";
    }

    static std::string escape_csv_field(const std::string &value)
    {
        if (value.find_first_of(",\"\n") == std::string::npos)
            return value;
        std::string escaped = "\"";
        for (char c : value) {
            if (c == '"')
                escaped += "\"\"";
            else
                escaped += c;
        }
        escaped += "\"";
        return escaped;
    }

    void write_csv(const std::vector<PageSnapshot> &pages,
        uint64_t timestamp_ns)
    {
        for (const auto &p : pages) {
            stream_ << timestamp_ns << "," << p.bucket_base << ","
                    << segment_type_to_string(p.segment) << ","
                    << escape_csv_field(p.file_path) << "," << p.file_offset
                    << "," << p.fault_count << "," << p.sample_count << ","
                    << p.first_fault_ns << "," << p.last_fault_ns << ","
                    << p.last_sample_ns << "\n";
        }
    }

    std::string output_dir_;
    OutputFormat format_;
    std::string tag_;
    fs::path file_path_;
    std::ofstream stream_;
};

fs::path resolve_bpf_object_path()
{
    const char *override = std::getenv("MEMPROFD_BPF_OBJECT");
    if (override && *override)
        return fs::path(override);

    std::error_code ec;
    fs::path exe_path = fs::read_symlink("/proc/self/exe", ec);
    if (!ec) {
        fs::path candidate = exe_path.parent_path() / kBpfObjectRelativePath;
        if (fs::exists(candidate))
            return candidate;
    }

    fs::path fallback = fs::path(kBpfObjectRelativePath);
    fs::path relative = fs::current_path(ec) / fallback;
    if (!ec && fs::exists(relative))
        return relative;
    return fallback;
}

class BpfController {
public:
    explicit BpfController(fs::path object_path)
        : object_path_(std::move(object_path))
    {}

    ~BpfController() { detach(); }

    bool load()
    {
        obj_ = bpf_object__open_file(object_path_.c_str(), nullptr);
        if (!obj_) {
            std::cerr << "[memprofd] Failed to open " << object_path_
                      << ": " << std::strerror(errno) << "\n";
            return false;
        }
        long open_err = libbpf_get_error(obj_);
        if (open_err) {
            char buf[256];
            buf[0] = '\0';
            libbpf_strerror(open_err, buf, sizeof(buf));
            if (buf[0] == '\0')
                std::snprintf(buf, sizeof(buf), "error %ld", open_err);
            std::cerr << "[memprofd] Failed to open " << object_path_
                      << ": " << buf << "\n";
            obj_ = nullptr;
            return false;
        }
        if (bpf_object__load(obj_)) {
            std::cerr << "[memprofd] Failed to load BPF object: "
                      << std::strerror(errno) << "\n";
            return false;
        }

        events_map_ = bpf_object__find_map_by_name(obj_, "events");
        config_map_ = bpf_object__find_map_by_name(obj_, "config_map");
        if (!events_map_ || !config_map_) {
            std::cerr << "[memprofd] Required BPF maps missing\n";
            return false;
        }

        tp_program_ = bpf_object__find_program_by_name(obj_, "handle_page_fault");
        kprobe_program_ = bpf_object__find_program_by_name(
            obj_, "handle_page_fault_kprobe");
        mm_kprobe_program_ = bpf_object__find_program_by_name(
            obj_, "handle_mm_fault_kprobe");
        mm_program_ = bpf_object__find_program_by_name(obj_, "handle_mm_fault_tp");
        if (!tp_program_ && !kprobe_program_ && !mm_kprobe_program_ && !mm_program_) {
            std::cerr << "[memprofd] No page fault capture program found\n";
            return false;
        }
        return true;
    }

    bool set_target_pid(pid_t pid)
    {
        if (!config_map_)
            return false;
        struct ConfigValue {
            uint32_t target_tgid;
        } value{static_cast<uint32_t>(pid)};
        uint32_t key = 0;
        int fd = bpf_map__fd(config_map_);
        if (bpf_map_update_elem(fd, &key, &value, BPF_ANY) != 0) {
            std::cerr << "[memprofd] Failed to update config map: "
                      << std::strerror(errno) << "\n";
            return false;
        }
        return true;
    }

    bool attach()
    {
        bool attached = false;
        if (tp_program_) {
            link_ = bpf_program__attach_tracepoint(tp_program_, "exceptions",
                "page_fault_user");
            long err = libbpf_get_error(link_);
            if (err) {
                link_ = nullptr;
                if (err != -ENOENT) {
                    std::cerr << "[memprofd] Failed to attach tracepoint: "
                              << std::strerror(-err) << "\n";
                }
            } else {
                attached = true;
            }
        }

        if (!attached && kprobe_program_) {
            kprobe_link_ = bpf_program__attach_kprobe(
                kprobe_program_, false, "do_page_fault");
            long err = libbpf_get_error(kprobe_link_);
            if (err) {
                kprobe_link_ = nullptr;
                std::cerr << "[memprofd] Failed to attach kprobe do_page_fault: "
                          << std::strerror(-err) << "\n";
            }
            if (!err) {
                std::cerr << "[memprofd] Falling back to kprobe/do_page_fault "
                             "for page-fault capture.\n";
                attached = true;
            }
        }

        if (!attached && mm_kprobe_program_) {
            mm_kprobe_link_ = bpf_program__attach_kprobe(
                mm_kprobe_program_, false, "handle_mm_fault");
            long err = libbpf_get_error(mm_kprobe_link_);
            if (err) {
                mm_kprobe_link_ = nullptr;
                std::cerr << "[memprofd] Failed to attach kprobe handle_mm_fault: "
                          << std::strerror(-err) << "\n";
            } else {
                std::cerr << "[memprofd] Falling back to kprobe/handle_mm_fault "
                             "(fault IP unavailable).\n";
                attached = true;
            }
        }

        if (!attached && mm_program_) {
            mm_link_ = bpf_program__attach_tracepoint(
                mm_program_, "mm", "handle_mm_fault");
            long err = libbpf_get_error(mm_link_);
            if (err) {
                mm_link_ = nullptr;
                std::cerr << "[memprofd] Failed to attach mm/handle_mm_fault: "
                          << std::strerror(-err) << "\n";
            } else {
                std::cerr << "[memprofd] Falling back to mm/handle_mm_fault tracepoint "
                             "(fault IP unavailable).\n";
                attached = true;
            }
        }

        if (!attached) {
            std::cerr << "[memprofd] No usable page fault attachment point found\n";
            return false;
        }
        return true;
    }

    void detach()
    {
        if (link_) {
            bpf_link__destroy(link_);
            link_ = nullptr;
        }
        if (kprobe_link_) {
            bpf_link__destroy(kprobe_link_);
            kprobe_link_ = nullptr;
        }
        if (mm_link_) {
            bpf_link__destroy(mm_link_);
            mm_link_ = nullptr;
        }
        if (mm_kprobe_link_) {
            bpf_link__destroy(mm_kprobe_link_);
            mm_kprobe_link_ = nullptr;
        }
        if (obj_) {
            bpf_object__close(obj_);
            obj_ = nullptr;
            events_map_ = nullptr;
            config_map_ = nullptr;
            tp_program_ = nullptr;
            kprobe_program_ = nullptr;
            mm_kprobe_program_ = nullptr;
            mm_program_ = nullptr;
        }
    }

    int events_fd() const
    {
        return events_map_ ? bpf_map__fd(events_map_) : -1;
    }

private:
    fs::path object_path_;
    bpf_object *obj_ = nullptr;
    bpf_map *events_map_ = nullptr;
    bpf_map *config_map_ = nullptr;
    bpf_program *tp_program_ = nullptr;
    bpf_program *kprobe_program_ = nullptr;
    bpf_program *mm_kprobe_program_ = nullptr;
    bpf_program *mm_program_ = nullptr;
    bpf_link *link_ = nullptr;
    bpf_link *kprobe_link_ = nullptr;
    bpf_link *mm_kprobe_link_ = nullptr;
    bpf_link *mm_link_ = nullptr;
};

struct Config {
    pid_t pid = -1;
    std::vector<std::string> command;
    std::string source;
    uint32_t sample_interval_ms = 500;
    uint64_t page_bucket_size = 4096;
    size_t max_pages = 65536;
    std::string output_dir = "out";
    OutputFormat format = OutputFormat::NDJSON;
};

bool parse_args(int argc, char **argv, Config &config)
{
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--pid" && i + 1 < argc) {
            config.pid = static_cast<pid_t>(std::stoi(argv[++i]));
        } else if (arg == "--cmd" && i + 1 < argc) {
            config.command.assign(argv + i + 1, argv + argc);
            break;
        } else if (arg == "--source" && i + 1 < argc) {
            config.source = argv[++i];
        } else if (arg == "--sample-interval-ms" && i + 1 < argc) {
            config.sample_interval_ms = static_cast<uint32_t>(std::stoul(argv[++i]));
        } else if (arg == "--page-bucket-size" && i + 1 < argc) {
            config.page_bucket_size = std::stoull(argv[++i]);
        } else if (arg == "--max-pages" && i + 1 < argc) {
            config.max_pages = std::stoull(argv[++i]);
        } else if (arg == "--output-dir" && i + 1 < argc) {
            config.output_dir = argv[++i];
        } else if (arg == "--output-format" && i + 1 < argc) {
            std::string fmt = argv[++i];
            if (fmt == "ndjson" || fmt == "json")
                config.format = OutputFormat::NDJSON;
            else if (fmt == "csv")
                config.format = OutputFormat::CSV;
            else {
                std::cerr << "Unknown output format: " << fmt << "\n";
                return false;
            }
        } else {
            std::cerr << "Unknown or malformed argument: " << arg << "\n";
            return false;
        }
    }

    if (!config.source.empty() && (config.pid >= 0 || !config.command.empty())) {
        std::cerr << "Specify only one of --source, --cmd, or --pid\n";
        return false;
    }

    if (config.pid < 0 && config.command.empty() && config.source.empty()) {
        std::cerr << "Specify --pid <pid>, --cmd <binary [args...]>, or --source <file.[c|cpp]>.\n";
        return false;
    }
    return true;
}

std::string derive_output_tag(const Config &config)
{
    if (!config.source.empty()) {
        fs::path src = fs::path(config.source);
        if (!src.stem().empty())
            return sanitize_tag(src.stem().string());
        return sanitize_tag(src.filename().string());
    }
    if (!config.command.empty()) {
        fs::path cmd = fs::path(config.command.front());
        std::string name = cmd.filename().string();
        if (name.empty())
            name = config.command.front();
        return sanitize_tag(name);
    }
    if (config.pid > 0)
        return sanitize_tag("pid_" + std::to_string(config.pid));
    return {};
}

class HeatSampler {
public:
    HeatSampler(pid_t pid, Aggregator &aggregator, MemoryMap &map,
        uint32_t interval_ms, size_t max_pages)
        : pid_(pid),
          aggregator_(aggregator),
          map_(map),
          interval_ms_(interval_ms),
          max_pages_(max_pages)
    {}

    ~HeatSampler() { stop(); }

    void start()
    {
        if (interval_ms_ == 0)
            return;
        stop_.store(false);
        worker_ = std::thread(&HeatSampler::run, this);
    }

    void stop()
    {
        stop_.store(true);
        if (worker_.joinable())
            worker_.join();
    }

private:
    void run()
    {
        while (!stop_.load()) {
            if (!clear_refs()) {
                if (interval_ms_ == 0)
                    break;
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
                continue;
            }
            auto sleep_dur = std::chrono::milliseconds(interval_ms_);
            for (uint32_t elapsed = 0; elapsed < interval_ms_ && !stop_.load();) {
                auto slice = std::min<uint32_t>(interval_ms_ - elapsed, 100);
                std::this_thread::sleep_for(std::chrono::milliseconds(slice));
                elapsed += slice;
                if (stop_.load())
                    break;
            }
            if (stop_.load())
                break;

            const uint64_t timestamp = now_ns();
            auto pages = collect_accessed_pages();
            for (uint64_t addr : pages) {
                aggregator_.observe_sample(addr, timestamp);
            }
        }
    }

    bool clear_refs()
    {
        std::string path = "/proc/" + std::to_string(pid_) + "/clear_refs";
        int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
        if (fd < 0) {
            static bool warned = false;
            if (!warned) {
                std::cerr << "[memprofd] Failed to open " << path << ": "
                          << std::strerror(errno)
                          << " (heat sampling disabled)\n";
                warned = true;
            }
            interval_ms_ = 0;
            return false;
        }
        const char payload = '1';
        if (::write(fd, &payload, 1) != 1) {
            std::cerr << "[memprofd] Failed to write to " << path << ": "
                      << std::strerror(errno) << "\n";
        }
        ::close(fd);
        return true;
    }

    std::vector<uint64_t> collect_accessed_pages()
    {
        std::vector<uint64_t> accessed;
        accessed.reserve(std::min<size_t>(max_pages_, 1024));

        int pagemap_fd = ::open(
            ("/proc/" + std::to_string(pid_) + "/pagemap").c_str(),
            O_RDONLY | O_CLOEXEC);
        if (pagemap_fd < 0) {
            std::cerr << "[memprofd] Failed to open pagemap: "
                      << std::strerror(errno) << "\n";
            return accessed;
        }

        int kpageflags_fd = ::open("/proc/kpageflags", O_RDONLY | O_CLOEXEC);
        if (kpageflags_fd < 0) {
            std::cerr << "[memprofd] Failed to open /proc/kpageflags: "
                      << std::strerror(errno) << "\n";
            ::close(pagemap_fd);
            return accessed;
        }

        constexpr uint64_t kPresent = 1ULL << 63;
        constexpr uint64_t kSwapped = 1ULL << 62;
        constexpr uint64_t kPfnMask = ((1ULL << 55) - 1);
        const uint64_t page_size = static_cast<uint64_t>(::getpagesize());

        auto regions = map_.snapshot();
        size_t count = 0;
        for (const auto &region : regions) {
            for (uint64_t addr = region.start; addr < region.end;
                 addr += page_size) {
                if (count >= max_pages_)
                    break;
                off_t offset = static_cast<off_t>((addr / page_size) * 8);
                uint64_t entry = 0;
                ssize_t n =
                    ::pread(pagemap_fd, &entry, sizeof(entry), offset);
                if (n != sizeof(entry))
                    continue;
                if ((entry & kPresent) == 0 || (entry & kSwapped) != 0)
                    continue;
                uint64_t pfn = entry & kPfnMask;
                uint64_t flags = 0;
                n = ::pread(kpageflags_fd, &flags, sizeof(flags),
                    static_cast<off_t>(pfn * sizeof(uint64_t)));
                if (n != sizeof(flags))
                    continue;
                if ((flags & (1ULL << KPF_REFERENCED)) == 0)
                    continue;

                accessed.push_back(addr);
                ++count;
            }
            if (count >= max_pages_)
                break;
        }

        ::close(kpageflags_fd);
        ::close(pagemap_fd);
        return accessed;
    }

    pid_t pid_;
    Aggregator &aggregator_;
    MemoryMap &map_;
    uint32_t interval_ms_;
    size_t max_pages_;
    std::atomic<bool> stop_{false};
    std::thread worker_;
};

struct RuntimeContext {
    Aggregator *aggregator = nullptr;
};

volatile std::sig_atomic_t g_stop = 0;

void handle_signal(int)
{
    g_stop = 1;
}

int handle_ring_event(void *ctx, void *data, size_t data_sz)
{
    if (data_sz < sizeof(FaultEvent))
        return 0;
    auto *runtime = static_cast<RuntimeContext *>(ctx);
    const auto *event = static_cast<const FaultEvent *>(data);
    runtime->aggregator->observe_fault(*event);
    return 0;
}

pid_t launch_command(const std::vector<std::string> &cmd)
{
    if (cmd.empty())
        return -1;

    pid_t child = ::fork();
    if (child < 0) {
        std::cerr << "[memprofd] fork failed: " << std::strerror(errno) << "\n";
        return -1;
    }
    if (child == 0) {
        std::vector<char *> argv;
        argv.reserve(cmd.size() + 1);
        for (const auto &part : cmd)
            argv.push_back(const_cast<char *>(part.c_str()));
        argv.push_back(nullptr);
        ::execvp(argv[0], argv.data());
        std::perror("execvp");
        _exit(127);
    }
    return child;
}

int run_command_wait(const std::vector<std::string> &cmd)
{
    pid_t child = launch_command(cmd);
    if (child < 0)
        return -1;

    int status = 0;
    if (::waitpid(child, &status, 0) < 0) {
        std::cerr << "[memprofd] waitpid failed: " << std::strerror(errno) << "\n";
        return -1;
    }

    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) {
        std::cerr << "[memprofd] command terminated by signal "
                  << WTERMSIG(status) << "\n";
        return -1;
    }
    return -1;
}

std::optional<std::string> compile_source_file(const std::string &source_path)
{
    fs::path src = fs::absolute(source_path);
    if (!fs::exists(src)) {
        std::cerr << "[memprofd] Source file not found: " << src << "\n";
        return std::nullopt;
    }

    std::string ext = src.extension().string();
    std::string compiler;
    std::vector<std::string> command;
    if (ext == ".c") {
        compiler = "gcc";
        command = {compiler, "-O2", "-std=c11", src.string()};
    } else if (ext == ".cpp" || ext == ".cc" || ext == ".cxx" || ext == ".C") {
        compiler = "g++";
        command = {compiler, "-O2", "-std=c++17", src.string()};
    } else {
        std::cerr << "[memprofd] Unsupported source extension '" << ext
                  << "'. Use .c or .cpp files.\n";
        return std::nullopt;
    }

    auto now = std::chrono::steady_clock::now().time_since_epoch();
    auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
    fs::path output = fs::temp_directory_path()
        / (src.stem().string() + "_memprofd_" + std::to_string(::getpid())
            + "_" + std::to_string(ns));
    output += ".bin";

    command.push_back("-o");
    command.push_back(output.string());

    std::cerr << "[memprofd] Compiling " << src << " -> " << output << "\n";
    int rc = run_command_wait(command);
    if (rc != 0) {
        std::cerr << "[memprofd] Compilation failed (exit code " << rc << ")\n";
        return std::nullopt;
    }
    return output.string();
}

class TempBinaryGuard {
public:
    TempBinaryGuard(std::string &path, bool &active)
        : path_(path), active_(active)
    {}

    ~TempBinaryGuard()
    {
        if (active_) {
            std::error_code ec;
            fs::remove(path_, ec);
        }
    }

    void dismiss() { active_ = false; }

private:
    std::string &path_;
    bool &active_;
};

void print_usage()
{
    std::cerr << "Usage: memprofd (--pid <pid> | --cmd <program> [args...] | --source <file.[c|cpp]>) "
              << "[--sample-interval-ms N] [--page-bucket-size N] "
              << "[--max-pages N] [--output-dir DIR] "
              << "[--output-format ndjson|csv]\n";
}

} // namespace

int main(int argc, char **argv)
{
    Config config;
    if (!parse_args(argc, argv, config)) {
        print_usage();
        return 1;
    }

    std::string compiled_binary;
    bool cleanup_binary = false;
    TempBinaryGuard temp_guard(compiled_binary, cleanup_binary);
    if (!config.source.empty()) {
        auto compiled = compile_source_file(config.source);
        if (!compiled)
            return 1;
        compiled_binary = *compiled;
        config.command.clear();
        config.command.push_back(compiled_binary);
        cleanup_binary = true;
    }

    pid_t child_pid = -1;
    if (!config.command.empty()) {
        child_pid = launch_command(config.command);
        if (child_pid < 0) {
            if (cleanup_binary) {
                std::error_code ec;
                fs::remove(compiled_binary, ec);
                temp_guard.dismiss();
            }
            return 1;
        }
        config.pid = child_pid;
    }

    if (config.pid <= 0) {
        std::cerr << "[memprofd] Invalid PID\n";
        return 1;
    }

    rlimit rl{RLIM_INFINITY, RLIM_INFINITY};
    setrlimit(RLIMIT_MEMLOCK, &rl);

    MemoryMap map(config.pid);
    map.refresh();

    Aggregator aggregator(map, config.max_pages, config.page_bucket_size);

    fs::path bpf_object_path = resolve_bpf_object_path();
    BpfController bpf(bpf_object_path);
    if (!bpf.load())
        return 1;
    if (!bpf.set_target_pid(config.pid))
        return 1;
    if (!bpf.attach())
        return 1;

    RuntimeContext runtime{.aggregator = &aggregator};
    int events_fd = bpf.events_fd();
    if (events_fd < 0) {
        std::cerr << "[memprofd] events fd invalid\n";
        return 1;
    }

    struct ring_buffer *rb =
        ring_buffer__new(events_fd, handle_ring_event, &runtime, nullptr);
    if (!rb) {
        std::cerr << "[memprofd] Failed to create ring buffer\n";
        return 1;
    }

    std::string output_tag = derive_output_tag(config);
    Exporter exporter(config.output_dir, config.format, output_tag);
    if (!exporter.open())
        return 1;

    HeatSampler sampler(config.pid, aggregator, map, config.sample_interval_ms,
        config.max_pages);
    sampler.start();

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    const uint64_t export_interval_ns =
        std::max<uint64_t>(config.sample_interval_ms, 250) * 1'000'000ULL;
    uint64_t last_export = now_ns();
    uint64_t last_refresh = now_ns();
    const uint64_t refresh_interval_ns = 1'000'000'000ULL; // 1s

    bool child_exited = false;

    while (!g_stop) {
        int ret = ring_buffer__poll(rb, 200);
        if (ret == -EINTR)
            continue;
        if (ret < 0) {
            std::cerr << "[memprofd] ring buffer poll error: " << ret << "\n";
            break;
        }

        uint64_t now = now_ns();
        if (now - last_refresh > refresh_interval_ns) {
            map.refresh();
            last_refresh = now;
        }

        if (now - last_export > export_interval_ns) {
            auto pages = aggregator.snapshot();
            exporter.write_snapshot(pages, now);
            last_export = now;
        }

        if (child_pid > 0 && !child_exited) {
            int status = 0;
            pid_t w = ::waitpid(child_pid, &status, WNOHANG);
            if (w == child_pid) {
                child_exited = true;
                g_stop = 1;
            }
        }
    }

    sampler.stop();

    auto final_pages = aggregator.snapshot();
    exporter.write_snapshot(final_pages, now_ns());

    ring_buffer__free(rb);

    if (child_pid > 0 && !child_exited) {
        int status = 0;
        ::waitpid(child_pid, &status, 0);
    }

    return 0;
}
