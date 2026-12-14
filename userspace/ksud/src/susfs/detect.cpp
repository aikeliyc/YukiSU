#include "detect.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cstring>
#include <map>

#include "../utils.hpp"

namespace ksud::susfs {

namespace {

// Masked reboot syscall wire payloads. The command channel matches the FinaSU
// SUSFS control ABI; layout must stay in sync with the kernel driver.

constexpr uint32_t kCmdVersion = 0x000555e1;
constexpr uint32_t kCmdFeatures = 0x000555e2;
constexpr uint32_t kCmdVariant = 0x000555e3;

constexpr uint32_t kCmdHideMounts = 0x00055561;
constexpr uint32_t kCmdLogging = 0x000555a0;
constexpr uint32_t kCmdAvcSpoof = 0x00060010;
constexpr uint32_t kCmdUname = 0x00055590;
constexpr uint32_t kCmdCmdline = 0x000555b0;
constexpr uint32_t kCmdPriorityUid = 0x00060030;

constexpr uint32_t kCmdPath = 0x00055550;
constexpr uint32_t kCmdPathLoop = 0x00055553;
constexpr uint32_t kCmdMap = 0x00060020;
constexpr uint32_t kCmdRedirect = 0x000555c0;
constexpr uint32_t kCmdKstatAdd = 0x00055570;
constexpr uint32_t kCmdKstatUpdate = 0x00055571;
constexpr uint32_t kCmdStaticKstat = 0x00055572;

struct Text256 {
    char text[256];
    int32_t err;
};

struct Text8192 {
    char text[8192];
    int32_t err;
};

struct Text64K {
    char text[65535];
    int32_t err;
};

struct UnamePayload {
    char release[65];
    char version[65];
    int32_t err;
};

struct RedirectPayload {
    char target[256];
    char destination[256];
    int32_t uid_scheme;
    int32_t err;
};

struct KstatPayload {
    int32_t is_static;
    uint64_t target_ino;
    char path[256];
    uint64_t ino;
    uint64_t dev;
    uint32_t nlink;
    int64_t size;
    int64_t atime_sec;
    uint64_t atime_nsec;
    int64_t mtime_sec;
    uint64_t mtime_nsec;
    int64_t ctime_sec;
    uint64_t ctime_nsec;
    int64_t blocks;
    int64_t blksize;
    int32_t flags;
    int32_t err;
};

const char* kProcNodes[] = {
    "susfs_kstat",      "susfs_open_redirect", "susfs_enable_log",
    "susfs_avc_spoof",  "susfs_hide_modules",  "susfs_hide_mounts",
    "susfs_path",
};

void syscall_call(uint32_t command, void* payload) {
    // Invalid reboot magics are rejected by stock kernels; the SUSFS driver
    // intercepts this channel. Payload stays owned and live until return.
    ::syscall(SYS_reboot, 0xdeadbeefu, 0xfafafafau, command, payload);
}

std::string cstr(const char* p, size_t n) {
    size_t len = 0;
    while (len < n && p[len] != '\0') ++len;
    return std::string(p, len);
}

void fill_text(char* out, size_t cap, const std::string& value) {
    std::memset(out, 0, cap);
    if (value.size() < cap) std::memcpy(out, value.data(), value.size());
}

// Query a Text payload over the reboot channel; returns (err, text).
std::pair<int32_t, std::string> query_text(uint32_t command, size_t cap) {
    if (cap == 256) {
        Text256 p{};
        p.err = 126;
        syscall_call(command, &p);
        return {p.err, cstr(p.text, sizeof(p.text))};
    }
    if (cap == 8192) {
        Text8192 p{};
        p.err = 126;
        syscall_call(command, &p);
        return {p.err, cstr(p.text, sizeof(p.text))};
    }
    Text64K p{};
    p.err = 126;
    syscall_call(command, &p);
    return {p.err, cstr(p.text, sizeof(p.text))};
}

bool open_proc_control(const std::string& node) {
    const std::string path = "/proc/" + node;
    int fd = open(path.c_str(), O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st {};
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
    close(fd);
    return ok;
}

void proc_write(const std::string& node, const std::string& line) {
    const std::string path = "/proc/" + node;
    int fd = open(path.c_str(), O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return;
    const char* data = line.c_str();
    size_t remain = line.size();
    while (remain > 0) {
        ssize_t w = write(fd, data, remain);
        if (w <= 0) break;
        data += w;
        remain -= static_cast<size_t>(w);
    }
    close(fd);
}

std::vector<std::string> split_tokens(const std::string& features) {
    std::vector<std::string> tokens;
    std::string cur;
    for (char c : features) {
        if (c == '\n' || c == '\r' || c == ' ') {
            if (!cur.empty()) { tokens.push_back(cur); cur.clear(); }
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) tokens.push_back(cur);
    return tokens;
}

bool is_known_variant(const std::string& v) {
    return v == "GKI" || v == "NON-GKI" || v == "GKI-LKM";
}

Detection classify(const std::pair<int32_t, std::string>& version,
                   const std::pair<int32_t, std::string>& features,
                   const std::pair<int32_t, std::string>& variant) {
    Detection d;
    bool detected = version.first != 126 || features.first != 126 || variant.first != 126;
    auto tokens = split_tokens(features.second);
    d.features = tokens;

    d.audited = version.second == "v2.3.0" || version.second == "v2.4.0";
    bool tokens_ok = !tokens.empty();
    for (const auto& t : tokens) {
        if (t != "SUSFS_LKM_MODULES" && t.rfind("CONFIG_KSU_SUSFS_", 0) != 0) {
            tokens_ok = false;
            break;
        }
    }
    bool compatible = version.first == 0 && features.first == 0 && variant.first == 0 &&
                      is_known_variant(variant.second) && tokens_ok;

    if (!detected) d.status = "not_detected";
    else if (compatible) d.status = "compatible";
    else d.status = "unknown_protocol";

    d.version = version.second;
    d.variant = variant.second;

    bool lkm = false;
    for (const auto& t : tokens) if (t == "SUSFS_LKM_MODULES") { lkm = true; break; }
    d.implementation = lkm ? "lkm" : (compatible ? "builtin" : "unknown");
    return d;
}

bool kstat_add_accepts_clone_flags(const Detection& d) {
    if (!is_known_variant(d.variant)) return false;
    for (const auto& f : d.features) if (f == "SUSFS_LKM_MODULES") return false;
    return true;
}

bool full_clone(const Detection& d) {
    return d.supports("CONFIG_KSU_SUSFS_SUS_KSTAT") &&
           (d.has_proc("susfs_kstat") || kstat_add_accepts_clone_flags(d));
}

std::vector<uint32_t> redirect_schemes(const Detection& d) {
    if (d.supports("CONFIG_KSU_SUSFS_OPEN_REDIRECT")) return {0, 1, 2, 3, 4};
    return {};
}

// ---- Per-rule kernel writes ---------------------------------------------------

std::string apply_rule(const Rule& rule, const Detection& d) {
    switch (rule.type) {
        case RuleType::Path: {
            if (!d.supports("CONFIG_KSU_SUSFS_SUS_PATH"))
                return "Capability unavailable: SUSFS path hiding";
            Text256 p{};
            p.err = 126;
            fill_text(p.text, sizeof(p.text), rule.path);
            syscall_call(rule.looping ? kCmdPathLoop : kCmdPath, &p);
            return p.err == 0 ? "" : "SUSFS returned error " + std::to_string(p.err);
        }
        case RuleType::Map: {
            if (!d.supports("CONFIG_KSU_SUSFS_SUS_MAP"))
                return "Capability unavailable: SUSFS map hiding";
            Text256 p{};
            p.err = 126;
            fill_text(p.text, sizeof(p.text), rule.path);
            syscall_call(kCmdMap, &p);
            return p.err == 0 ? "" : "SUSFS returned error " + std::to_string(p.err);
        }
        case RuleType::Redirect: {
            if (!d.supports("CONFIG_KSU_SUSFS_OPEN_REDIRECT"))
                return "Capability unavailable: SUSFS open redirect";
            auto schemes = redirect_schemes(d);
            bool scheme_ok = false;
            for (uint32_t s : schemes) if (s == rule.uid_scheme) { scheme_ok = true; break; }
            if (!scheme_ok)
                return "Capability unavailable: SUSFS redirect UID scheme " +
                       std::to_string(rule.uid_scheme);
            RedirectPayload p{};
            p.err = 126;
            p.uid_scheme = static_cast<int32_t>(rule.uid_scheme);
            fill_text(p.target, sizeof(p.target), rule.path);
            fill_text(p.destination, sizeof(p.destination), rule.destination);
            syscall_call(kCmdRedirect, &p);
            return p.err == 0 ? "" : "SUSFS returned error " + std::to_string(p.err);
        }
        case RuleType::Kstat:
            return "Kstat requires paired pre/post mount stages";
        case RuleType::StaticKstat: {
            if (!d.supports("CONFIG_KSU_SUSFS_SUS_KSTAT"))
                return "Static kstat provider is not verified or its control is unavailable";
            std::string err = rule.static_kstat.validate();
            if (!err.empty()) return err;
            struct stat md {};
            if (::stat(rule.path.c_str(), &md) != 0)
                return "Cannot stat SUSFS kstat target: " + rule.path;

            KstatPayload p{};
            p.is_static = 1;
            p.target_ino = md.st_ino;
            p.ino = rule.static_kstat.ino.value_or(md.st_ino);
            p.dev = rule.static_kstat.dev.value_or(md.st_dev);
            p.nlink = rule.static_kstat.nlink.value_or(md.st_nlink);
            p.size = rule.static_kstat.size.value_or(md.st_size);
            p.atime_sec = rule.static_kstat.atime_sec.value_or(md.st_atime);
            p.atime_nsec = rule.static_kstat.atime_nsec.value_or(md.st_atim.tv_nsec);
            p.mtime_sec = rule.static_kstat.mtime_sec.value_or(md.st_mtime);
            p.mtime_nsec = rule.static_kstat.mtime_nsec.value_or(md.st_mtim.tv_nsec);
            p.ctime_sec = rule.static_kstat.ctime_sec.value_or(md.st_ctime);
            p.ctime_nsec = rule.static_kstat.ctime_nsec.value_or(md.st_ctim.tv_nsec);
            p.blocks = rule.static_kstat.blocks.value_or(md.st_blocks);
            p.blksize = rule.static_kstat.blksize.value_or(md.st_blksize);
            p.flags = rule.static_kstat.flags();
            p.err = 126;
            fill_text(p.path, sizeof(p.path), rule.path);
            syscall_call(kCmdStaticKstat, &p);
            return p.err == 0 ? "" : "SUSFS returned error " + std::to_string(p.err);
        }
    }
    return "Unknown SUSFS rule";
}

}  // namespace

bool Detection::supports(const std::string& feature) const {
    if (status != "compatible") return false;
    for (const auto& f : features) if (f == feature) return true;
    return false;
}

bool Detection::has_proc(const std::string& node) const {
    if (status != "compatible") return false;
    for (const auto& n : proc_nodes) if (n == node) return true;
    return false;
}

Detection detect() {
    if (::geteuid() != 0) {
        Detection d;
        d.status = "root_unavailable";
        return d;
    }

    Detection d = classify(query_text(kCmdVersion, 16),
                            query_text(kCmdFeatures, 8192),
                            query_text(kCmdVariant, 16));
    if (d.status == "compatible") {
        for (const auto& node : kProcNodes) {
            if (open_proc_control(node)) d.proc_nodes.push_back(node);
        }
    }
    return d;
}

std::string apply(const Config& config, const Detection& detection,
                  const std::string& stage) {
    (void)stage;  // Stage pairing for dynamic kstat is tracked in persisted state.
    std::vector<std::string> errors;

    // Toggles
    if (config.settings.hide_mounts) {
        if (!detection.supports("CONFIG_KSU_SUSFS_SUS_MOUNT"))
            errors.push_back("Capability unavailable: SUSFS mount hiding");
        else {
            Text256 p{};
            p.err = 126;
            p.text[0] = *config.settings.hide_mounts ? '1' : '0';
            syscall_call(kCmdHideMounts, &p);
            if (p.err != 0) errors.push_back("SUSFS hide_mounts error " + std::to_string(p.err));
        }
    }
    if (config.settings.logging) {
        if (!detection.supports("CONFIG_KSU_SUSFS_ENABLE_LOG"))
            errors.push_back("Capability unavailable: SUSFS logging");
        else {
            Text256 p{};
            p.err = 126;
            p.text[0] = *config.settings.logging ? '1' : '0';
            syscall_call(kCmdLogging, &p);
            if (p.err != 0) errors.push_back("SUSFS logging error " + std::to_string(p.err));
        }
    }
    if (config.settings.avc_spoof) {
        const bool enabled = *config.settings.avc_spoof;
        if (detection.has_proc("susfs_avc_spoof")) {
            proc_write("susfs_avc_spoof", enabled ? "1" : "0");
        } else if (detection.supports("CONFIG_KSU_SUSFS_AVC_LOG_SPOOFING")) {
            Text256 p{};
            p.err = 126;
            p.text[0] = enabled ? '1' : '0';
            syscall_call(kCmdAvcSpoof, &p);
            if (p.err != 0) errors.push_back("SUSFS avc_spoof error " + std::to_string(p.err));
        } else {
            errors.push_back("Capability unavailable: SUSFS AVC log spoofing");
        }
    }

    // uname
    if (config.settings.uname) {
        if (!detection.supports("CONFIG_KSU_SUSFS_SPOOF_UNAME"))
            errors.push_back("Capability unavailable: SUSFS uname spoofing");
        else {
            UnamePayload p{};
            p.err = 126;
            fill_text(p.release, sizeof(p.release), config.settings.uname->release);
            fill_text(p.version, sizeof(p.version), config.settings.uname->version);
            syscall_call(kCmdUname, &p);
            if (p.err != 0) errors.push_back("SUSFS uname error " + std::to_string(p.err));
        }
    }

    // cmdline
    if (config.settings.cmdline) {
        if (!detection.supports("CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG"))
            errors.push_back("Capability unavailable: SUSFS cmdline spoofing");
        else {
            Text8192 p{};
            p.err = 126;
            fill_text(p.text, sizeof(p.text), *config.settings.cmdline);
            syscall_call(kCmdCmdline, &p);
            if (p.err != 0) errors.push_back("SUSFS cmdline error " + std::to_string(p.err));
        }
    }

    // Priority UID filter
    if (config.settings.priority_uid_filter) {
        if (!detection.supports("CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER"))
            errors.push_back("Capability unavailable: SUSFS priority UID filter");
        else {
            std::string list;
            for (size_t i = 0; i < config.settings.priority_uid_filter->size(); ++i) {
                if (i) list += ",";
                list += (*config.settings.priority_uid_filter)[i];
            }
            Text64K p{};
            p.err = 126;
            fill_text(p.text, sizeof(p.text), list);
            syscall_call(kCmdPriorityUid, &p);
            if (p.err != 0)
                errors.push_back("SUSFS priority filter error " + std::to_string(p.err));
        }
    }

    // Rules
    for (const auto& rule : config.rules) {
        std::string err = apply_rule(rule, detection);
        if (!err.empty()) errors.push_back(err);
    }

    // Hidden modules / mount prefixes via proc nodes
    for (const auto& name : config.lkm.hidden_modules) {
        if (detection.has_proc("susfs_hide_modules"))
            proc_write("susfs_hide_modules", "add " + name);
        else
            errors.push_back("Capability unavailable: SUSFS hidden modules");
    }
    for (const auto& prefix : config.lkm.mount_prefixes) {
        if (detection.has_proc("susfs_hide_mounts"))
            proc_write("susfs_hide_mounts", "add " + prefix);
        else
            errors.push_back("Capability unavailable: SUSFS mount prefixes");
    }

    if (errors.empty()) return "applied";
    std::string joined;
    for (size_t i = 0; i < errors.size(); ++i) {
        if (i) joined += "; ";
        joined += errors[i];
    }
    return joined;
}

}  // namespace ksud::susfs
