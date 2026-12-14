#pragma once

// SUSFS control configuration model (C++ port of the FinaSU Rust susfs model).
// Keeps the on-disk JSON schema wire-compatible with the FinaSU manager:
// schema / automatic / settings / rules / lkm.

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ksud::susfs {

constexpr uint32_t MAX_CONFIG = 128 * 1024;

struct Uname {
    std::string release;
    std::string version;

    bool is_default() const { return release == "default" && version == "default"; }
};

struct Settings {
    std::optional<bool> hide_mounts;
    std::optional<bool> logging;
    std::optional<bool> avc_spoof;
    std::optional<Uname> uname;
    std::optional<std::string> cmdline;
    std::optional<std::vector<std::string>> priority_uid_filter;
};

struct Lkm {
    std::vector<std::string> hidden_modules;
    std::vector<std::string> mount_prefixes;
};

struct StaticKstat {
    std::optional<uint64_t> ino;
    std::optional<uint64_t> dev;
    std::optional<uint32_t> nlink;
    std::optional<int64_t> size;
    std::optional<int64_t> atime_sec;
    std::optional<uint32_t> atime_nsec;
    std::optional<int64_t> mtime_sec;
    std::optional<uint32_t> mtime_nsec;
    std::optional<int64_t> ctime_sec;
    std::optional<uint32_t> ctime_nsec;
    std::optional<int64_t> blocks;
    std::optional<int64_t> blksize;

    // Bit flags mirroring the FinaSU StaticKstat::flags().
    int32_t flags() const;
    // Returns an empty message on success, otherwise a human-readable error.
    std::string validate() const;
};

enum class RuleType {
    Path,
    Map,
    Redirect,
    Kstat,
    StaticKstat,
};

struct Rule {
    RuleType type = RuleType::Path;
    std::string path;
    // Path: looping
    bool looping = false;
    // Redirect
    std::string destination;
    uint32_t uid_scheme = 0;
    // Kstat
    bool full_clone = false;
    // StaticKstat
    StaticKstat static_kstat;
};

struct Config {
    uint32_t schema = 1;
    bool automatic = false;
    Settings settings;
    std::vector<Rule> rules;
    Lkm lkm;
};

}  // namespace ksud::susfs
