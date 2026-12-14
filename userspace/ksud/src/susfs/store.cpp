#include "store.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstring>

#include "core/json.hpp"
#include "../utils.hpp"

namespace ksud::susfs {

const char* kSusfsDir = "/data/adb/ksu/finasu-susfs";
const char* kSusfsConfig = "/data/adb/ksu/finasu-susfs/config.json";
const char* kSusfsConfigV1Backup = "/data/adb/ksu/finasu-susfs/config.v1.backup.json";
const char* kSusfsState = "/data/adb/ksu/finasu-susfs/state.json";
const char* kSusfsOwnership = "/data/adb/ksu/finasu-susfs/ownership.json";
const char* kSusfsSwitchBackupDir = "/data/adb/ksu/finasu-susfs/config.switch.backups";
const char* kSusfsSourceBackupDir = "/data/adb/ksu/finasu-susfs/config.source.backups";
const char* kSusfsLegacyDir = "/data/adb/ksu/folksu-susfs";

namespace {

json::Value get_obj(const json::Value& v, const std::string& key) {
    return v.type == json::Type::Object ? v.at(key) : json::Value{};
}

std::string opt_string(const json::Value& v) {
    return v.type == json::Type::String ? v.s : std::string{};
}

bool opt_bool(const json::Value& v) { return v.type == json::Type::Bool && v.b; }

// ---- Deserialization helpers ------------------------------------------------

Uname parse_uname(const json::Value& v) {
    Uname u;
    if (v.type != json::Type::Object) return u;
    u.release = opt_string(v.at("release"));
    u.version = opt_string(v.at("version"));
    return u;
}

std::vector<std::string> parse_string_list(const json::Value& v) {
    std::vector<std::string> out;
    if (v.type != json::Type::Array) return out;
    for (const auto& item : v.a) out.push_back(opt_string(item));
    return out;
}

StaticKstat parse_static_kstat(const json::Value& v) {
    StaticKstat s;
    if (v.type != json::Type::Object) return s;
    auto u64 = [&](const char* key, std::optional<uint64_t>& out) {
        const auto& x = v.at(key);
        if (x.type == json::Type::Number) out = static_cast<uint64_t>(x.n);
    };
    auto i64 = [&](const char* key, std::optional<int64_t>& out) {
        const auto& x = v.at(key);
        if (x.type == json::Type::Number) out = static_cast<int64_t>(x.n);
    };
    auto u32 = [&](const char* key, std::optional<uint32_t>& out) {
        const auto& x = v.at(key);
        if (x.type == json::Type::Number) out = static_cast<uint32_t>(x.n);
    };
    u64("ino", s.ino);
    u64("dev", s.dev);
    u32("nlink", s.nlink);
    i64("size", s.size);
    i64("atime_sec", s.atime_sec);
    u32("atime_nsec", s.atime_nsec);
    i64("mtime_sec", s.mtime_sec);
    u32("mtime_nsec", s.mtime_nsec);
    i64("ctime_sec", s.ctime_sec);
    u32("ctime_nsec", s.ctime_nsec);
    i64("blocks", s.blocks);
    i64("blksize", s.blksize);
    return s;
}

Rule parse_rule(const json::Value& v) {
    Rule r;
    if (v.type != json::Type::Object) return r;
    const std::string kind = opt_string(v.at("type"));
    r.path = opt_string(v.at("path"));
    if (kind == "map") {
        r.type = RuleType::Map;
    } else if (kind == "redirect") {
        r.type = RuleType::Redirect;
        r.destination = opt_string(v.at("destination"));
        const auto& scheme = v.at("uid_scheme");
        if (scheme.type == json::Type::Number) r.uid_scheme = static_cast<uint32_t>(scheme.n);
    } else if (kind == "kstat") {
        r.type = RuleType::Kstat;
        const auto& fc = v.at("full_clone");
        if (fc.type == json::Type::Bool) r.full_clone = fc.b;
    } else if (kind == "static_kstat") {
        r.type = RuleType::StaticKstat;
        r.static_kstat = parse_static_kstat(v.at("fields"));
    } else {
        r.type = RuleType::Path;
        const auto& loop = v.at("looping");
        if (loop.type == json::Type::Bool) r.looping = loop.b;
    }
    return r;
}

Config parse_config(const json::Value& root) {
    Config c;
    if (root.type != json::Type::Object) return c;
    const auto& schema = root.at("schema");
    if (schema.type == json::Type::Number) c.schema = static_cast<uint32_t>(schema.n);
    c.automatic = opt_bool(root.at("automatic"));

    const auto& settings = root.at("settings");
    if (settings.type == json::Type::Object) {
        const auto& hm = settings.at("hide_mounts");
        if (hm.type == json::Type::Bool) c.settings.hide_mounts = hm.b;
        const auto& lg = settings.at("logging");
        if (lg.type == json::Type::Bool) c.settings.logging = lg.b;
        const auto& av = settings.at("avc_spoof");
        if (av.type == json::Type::Bool) c.settings.avc_spoof = av.b;
        const auto& un = settings.at("uname");
        if (un.type == json::Type::Object) c.settings.uname = parse_uname(un);
        const auto& cmd = settings.at("cmdline");
        if (cmd.type == json::Type::String) c.settings.cmdline = cmd.s;
        const auto& pri = settings.at("priority_uid_filter");
        if (pri.type == json::Type::Array) c.settings.priority_uid_filter = parse_string_list(pri);
    }

    const auto& rules = root.at("rules");
    if (rules.type == json::Type::Array) {
        for (const auto& item : rules.a) c.rules.push_back(parse_rule(item));
    }

    const auto& lkm = root.at("lkm");
    if (lkm.type == json::Type::Object) {
        c.lkm.hidden_modules = parse_string_list(lkm.at("hidden_modules"));
        c.lkm.mount_prefixes = parse_string_list(lkm.at("mount_prefixes"));
    }
    return c;
}

// ---- Serialization helpers --------------------------------------------------

json::Value string_list(const std::vector<std::string>& items) {
    json::Array arr;
    for (const auto& s : items) arr.emplace_back(s);
    return json::Value(arr);
}

json::Value uname_json(const Uname& u) {
    json::Value o = json::Value::object();
    o["release"] = u.release;
    o["version"] = u.version;
    return o;
}

json::Value static_kstat_json(const StaticKstat& s) {
    json::Value o = json::Value::object();
    if (s.ino) o["ino"] = static_cast<double>(*s.ino);
    if (s.dev) o["dev"] = static_cast<double>(*s.dev);
    if (s.nlink) o["nlink"] = static_cast<double>(*s.nlink);
    if (s.size) o["size"] = static_cast<double>(*s.size);
    if (s.atime_sec) o["atime_sec"] = static_cast<double>(*s.atime_sec);
    if (s.atime_nsec) o["atime_nsec"] = static_cast<double>(*s.atime_nsec);
    if (s.mtime_sec) o["mtime_sec"] = static_cast<double>(*s.mtime_sec);
    if (s.mtime_nsec) o["mtime_nsec"] = static_cast<double>(*s.mtime_nsec);
    if (s.ctime_sec) o["ctime_sec"] = static_cast<double>(*s.ctime_sec);
    if (s.ctime_nsec) o["ctime_nsec"] = static_cast<double>(*s.ctime_nsec);
    if (s.blocks) o["blocks"] = static_cast<double>(*s.blocks);
    if (s.blksize) o["blksize"] = static_cast<double>(*s.blksize);
    return o;
}

json::Value rule_json(const Rule& r) {
    json::Value o = json::Value::object();
    switch (r.type) {
        case RuleType::Path:
            o["type"] = "path";
            o["path"] = r.path;
            o["looping"] = r.looping;
            break;
        case RuleType::Map:
            o["type"] = "map";
            o["path"] = r.path;
            break;
        case RuleType::Redirect:
            o["type"] = "redirect";
            o["path"] = r.path;
            o["destination"] = r.destination;
            o["uid_scheme"] = static_cast<double>(r.uid_scheme);
            break;
        case RuleType::Kstat:
            o["type"] = "kstat";
            o["path"] = r.path;
            o["full_clone"] = r.full_clone;
            break;
        case RuleType::StaticKstat:
            o["type"] = "static_kstat";
            o["path"] = r.path;
            o["fields"] = static_kstat_json(r.static_kstat);
            break;
    }
    return o;
}

json::Value config_json(const Config& c) {
    json::Value root = json::Value::object();
    root["schema"] = static_cast<double>(c.schema);
    root["automatic"] = c.automatic;

    json::Value settings = json::Value::object();
    if (c.settings.hide_mounts) settings["hide_mounts"] = *c.settings.hide_mounts;
    if (c.settings.logging) settings["logging"] = *c.settings.logging;
    if (c.settings.avc_spoof) settings["avc_spoof"] = *c.settings.avc_spoof;
    if (c.settings.uname) settings["uname"] = uname_json(*c.settings.uname);
    if (c.settings.cmdline) settings["cmdline"] = *c.settings.cmdline;
    if (c.settings.priority_uid_filter)
        settings["priority_uid_filter"] = string_list(*c.settings.priority_uid_filter);
    root["settings"] = settings;

    json::Array rules;
    for (const auto& r : c.rules) rules.push_back(rule_json(r));
    root["rules"] = json::Value(rules);

    json::Value lkm = json::Value::object();
    lkm["hidden_modules"] = string_list(c.lkm.hidden_modules);
    lkm["mount_prefixes"] = string_list(c.lkm.mount_prefixes);
    root["lkm"] = lkm;
    return root;
}

bool read_json_file(const std::string& path, json::Value& out) {
    auto content = read_file(path);
    if (!content) return false;
    out = json::parse(*content);
    return out.type != json::Type::Null;
}

}  // namespace

// ---- Ownership ---------------------------------------------------------------

bool ManagementSwitch::may_confirm(const std::string& boot_id) const {
    return !boot_id.empty() && !requested_boot_id.empty() &&
           requested_boot_id != boot_id;
}

std::string Ownership::require_builtin() const {
    if (mode != ManagementMode::Builtin || pending.has_value())
        return "SUSFS management is external or switching";
    return {};
}

std::string Ownership::begin(ManagementMode target, const std::string& boot_id) {
    if (pending.has_value() || mode == target)
        return "SUSFS ownership switch is already pending or active";
    if (boot_id.empty()) return "Boot ID is unavailable";
    pending = ManagementSwitch{target, boot_id};
    return {};
}

std::string Ownership::confirm(const std::string& boot_id) {
    if (!pending.has_value()) return "No pending ownership switch";
    if (!pending->may_confirm(boot_id)) return "A normal reboot is required before confirmation";
    mode = pending->target;
    pending.reset();
    return {};
}

std::string Ownership::cancel() {
    if (!pending.has_value()) return "No pending ownership switch";
    pending.reset();
    return {};
}

// ---- Configuration ------------------------------------------------------------

std::optional<Config> read_config() {
    json::Value root;
    if (!read_json_file(kSusfsConfig, root)) return std::nullopt;
    return parse_config(root);
}

bool config_exists() {
    struct stat st {};
    return stat(kSusfsConfig, &st) == 0 && S_ISREG(st.st_mode);
}

bool write_config(const Config& config) {
    ensure_dir_exists(kSusfsDir);
    return write_file_atomic(kSusfsConfig, json::dump(config_json(config)));
}

Ownership read_ownership() {
    Ownership own;
    json::Value root;
    if (!read_json_file(kSusfsOwnership, root)) return own;
    const std::string mode = opt_string(root.at("mode"));
    own.mode = (mode == "external") ? ManagementMode::External : ManagementMode::Builtin;
    const auto& pend = root.at("pending");
    if (pend.type == json::Type::Object) {
        ManagementSwitch sw;
        const std::string target = opt_string(pend.at("target"));
        sw.target = (target == "external") ? ManagementMode::External : ManagementMode::Builtin;
        sw.requested_boot_id = opt_string(pend.at("requested_boot_id"));
        own.pending = sw;
    }
    return own;
}

bool write_ownership(const Ownership& ownership) {
    ensure_dir_exists(kSusfsDir);
    json::Value root = json::Value::object();
    root["mode"] = (ownership.mode == ManagementMode::External) ? "external" : "builtin";
    if (ownership.pending) {
        json::Value p = json::Value::object();
        p["target"] = (ownership.pending->target == ManagementMode::External) ? "external" : "builtin";
        p["requested_boot_id"] = ownership.pending->requested_boot_id;
        root["pending"] = p;
    } else {
        root["pending"] = json::Value{};
    }
    return write_file_atomic(kSusfsOwnership, json::dump(root));
}

// ---- State --------------------------------------------------------------------

State read_state() {
    State state;
    json::Value root;
    if (!read_json_file(kSusfsState, root)) return state;

    auto map_of = [&](const char* key) {
        std::map<std::string, std::string> out;
        const auto& v = root.at(key);
        if (v.type == json::Type::Object) {
            for (const auto& kv : v.o) out[kv.first] = opt_string(kv.second);
        }
        return out;
    };
    state.boot_id = opt_string(root.at("boot_id"));
    state.applied = map_of("applied");
    state.uncertain = map_of("uncertain");
    state.kstat_pending = parse_string_list(root.at("kstat_pending"));
    state.snapshots = map_of("snapshots");
    state.pending_reboot = parse_string_list(root.at("pending_reboot"));
    state.failures = map_of("failures");
    const auto& skipped = root.at("skipped");
    if (skipped.type == json::Type::Object) {
        for (const auto& kv : skipped.o) {
            SkippedControl sc;
            if (kv.second.type == json::Type::Object) {
                sc.value = opt_string(kv.second.at("value"));
                sc.reason = opt_string(kv.second.at("reason"));
            }
            state.skipped[kv.first] = sc;
        }
    }
    return state;
}

bool write_state(const State& state) {
    ensure_dir_exists(kSusfsDir);
    json::Value root = json::Value::object();
    root["boot_id"] = state.boot_id;

    auto map_json = [](const std::map<std::string, std::string>& m) {
        json::Value o = json::Value::object();
        for (const auto& kv : m) o[kv.first] = kv.second;
        return o;
    };
    root["applied"] = map_json(state.applied);
    root["uncertain"] = map_json(state.uncertain);
    root["kstat_pending"] = string_list(state.kstat_pending);
    root["snapshots"] = map_json(state.snapshots);
    root["pending_reboot"] = string_list(state.pending_reboot);
    root["failures"] = map_json(state.failures);

    json::Value skipped = json::Value::object();
    for (const auto& kv : state.skipped) {
        json::Value sc = json::Value::object();
        sc["value"] = kv.second.value;
        sc["reason"] = kv.second.reason;
        skipped[kv.first] = sc;
    }
    root["skipped"] = skipped;
    return write_file_atomic(kSusfsState, json::dump(root));
}

// ---- Backups -------------------------------------------------------------------

bool backup_for_switch() {
    ensure_dir_exists(kSusfsSwitchBackupDir);
    auto current = read_file(kSusfsConfig);
    if (!current) return true;
    std::ostringstream name;
    name << kSusfsSwitchBackupDir << "/config." << ::getpid() << ".json";
    return write_file_atomic(name.str(), *current);
}

bool backup_source(const std::string& input) {
    ensure_dir_exists(kSusfsSourceBackupDir);
    std::ostringstream name;
    name << kSusfsSourceBackupDir << "/config.source." << ::getpid() << ".json";
    return write_file_atomic(name.str(), input);
}

bool schema1_backup_available() {
    struct stat st {};
    return stat(kSusfsConfigV1Backup, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0;
}

std::optional<Config> restore_schema1_backup() {
    auto content = read_file(kSusfsConfigV1Backup);
    if (!content) return std::nullopt;
    json::Value root = json::parse(*content);
    if (root.type == json::Type::Null) return std::nullopt;
    return parse_config(root);
}

// ---- Summary --------------------------------------------------------------------

std::map<std::string, std::string> operations(const Config& config) {
    std::map<std::string, std::string> ops;
    if (config.settings.hide_mounts) ops["hide_mounts"] = *config.settings.hide_mounts ? "true" : "false";
    if (config.settings.logging) ops["logging"] = *config.settings.logging ? "true" : "false";
    if (config.settings.avc_spoof) ops["avc_spoof"] = *config.settings.avc_spoof ? "true" : "false";
    if (config.settings.uname) ops["uname"] = json::dump(uname_json(*config.settings.uname));
    if (config.settings.cmdline) ops["cmdline"] = *config.settings.cmdline;
    if (config.settings.priority_uid_filter)
        ops["priority_uid_filter"] = json::dump(string_list(*config.settings.priority_uid_filter));
    for (const auto& r : config.rules) {
        const char* kind = "path";
        switch (r.type) {
            case RuleType::Map: kind = "map"; break;
            case RuleType::Redirect: kind = "redirect"; break;
            case RuleType::Kstat: kind = "kstat"; break;
            case RuleType::StaticKstat: kind = "static_kstat"; break;
            default: break;
        }
        ops[std::string(kind) + ":" + r.path] = json::dump(rule_json(r));
    }
    for (const auto& name : config.lkm.hidden_modules)
        ops["module:" + name] = name;
    for (const auto& p : config.lkm.mount_prefixes)
        ops["prefix:" + p] = p;
    return ops;
}

static const char* summarize(const State& state,
                             const std::map<std::string, std::string>& desired,
                             bool deferred) {
    bool failed = !state.uncertain.empty();
    for (const auto& f : state.failures) {
        if (desired.count(f.first)) { failed = true; break; }
    }
    size_t applied = 0;
    for (const auto& kv : desired) {
        const auto& key = kv.first;
        const auto& value = kv.second;
        if (!state.failures.count(key) && !state.uncertain.count(key) &&
            state.applied.count(key) && state.applied.at(key) == value)
            ++applied;
    }
    if (failed) return applied > 0 ? "partial" : "failed";

    bool pending = !state.kstat_pending.empty();
    for (const auto& k : state.pending_reboot) {
        if (desired.count(k)) { pending = true; break; }
    }
    for (const auto& kv : state.applied) {
        const auto& k = kv.first;
        const auto& v = kv.second;
        bool orphan = (k != "priority_uid_filter" && !desired.count(k));
        bool drifted = k.find(':') != std::string::npos && desired.count(k) && desired.at(k) != v;
        if (orphan || drifted) { pending = true; break; }
    }
    if (pending) return "pending_reboot";
    if (deferred && desired.count("uname")) return "deferred";

    bool all_match = true;
    for (const auto& kv : desired) {
        const auto& key = kv.first;
        const auto& value = kv.second;
        bool match = state.applied.count(key) && state.applied.at(key) == value;
        if (!match && state.skipped.count(key) && state.skipped.at(key).value == value)
            match = true;
        if (!match) { all_match = false; break; }
    }
    if (all_match && !desired.empty()) return applied == 0 ? "skipped" : "applied";
    if (desired.empty()) return "idle";
    return "saved";
}

std::string summary(const Config& config) {
    return summary_with_deferred(config, false);
}

std::string summary_with_deferred(const Config& config, bool deferred) {
    State state = read_state();
    auto desired = operations(config);
    return summarize(state, desired, deferred);
}

// ---- Lock -----------------------------------------------------------------------

bool acquire_lock(ConfigLock& lock) {
    ensure_dir_exists(kSusfsDir);
    const std::string lock_path = std::string(kSusfsDir) + "/.lock";
    int fd = open(lock_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return false;
    }
    lock.fd_ = fd;
    return true;
}

ConfigLock::~ConfigLock() {
    if (fd_ >= 0) {
        flock(fd_, LOCK_UN);
        close(fd_);
        fd_ = -1;
    }
}

}  // namespace ksud::susfs
