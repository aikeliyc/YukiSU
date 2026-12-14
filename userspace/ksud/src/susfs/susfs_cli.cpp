#include "susfs_cli.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <iostream>
#include <map>
#include <sstream>

#include "core/json.hpp"
#include "../utils.hpp"
#include "detect.hpp"
#include "store.hpp"

namespace ksud::susfs {

namespace {

constexpr size_t kMaxConfig = MAX_CONFIG;

std::string read_stdin() {
    std::ostringstream oss;
    std::string line;
    while (std::getline(std::cin, line)) {
        oss << line << '\n';
        if (oss.str().size() > kMaxConfig) break;
    }
    return oss.str().substr(0, kMaxConfig);
}

std::string boot_id() {
    auto id = read_file("/proc/sys/kernel/random/boot_id");
    if (!id) return {};
    size_t e = id->find_last_not_of(" \t\r\n");
    return e == std::string::npos ? std::string() : id->substr(0, e + 1);
}

// Validate an already-parsed configuration. Empty message on success.
std::string validate(const Config& config) {
    if (config.schema != 1 && config.schema != 2) return "Unsupported schema";
    if (config.rules.size() > 128) return "Too many SUSFS rules";
    if (config.lkm.hidden_modules.size() > 16) return "Too many hidden modules";
    if (config.lkm.mount_prefixes.size() > 8) return "Too many mount prefixes";
    if (config.settings.uname) {
        if (config.settings.uname->release.size() >= 65 ||
            config.settings.uname->version.size() >= 65)
            return "Invalid SUSFS uname field";
    }
    if (config.settings.cmdline && config.settings.cmdline->size() >= 8192)
        return "Invalid SUSFS cmdline field";
    return {};
}

// Serialize ownership to the status JSON object.
json::Value ownership_json(const Ownership& own) {
    json::Value o = json::Value::object();
    o["mode"] = (own.mode == ManagementMode::External) ? "external" : "builtin";
    if (own.pending) {
        json::Value p = json::Value::object();
        p["target"] = (own.pending->target == ManagementMode::External) ? "external" : "builtin";
        p["requested_boot_id"] = own.pending->requested_boot_id;
        o["pending"] = p;
    } else {
        o["pending"] = json::Value{};
    }
    return o;
}

json::Value detection_json(const Detection& d) {
    json::Value o = json::Value::object();
    o["status"] = d.status;
    o["version"] = d.version;
    o["variant"] = d.variant;
    o["implementation"] = d.implementation;
    o["audited"] = d.audited;
    json::Array features;
    for (const auto& f : d.features) features.emplace_back(f);
    o["features"] = json::Value(features);
    json::Array nodes;
    for (const auto& n : d.proc_nodes) nodes.emplace_back(n);
    o["proc_nodes"] = json::Value(nodes);
    return o;
}

// Capability summary mirroring the FinaSU status payload.
json::Value capabilities_json(const Detection& d) {
    json::Value o = json::Value::object();
    o["hide_mounts"] = d.supports("CONFIG_KSU_SUSFS_SUS_MOUNT");
    o["logging"] = d.supports("CONFIG_KSU_SUSFS_ENABLE_LOG");
    o["avc_spoof"] = d.has_proc("susfs_avc_spoof");
    o["avc_spoof_unconfirmed"] =
        d.status == "compatible" && !d.has_proc("susfs_avc_spoof");
    o["uname"] = d.supports("CONFIG_KSU_SUSFS_SPOOF_UNAME");
    o["cmdline"] = d.supports("CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG");
    o["path"] = d.supports("CONFIG_KSU_SUSFS_SUS_PATH");
    o["map"] = d.supports("CONFIG_KSU_SUSFS_SUS_MAP");
    o["dynamic_kstat"] = d.supports("CONFIG_KSU_SUSFS_SUS_KSTAT");
    o["static_kstat"] = d.supports("CONFIG_KSU_SUSFS_SUS_KSTAT");
    o["redirect"] = d.supports("CONFIG_KSU_SUSFS_OPEN_REDIRECT");
    o["priority_uid_filter"] = d.supports("CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER");
    o["hidden_modules"] = d.has_proc("susfs_hide_modules");
    o["mount_prefixes"] = d.has_proc("susfs_hide_mounts");
    return o;
}

int cmd_status() {
    Detection detection = detect();
    Ownership ownership = read_ownership();
    std::string management = "failed";
    bool configured = config_exists();
    bool schema1_backup = schema1_backup_available();
    json::Value receipt = json::Value::object();

    auto saved = read_config();
    if (saved) {
        std::string err = validate(*saved);
        if (err.empty()) management = summary(*saved);
        receipt["summary"] = management;
    }

    json::Value root = json::Value::object();
    root["detection"] = detection_json(detection);
    root["automatic"] = saved ? saved->automatic : false;
    root["ownership"] = ownership_json(ownership);
    root["switch_ready"] =
        ownership.pending.has_value() && ownership.pending->may_confirm(boot_id());
    root["capabilities"] = capabilities_json(detection);
    root["static_kstat_supported"] = detection.supports("CONFIG_KSU_SUSFS_SUS_KSTAT");
    root["management"] = management;
    root["config_error"] = json::Value{};
    root["configured"] = configured;
    root["receipt"] = receipt;
    root["schema1_backup_available"] = schema1_backup;
    root["uname_applied"] = false;
    root["uname_scheduled"] = false;
    root["uname_uncertain"] = false;
    std::cout << json::dump(root) << '\n';
    return 0;
}

int cmd_export() {
    auto saved = read_config();
    if (!saved) {
        std::cerr << "No saved SUSFS configuration\n";
        return 1;
    }
    std::string err = validate(*saved);
    if (!err.empty()) {
        std::cerr << err << '\n';
        return 1;
    }
    // Reuse the store serializer through a temporary round-trip is avoided;
    // emit the config object directly.
    json::Value root = json::Value::object();
    root["schema"] = static_cast<double>(saved->schema);
    root["automatic"] = saved->automatic;

    json::Value settings = json::Value::object();
    if (saved->settings.hide_mounts) settings["hide_mounts"] = *saved->settings.hide_mounts;
    if (saved->settings.logging) settings["logging"] = *saved->settings.logging;
    if (saved->settings.avc_spoof) settings["avc_spoof"] = *saved->settings.avc_spoof;
    if (saved->settings.uname) {
        json::Value u = json::Value::object();
        u["release"] = saved->settings.uname->release;
        u["version"] = saved->settings.uname->version;
        settings["uname"] = u;
    }
    if (saved->settings.cmdline) settings["cmdline"] = *saved->settings.cmdline;
    if (saved->settings.priority_uid_filter) {
        json::Array arr;
        for (const auto& s : *saved->settings.priority_uid_filter) arr.emplace_back(s);
        settings["priority_uid_filter"] = json::Value(arr);
    }
    root["settings"] = settings;

    json::Array rules;
    for (const auto& r : saved->rules) {
        json::Value o = json::Value::object();
        switch (r.type) {
            case RuleType::Path:
                o["type"] = "path"; o["path"] = r.path; o["looping"] = r.looping; break;
            case RuleType::Map:
                o["type"] = "map"; o["path"] = r.path; break;
            case RuleType::Redirect:
                o["type"] = "redirect"; o["path"] = r.path;
                o["destination"] = r.destination;
                o["uid_scheme"] = static_cast<double>(r.uid_scheme); break;
            case RuleType::Kstat:
                o["type"] = "kstat"; o["path"] = r.path; o["full_clone"] = r.full_clone; break;
            case RuleType::StaticKstat:
                o["type"] = "static_kstat"; o["path"] = r.path; break;
        }
        rules.push_back(o);
    }
    root["rules"] = json::Value(rules);

    json::Value lkm = json::Value::object();
    json::Array hm;
    for (const auto& s : saved->lkm.hidden_modules) hm.emplace_back(s);
    json::Array mp;
    for (const auto& s : saved->lkm.mount_prefixes) mp.emplace_back(s);
    lkm["hidden_modules"] = json::Value(hm);
    lkm["mount_prefixes"] = json::Value(mp);
    root["lkm"] = lkm;

    std::cout << json::dump(root, 2) << '\n';
    return 0;
}

// Parse + validate stdin. On failure prints the error and returns nullopt.
std::optional<Config> parse_stdin(bool* migrated) {
    std::string input = read_stdin();
    if (input.size() > kMaxConfig) {
        std::cerr << "SUSFS config is too large\n";
        return std::nullopt;
    }
    json::Value root = json::parse(input);
    if (root.type == json::Type::Null) {
        std::cerr << "Invalid SUSFS configuration JSON\n";
        return std::nullopt;
    }
    Config config;
    // Parse from the JSON value directly into the configuration model.
    if (root.type == json::Type::Object) {
        const auto& schema = root.at("schema");
        if (schema.type == json::Type::Number) config.schema = static_cast<uint32_t>(schema.n);
        config.automatic = root.at("automatic").type == json::Type::Bool &&
                           root.at("automatic").b;
        const auto& s = root.at("settings");
        if (s.type == json::Type::Object) {
            const auto& hm = s.at("hide_mounts");
            if (hm.type == json::Type::Bool) config.settings.hide_mounts = hm.b;
            const auto& lg = s.at("logging");
            if (lg.type == json::Type::Bool) config.settings.logging = lg.b;
            const auto& av = s.at("avc_spoof");
            if (av.type == json::Type::Bool) config.settings.avc_spoof = av.b;
            const auto& un = s.at("uname");
            if (un.type == json::Type::Object) {
                Uname u;
                u.release = un.at("release").type == json::Type::String ? un.at("release").s : "";
                u.version = un.at("version").type == json::Type::String ? un.at("version").s : "";
                config.settings.uname = u;
            }
            const auto& cmd = s.at("cmdline");
            if (cmd.type == json::Type::String) config.settings.cmdline = cmd.s;
            const auto& pri = s.at("priority_uid_filter");
            if (pri.type == json::Type::Array) {
                std::vector<std::string> list;
                for (const auto& item : pri.a)
                    if (item.type == json::Type::String) list.push_back(item.s);
                config.settings.priority_uid_filter = list;
            }
        }
        const auto& rules = root.at("rules");
        if (rules.type == json::Type::Array) {
            for (const auto& item : rules.a) {
                Rule r;
                const std::string kind =
                    item.at("type").type == json::Type::String ? item.at("type").s : "path";
                r.path = item.at("path").type == json::Type::String ? item.at("path").s : "";
                if (kind == "map") r.type = RuleType::Map;
                else if (kind == "redirect") {
                    r.type = RuleType::Redirect;
                    r.destination = item.at("destination").type == json::Type::String
                                        ? item.at("destination").s : "";
                    const auto& sch = item.at("uid_scheme");
                    if (sch.type == json::Type::Number)
                        r.uid_scheme = static_cast<uint32_t>(sch.n);
                } else if (kind == "kstat") {
                    r.type = RuleType::Kstat;
                    r.full_clone = item.at("full_clone").type == json::Type::Bool &&
                                   item.at("full_clone").b;
                } else if (kind == "static_kstat") {
                    r.type = RuleType::StaticKstat;
                } else {
                    r.type = RuleType::Path;
                    r.looping = item.at("looping").type == json::Type::Bool &&
                                item.at("looping").b;
                }
                config.rules.push_back(r);
            }
        }
        const auto& lkm = root.at("lkm");
        if (lkm.type == json::Type::Object) {
            for (const auto& item : lkm.at("hidden_modules").a)
                if (item.type == json::Type::String)
                    config.lkm.hidden_modules.push_back(item.s);
            for (const auto& item : lkm.at("mount_prefixes").a)
                if (item.type == json::Type::String)
                    config.lkm.mount_prefixes.push_back(item.s);
        }
    }

    std::string err = validate(config);
    if (!err.empty()) {
        std::cerr << err << '\n';
        return std::nullopt;
    }
    if (migrated) *migrated = false;
    return config;
}

int cmd_import() {
    ConfigLock lock;
    if (!acquire_lock(lock)) {
        std::cerr << "SUSFS state is locked by another process\n";
        return 1;
    }
    Ownership ownership = read_ownership();
    std::string err = ownership.require_builtin();
    if (!err.empty()) {
        std::cerr << err << '\n';
        return 1;
    }
    bool migrated = false;
    auto config = parse_stdin(&migrated);
    if (!config) return 1;
    if (!write_config(*config)) {
        std::cerr << "Failed to save SUSFS configuration\n";
        return 1;
    }
    json::Value root = json::Value::object();
    root["status"] = "saved";
    root["management"] = summary(*config);
    root["migrated"] = migrated;
    root["warnings"] = json::Value(json::Array{});
    std::cout << json::dump(root) << '\n';
    return 0;
}

int cmd_preview() {
    bool migrated = false;
    auto config = parse_stdin(&migrated);
    if (!config) return 1;
    json::Value root = json::Value::object();
    root["valid"] = true;
    root["rules"] = static_cast<double>(config->rules.size());
    root["management"] = summary(*config);
    std::cout << json::dump(root) << '\n';
    return 0;
}

int cmd_apply() {
    ConfigLock lock;
    if (!acquire_lock(lock)) {
        std::cerr << "SUSFS state is locked by another process\n";
        return 1;
    }
    Ownership ownership = read_ownership();
    std::string err = ownership.require_builtin();
    if (!err.empty()) {
        std::cerr << err << '\n';
        return 1;
    }
    auto config = read_config();
    if (!config) {
        std::cerr << "No saved SUSFS configuration\n";
        return 1;
    }
    Detection detection = detect();
    std::string report = apply(*config, detection, "live");
    json::Value root = json::Value::object();
    root["management"] = report;
    root["applied"] = report == "applied";
    std::cout << json::dump(root) << '\n';
    return report == "applied" ? 0 : 1;
}

ManagementMode parse_target(const std::string& s) {
    return s == "external" ? ManagementMode::External : ManagementMode::Builtin;
}

int cmd_switch(const std::string& target) {
    if (target != "builtin" && target != "external") {
        std::cerr << "Expected builtin or external\n";
        return 1;
    }
    ConfigLock lock;
    if (!acquire_lock(lock)) {
        std::cerr << "SUSFS state is locked by another process\n";
        return 1;
    }
    Ownership ownership = read_ownership();
    std::string err = ownership.begin(parse_target(target), boot_id());
    if (!err.empty()) {
        std::cerr << err << '\n';
        return 1;
    }
    backup_for_switch();
    write_ownership(ownership);
    std::cout << json::dump(ownership_json(ownership)) << '\n';
    return 0;
}

int cmd_confirm_switch() {
    ConfigLock lock;
    if (!acquire_lock(lock)) {
        std::cerr << "SUSFS state is locked by another process\n";
        return 1;
    }
    Ownership ownership = read_ownership();
    std::string err = ownership.confirm(boot_id());
    if (!err.empty()) {
        std::cerr << err << '\n';
        return 1;
    }
    write_ownership(ownership);
    std::cout << json::dump(ownership_json(ownership)) << '\n';
    return 0;
}

int cmd_cancel_switch() {
    ConfigLock lock;
    if (!acquire_lock(lock)) {
        std::cerr << "SUSFS state is locked by another process\n";
        return 1;
    }
    Ownership ownership = read_ownership();
    std::string err = ownership.cancel();
    if (!err.empty()) {
        std::cerr << err << '\n';
        return 1;
    }
    write_ownership(ownership);
    std::cout << json::dump(ownership_json(ownership)) << '\n';
    return 0;
}

int cmd_restore_schema1() {
    ConfigLock lock;
    if (!acquire_lock(lock)) {
        std::cerr << "SUSFS state is locked by another process\n";
        return 1;
    }
    Ownership ownership = read_ownership();
    std::string err = ownership.require_builtin();
    if (!err.empty()) {
        std::cerr << err << '\n';
        return 1;
    }
    auto config = restore_schema1_backup();
    if (!config) {
        std::cerr << "Schema 1 backup is unavailable\n";
        return 1;
    }
    write_config(*config);
    json::Value root = json::Value::object();
    root["status"] = "saved";
    root["management"] = summary(*config);
    std::cout << json::dump(root) << '\n';
    return 0;
}

}  // namespace

int run_command(const std::string& subcommand, const std::vector<std::string>& args) {
    (void)args;
    if (subcommand == "status") return cmd_status();
    if (subcommand == "export") return cmd_export();
    if (subcommand == "import") return cmd_import();
    if (subcommand == "preview") return cmd_preview();
    if (subcommand == "apply") return cmd_apply();
    if (subcommand == "switch") {
        return cmd_switch(args.empty() ? "" : args.front());
    }
    if (subcommand == "confirm-switch") return cmd_confirm_switch();
    if (subcommand == "cancel-switch") return cmd_cancel_switch();
    if (subcommand == "restore-schema1") return cmd_restore_schema1();
    std::cerr << "Unknown susfs subcommand: " << subcommand << '\n';
    return 1;
}

void boot(const std::string& stage) {
    ConfigLock lock;
    if (!acquire_lock(lock)) return;

    auto config = read_config();
    if (!config) return;
    Ownership ownership = read_ownership();
    if (!ownership.require_builtin().empty()) return;
    if (!config->automatic || is_safe_mode()) return;

    Detection detection = detect();
    std::string report = apply(*config, detection, stage);
    (void)report;
}

}  // namespace ksud::susfs
