#pragma once

// Persistent storage for the SUSFS control layer. On-disk layout mirrors the
// FinaSU susfs store under /data/adb/ksu/finasu-susfs.

#include <map>
#include <optional>
#include <string>
#include <vector>

#include "model.hpp"

namespace ksud::susfs {

// Management ownership: builtin (YukiSU manages SUSFS) or external (handed off).
enum class ManagementMode { Builtin, External };

struct ManagementSwitch {
    ManagementMode target = ManagementMode::Builtin;
    std::string requested_boot_id;

    bool may_confirm(const std::string& boot_id) const;
};

struct Ownership {
    ManagementMode mode = ManagementMode::Builtin;
    std::optional<ManagementSwitch> pending;

    // Returns an empty message when builtin and not switching.
    std::string require_builtin() const;
    std::string begin(ManagementMode target, const std::string& boot_id);
    std::string confirm(const std::string& boot_id);
    std::string cancel();
};

struct SkippedControl {
    std::string value;
    std::string reason;
};

// Per-boot runtime state persisted across ksud restarts.
struct State {
    std::string boot_id;
    std::map<std::string, std::string> applied;
    std::map<std::string, std::string> uncertain;
    std::vector<std::string> kstat_pending;
    std::map<std::string, std::string> snapshots;
    std::vector<std::string> pending_reboot;
    std::map<std::string, std::string> failures;
    std::map<std::string, SkippedControl> skipped;
};

// Configuration file paths.
extern const char* kSusfsDir;
extern const char* kSusfsConfig;
extern const char* kSusfsConfigV1Backup;
extern const char* kSusfsState;
extern const char* kSusfsOwnership;
extern const char* kSusfsSwitchBackupDir;
extern const char* kSusfsSourceBackupDir;
extern const char* kSusfsLegacyDir;

// Read / write the saved configuration. Returns std::nullopt when absent.
std::optional<Config> read_config();
bool config_exists();
bool write_config(const Config& config);

Ownership read_ownership();
bool write_ownership(const Ownership& ownership);

State read_state();
bool write_state(const State& state);

// Ownership switch backups.
bool backup_for_switch();
bool backup_source(const std::string& input);
bool schema1_backup_available();
std::optional<Config> restore_schema1_backup();

// Render a human summary of the configuration ("saved", "empty", ...).
std::string summary(const Config& config);
std::string summary_with_deferred(const Config& config, bool deferred);

// Exclusive advisory lock around the configuration; RAII unlock on release.
class ConfigLock {
public:
    ConfigLock() = default;
    ~ConfigLock();
    ConfigLock(const ConfigLock&) = delete;
    ConfigLock& operator=(const ConfigLock&) = delete;

    bool locked() const { return fd_ >= 0; }

private:
    int fd_ = -1;
    friend bool acquire_lock(ConfigLock& lock);
};

bool acquire_lock(ConfigLock& lock);

}  // namespace ksud::susfs
