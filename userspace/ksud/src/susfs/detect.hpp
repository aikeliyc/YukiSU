#pragma once

// Kernel SUSFS provider detection over the masked reboot syscall ABI, and the
// translation of saved configuration into kernel control writes.

#include <string>
#include <vector>

#include "model.hpp"

namespace ksud::susfs {

// Result of probing the running kernel for a SUSFS control provider.
struct Detection {
    // "not_detected" | "unknown_protocol" | "compatible" | "root_unavailable"
    std::string status = "not_detected";
    std::string version;
    std::string variant;
    // "lkm" | "builtin" | "unknown"
    std::string implementation = "unknown";
    bool audited = false;
    std::vector<std::string> features;
    std::vector<std::string> proc_nodes;

    bool detected() const {
        return status == "compatible" || status == "unknown_protocol";
    }
    bool supports(const std::string& feature) const;
    bool has_proc(const std::string& node) const;
};

// Probe the running kernel. Requires root; otherwise status is root_unavailable.
Detection detect();

// Apply a configuration to the kernel for the given boot stage
// ("pre-mount", "pre-mount-late", "post-mount"). Returns a human report line.
// On capability mismatches the returned message carries the reason.
std::string apply(const Config& config, const Detection& detection,
                  const std::string& stage);

}  // namespace ksud::susfs
