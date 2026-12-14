#pragma once

// SUSFS control command entry point, wired into the ksud CLI dispatcher.
// Mirrors the FinaSU `susfs` subcommand group.

#include <string>
#include <vector>

namespace ksud::susfs {

// Run a `susfs` subcommand with its trailing arguments.
// Returns the process exit status (0 on success).
int run_command(const std::string& subcommand, const std::vector<std::string>& args);

// Boot-stage hook: apply the saved configuration for the given init stage
// ("pre-mount", "pre-mount-late", "post-mount", "service", "boot-completed").
void boot(const std::string& stage);

}  // namespace ksud::susfs
