#include "model.hpp"

#include <cctype>

namespace ksud::susfs {

int32_t StaticKstat::flags() const {
    int32_t out = 0;
    auto set = [&](int bit, bool present) {
        if (present) out |= (1 << bit);
    };
    set(0, ino.has_value());
    set(1, dev.has_value());
    set(2, nlink.has_value());
    set(3, size.has_value());
    set(4, atime_sec.has_value());
    set(5, atime_nsec.has_value());
    set(6, mtime_sec.has_value());
    set(7, mtime_nsec.has_value());
    set(8, ctime_sec.has_value());
    set(9, ctime_nsec.has_value());
    set(10, blocks.has_value());
    set(11, blksize.has_value());
    return out;
}

std::string StaticKstat::validate() const {
    if (flags() == 0) return "Static kstat requires at least one field";
    auto negative = [](const std::optional<int64_t>& v) { return v.has_value() && *v < 0; };
    if (negative(size) || negative(blocks) || negative(blksize))
        return "Static kstat field out of range";
    auto nsec_bad = [](const std::optional<uint32_t>& v) {
        return v.has_value() && *v >= 1'000'000'000u;
    };
    if (nsec_bad(atime_nsec) || nsec_bad(mtime_nsec) || nsec_bad(ctime_nsec))
        return "Static kstat field out of range";
    return {};
}

}  // namespace ksud::susfs
