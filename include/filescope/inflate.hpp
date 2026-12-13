#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace filescope {

struct InflateResult {
    std::vector<std::uint8_t> data;
    bool ok = false;
    bool limit_hit = false;      // stopped because the output reached max_out
    std::size_t consumed = 0;    // input bytes used
    std::string error;
};

// DEFLATE decoder (RFC 1951). Never writes more than `max_out` bytes: decompression bombs
// stop at the limit with limit_hit set.
InflateResult inflate_raw(std::span<const std::uint8_t> in, std::size_t max_out);

// zlib wrapper (RFC 1950): header check, DEFLATE body, Adler-32 verification.
InflateResult inflate_zlib(std::span<const std::uint8_t> in, std::size_t max_out);

std::uint32_t adler32(std::span<const std::uint8_t> data);
std::uint32_t crc32(std::span<const std::uint8_t> data);

}  // namespace filescope
