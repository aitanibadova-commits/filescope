// Bounds-checked little-endian reads over untrusted bytes. Private to the parsers.
#pragma once

#include <cstdint>
#include <span>
#include <string>

#include "filescope/analyze.hpp"

namespace filescope {

class Reader {
public:
    explicit Reader(std::span<const std::uint8_t> d) : d_(d) {}

    std::size_t size() const { return d_.size(); }
    bool has(std::uint64_t off, std::uint64_t n) const { return off <= d_.size() && n <= d_.size() - off; }

    std::uint8_t u8(std::uint64_t off) const { check(off, 1); return d_[off]; }
    std::uint16_t u16(std::uint64_t off) const { check(off, 2); return static_cast<std::uint16_t>(d_[off] | (d_[off + 1] << 8)); }
    std::uint32_t u32(std::uint64_t off) const {
        check(off, 4);
        return d_[off] | (d_[off + 1] << 8) | (d_[off + 2] << 16) | (std::uint32_t(d_[off + 3]) << 24);
    }
    std::uint64_t u64(std::uint64_t off) const { return u32(off) | (std::uint64_t(u32(off + 4)) << 32); }

    std::span<const std::uint8_t> bytes(std::uint64_t off, std::uint64_t n) const {
        check(off, n);
        return d_.subspan(static_cast<std::size_t>(off), static_cast<std::size_t>(n));
    }
    // NUL-terminated ASCII string, at most `max` bytes
    std::string cstr(std::uint64_t off, std::size_t max) const {
        std::string s;
        for (std::uint64_t i = off; i < d_.size() && s.size() < max && d_[i]; ++i) s.push_back(static_cast<char>(d_[i]));
        return s;
    }
    std::span<const std::uint8_t> all() const { return d_; }

private:
    void check(std::uint64_t off, std::uint64_t n) const {
        if (!has(off, n)) throw ParseError("read past the end of the data at offset " + std::to_string(off));
    }
    std::span<const std::uint8_t> d_;
};

inline bool starts_with(std::span<const std::uint8_t> d, std::string_view magic, std::size_t at = 0) {
    if (at > d.size() || d.size() - at < magic.size()) return false;
    for (std::size_t i = 0; i < magic.size(); ++i)
        if (d[at + i] != static_cast<std::uint8_t>(magic[i])) return false;
    return true;
}

inline std::string_view as_text(std::span<const std::uint8_t> d) {
    return {reinterpret_cast<const char*>(d.data()), d.size()};
}

std::string human_size(std::uint64_t n);

// Format parsers. Each fills `node` (type, info, findings) and may add children through
// the analyzer. They are called by Analyzer::analyze_child after type detection.
void parse_zip(Analyzer& a, Node& node, std::span<const std::uint8_t> data, int depth);
void parse_ole(Analyzer& a, Node& node, std::span<const std::uint8_t> data, int depth);
void parse_pdf(Analyzer& a, Node& node, std::span<const std::uint8_t> data, int depth);
void parse_pe(Analyzer& a, Node& node, std::span<const std::uint8_t> data, int depth);
void parse_elf(Analyzer& a, Node& node, std::span<const std::uint8_t> data, int depth);
void parse_rtf(Analyzer& a, Node& node, std::span<const std::uint8_t> data, int depth);
void parse_gzip(Analyzer& a, Node& node, std::span<const std::uint8_t> data, int depth);
void analyze_text(Analyzer& a, Node& node, std::string_view text, int depth, bool is_code);

// Indicators and suspicious strings found in printable runs (ASCII and UTF-16LE).
void extract_indicators(Node& node, std::span<const std::uint8_t> data, std::size_t max_indicators);
void scan_strings_for_findings(Node& node, std::span<const std::uint8_t> data);

// MS-OVBA run-length/LZ77 decompression (used for VBA streams).
std::string ovba_decompress(std::span<const std::uint8_t> data, std::size_t max_out);

}  // namespace filescope
