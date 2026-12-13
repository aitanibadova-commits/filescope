// Hostile input: every fixture is mutated (bit flips, truncation, byte runs, splices) and the
// analyzer must finish without crashing, hanging or reading out of bounds. CI runs this under
// AddressSanitizer and UBSan.
#include <chrono>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <vector>

#include "filescope/analyze.hpp"
#include "test.hpp"

using namespace filescope;

namespace {
std::vector<std::uint8_t> slurp(const std::string& name) {
    std::ifstream in(std::string(FILESCOPE_FIXTURES) + "/" + name, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}
}  // namespace

TEST(mutated_fixtures_never_crash) {
    const char* names[] = {"macro.doc", "macro.docm", "template-injection.docx", "javascript.pdf", "clean.pdf",
                           "zipslip.zip", "nested.zip", "equation.rtf", "injector.exe"};
    std::mt19937_64 rng(2026);
    Limits limits;
    limits.max_object = 8 << 20;
    limits.max_total = 32 << 20;
    std::size_t runs = 0;
    const auto start = std::chrono::steady_clock::now();
    for (const char* name : names) {
        const auto original = slurp(name);
        CHECK(!original.empty());
        for (int iter = 0; iter < 300; ++iter) {
            auto d = original;
            const int edits = 1 + static_cast<int>(rng() % 8);
            for (int e = 0; e < edits && !d.empty(); ++e) {
                const std::size_t at = rng() % d.size();
                switch (rng() % 5) {
                    case 0: d[at] ^= static_cast<std::uint8_t>(1u << (rng() % 8)); break;
                    case 1: d[at] = static_cast<std::uint8_t>(rng()); break;
                    case 2: d.resize(at); break;
                    case 3: std::fill(d.begin() + static_cast<std::ptrdiff_t>(at), d.begin() + static_cast<std::ptrdiff_t>(std::min(d.size(), at + 1 + rng() % 16)), static_cast<std::uint8_t>(rng() % 2 ? 0xff : 0)); break;
                    default: {   // splice a chunk from elsewhere
                        const std::size_t from = rng() % d.size(), n = std::min<std::size_t>(rng() % 64, d.size() - std::max(from, at));
                        std::copy_n(original.begin() + static_cast<std::ptrdiff_t>(from % original.size()), std::min(n, original.size() - from % original.size()), d.begin() + static_cast<std::ptrdiff_t>(at));
                    }
                }
            }
            Analyzer a(limits);
            const Node n = a.analyze(d, name);
            (void)report_text(n, false);
            (void)report_json(n);
            ++runs;
        }
    }
    const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    std::printf("  %zu mutated files analyzed in %.1f s\n", runs, secs);
    CHECK_EQ(runs, 2700u);
}

TEST(random_bytes_with_magic_headers) {
    const std::string magics[] = {"PK\x03\x04", "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "%PDF-1.7\n", "MZ", "\x7f" "ELF\x02\x01", "{\\rtf1", "\x1f\x8b\x08\x00"};
    std::mt19937_64 rng(7);
    for (const auto& m : magics) {
        for (int iter = 0; iter < 300; ++iter) {
            std::vector<std::uint8_t> d(m.begin(), m.end());
            const std::size_t n = rng() % 4096;
            for (std::size_t i = 0; i < n; ++i) d.push_back(static_cast<std::uint8_t>(rng() % 3 ? rng() : 0));
            Analyzer a;
            (void)a.analyze(d, "random");
        }
    }
    CHECK(true);
}
