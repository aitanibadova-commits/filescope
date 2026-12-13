// Hashes against published test vectors, DEFLATE against zlib, MS-OVBA against a reference
// compressor (tools/make_fixtures.py, whose output oletools also decodes).
#include <cmath>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <vector>

#include "filescope/hash.hpp"
#include "filescope/inflate.hpp"
#include "reader.hpp"
#include "test.hpp"

#if __has_include(<zlib.h>) && defined(FILESCOPE_HAVE_ZLIB)
#include <zlib.h>
#define HAVE_ZLIB 1
#endif

using namespace filescope;

namespace {
std::span<const std::uint8_t> bytes(const std::string& s) { return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()}; }
std::vector<std::uint8_t> slurp(const std::string& name) {
    std::ifstream in(std::string(FILESCOPE_FIXTURES) + "/" + name, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}
}  // namespace

TEST(md5_vectors) {   // RFC 1321 appendix A.5
    CHECK_EQ(md5_hex(bytes("")), std::string("d41d8cd98f00b204e9800998ecf8427e"));
    CHECK_EQ(md5_hex(bytes("abc")), std::string("900150983cd24fb0d6963f7d28e17f72"));
    CHECK_EQ(md5_hex(bytes("message digest")), std::string("f96b697d7cb7938d525a2f31aaf161d0"));
    CHECK_EQ(md5_hex(bytes("12345678901234567890123456789012345678901234567890123456789012345678901234567890")),
             std::string("57edf4a22be3c955ac49da2e2107b67a"));
}

TEST(sha1_vectors) {   // FIPS 180 examples
    CHECK_EQ(sha1_hex(bytes("")), std::string("da39a3ee5e6b4b0d3255bfef95601890afd80709"));
    CHECK_EQ(sha1_hex(bytes("abc")), std::string("a9993e364706816aba3e25717850c26c9cd0d89d"));
    CHECK_EQ(sha1_hex(bytes("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")), std::string("84983e441c3bd26ebaae4aa1f95129e5e54670f1"));
}

TEST(sha256_vectors) {
    CHECK_EQ(sha256_hex(bytes("")), std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    CHECK_EQ(sha256_hex(bytes("abc")), std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK_EQ(sha256_hex(bytes("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
             std::string("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
}

TEST(million_a_and_streaming) {
    const std::string a(1000000, 'a');
    CHECK_EQ(md5_hex(bytes(a)), std::string("7707d6ae4e027c70eea2a935c2296f21"));
    CHECK_EQ(sha1_hex(bytes(a)), std::string("34aa973cd4c4daa4f61eeb2bdbad27316534016f"));
    CHECK_EQ(sha256_hex(bytes(a)), std::string("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
    // streaming in odd-sized pieces gives the same digest as one call
    Sha256 h;
    std::size_t off = 0, step = 1;
    while (off < a.size()) {
        const std::size_t n = std::min(step, a.size() - off);
        h.update(bytes(a.substr(off, n)));
        off += n;
        step = step * 3 % 997 + 1;
    }
    CHECK_EQ(to_hex(h.finish()), sha256_hex(bytes(a)));
}

TEST(entropy_bounds) {
    std::vector<std::uint8_t> all(256 * 16);
    for (std::size_t i = 0; i < all.size(); ++i) all[i] = static_cast<std::uint8_t>(i);
    CHECK(std::fabs(entropy(all) - 8.0) < 1e-9);
    CHECK_EQ(entropy(bytes("aaaaaaaa")), 0.0);
}

TEST(inflate_fixed_vectors_from_zlib) {
    // records: compressed length, plain length, sha256(plain), compressed bytes
    const auto f = slurp("inflate_cases.bin");
    Reader r(f);
    std::size_t p = 0, cases = 0;
    while (p + 40 <= f.size()) {
        const std::uint32_t clen = r.u32(p), plen = r.u32(p + 4);
        const std::string want = to_hex(r.bytes(p + 8, 32));
        const auto res = inflate_raw(r.bytes(p + 40, clen), plen + 1);
        CHECK(res.ok);
        CHECK_EQ(res.data.size(), static_cast<std::size_t>(plen));
        CHECK_EQ(sha256_hex(res.data), want);
        CHECK_EQ(res.consumed, static_cast<std::size_t>(clen));
        p += 40 + clen;
        ++cases;
    }
    CHECK_EQ(cases, 300u);
}

#ifdef HAVE_ZLIB
TEST(inflate_matches_zlib_live) {
    std::mt19937_64 rng(12345);
    int cases = 0;
    for (int iter = 0; iter < 400; ++iter) {
        const std::size_t n = rng() % 70000;
        std::vector<std::uint8_t> plain(n);
        const int kind = static_cast<int>(rng() % 3);
        for (auto& b : plain) b = static_cast<std::uint8_t>(kind == 0 ? rng() : kind == 1 ? "ACGT"[rng() % 4] : (rng() % 16 == 0 ? rng() : 'x'));
        z_stream z{};
        const int level = static_cast<int>(rng() % 10), strategy = static_cast<int>(rng() % 5);
        deflateInit2(&z, level, Z_DEFLATED, 15, static_cast<int>(1 + rng() % 9), strategy);
        std::vector<std::uint8_t> comp(deflateBound(&z, n) + 16);
        z.next_in = plain.data();
        z.avail_in = static_cast<uInt>(n);
        z.next_out = comp.data();
        z.avail_out = static_cast<uInt>(comp.size());
        deflate(&z, Z_FINISH);
        comp.resize(z.total_out);
        deflateEnd(&z);
        const auto res = inflate_zlib(comp, n + 1);
        CHECK(res.ok);
        CHECK(res.data == plain);
        ++cases;
    }
    CHECK_EQ(cases, 400);
}
#endif

TEST(inflate_output_limit_stops_bombs) {
    const auto zip = slurp("bomb.zip");
    // the single entry's deflate data starts after the 30-byte local header and its name
    Reader r(zip);
    const std::size_t body = 30 + r.u16(26) + r.u16(28);
    const auto res = inflate_raw(r.bytes(body, r.u32(18)), 1 << 20);
    CHECK(!res.ok);
    CHECK(res.limit_hit);
    CHECK_EQ(res.data.size(), static_cast<std::size_t>(1 << 20));
}

TEST(inflate_rejects_garbage_cleanly) {
    std::mt19937 rng(9);
    for (int i = 0; i < 20000; ++i) {
        std::vector<std::uint8_t> junk(rng() % 64);
        for (auto& b : junk) b = static_cast<std::uint8_t>(rng());
        const auto res = inflate_raw(junk, 1 << 16);
        CHECK(res.data.size() <= (1u << 16));
    }
}

TEST(crc32_and_adler32) {
    CHECK_EQ(crc32(bytes("123456789")), 0xcbf43926u);
    CHECK_EQ(adler32(bytes("Wikipedia")), 0x11e60398u);
}

TEST(ovba_decompression) {
    const auto comp = slurp("ovba_compressed.bin");
    const auto text = slurp("ovba_text.bin");
    std::string expect;
    for (int i = 0; i < 40; ++i) expect.append(text.begin(), text.end());
    const std::string out = ovba_decompress(comp, 1 << 20);
    CHECK_EQ(out.size(), expect.size());
    CHECK(out == expect);
    CHECK(comp.size() < expect.size());   // copy tokens were actually used
}
