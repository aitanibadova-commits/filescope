#include "filescope/inflate.hpp"

#include <array>
#include <cstring>

namespace filescope {
namespace {

struct Error {
    const char* what;
};

class Bits {
public:
    explicit Bits(std::span<const std::uint8_t> in) : in_(in) {}

    std::uint32_t get(int n) {   // n <= 24
        while (count_ < n) {
            if (pos_ >= in_.size()) throw Error{"unexpected end of compressed data"};
            buf_ |= static_cast<std::uint64_t>(in_[pos_++]) << count_;
            count_ += 8;
        }
        const auto v = static_cast<std::uint32_t>(buf_ & ((1ull << n) - 1));
        buf_ >>= n;
        count_ -= n;
        return v;
    }
    // peek up to n bits without failing at the end of input (missing bits read as zero)
    std::uint32_t peek(int n) {
        while (count_ < n && pos_ < in_.size()) {
            buf_ |= static_cast<std::uint64_t>(in_[pos_++]) << count_;
            count_ += 8;
        }
        return static_cast<std::uint32_t>(buf_ & ((1ull << n) - 1));
    }
    void drop(int n) {
        if (n > count_) throw Error{"unexpected end of compressed data"};
        buf_ >>= n;
        count_ -= n;
    }
    void align() {
        const int r = count_ % 8;
        buf_ >>= r;
        count_ -= r;
    }
    // bytes consumed, not counting whole bytes still buffered
    std::size_t consumed() const { return pos_ - static_cast<std::size_t>(count_ / 8); }
    std::span<const std::uint8_t> take_bytes(std::size_t n) {
        // only called after align(): hand back buffered whole bytes first
        const std::size_t start = consumed();
        if (start + n > in_.size()) throw Error{"stored block runs past the end of the input"};
        buf_ = 0;
        count_ = 0;
        pos_ = start + n;
        return in_.subspan(start, n);
    }

private:
    std::span<const std::uint8_t> in_;
    std::size_t pos_ = 0;
    std::uint64_t buf_ = 0;
    int count_ = 0;
};

// Canonical Huffman decoder: a 9-bit lookup table for short codes, and the canonical
// count/symbol walk for longer ones.
class Huffman {
public:
    static constexpr int kFast = 9;

    void build(const std::uint8_t* lengths, int n) {
        std::memset(count_, 0, sizeof count_);
        for (int i = 0; i < n; ++i) ++count_[lengths[i]];
        count_[0] = 0;
        int left = 1;
        for (int len = 1; len <= 15; ++len) {
            left <<= 1;
            left -= count_[len];
            if (left < 0) throw Error{"over-subscribed Huffman code"};
        }
        int offs[16];
        offs[1] = 0;
        for (int len = 1; len < 15; ++len) offs[len + 1] = offs[len] + count_[len];
        for (int i = 0; i < n; ++i)
            if (lengths[i]) symbol_[offs[lengths[i]]++] = static_cast<std::uint16_t>(i);
        // fast table: reversed codes of length <= kFast
        fast_.fill(0xffff);
        int code = 0, index = 0;
        for (int len = 1; len <= kFast; ++len) {
            for (int k = 0; k < count_[len]; ++k, ++code, ++index) {
                const int rev = reverse(code, len);
                for (int fill = rev; fill < (1 << kFast); fill += 1 << len)
                    fast_[fill] = static_cast<std::uint16_t>((symbol_[index] << 4) | len);
            }
            code <<= 1;
        }
        used_ = n;
    }

    int decode(Bits& in) const {
        const std::uint32_t look = in.peek(kFast);
        const std::uint16_t e = fast_[look];
        if (e != 0xffff) {
            in.drop(e & 15);
            return e >> 4;
        }
        // slow path: canonical decoding bit by bit
        int code = 0, first = 0, index = 0;
        for (int len = 1; len <= 15; ++len) {
            code |= static_cast<int>(in.get(1));
            const int count = count_[len];
            if (code - count < first) return symbol_[index + (code - first)];
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        throw Error{"invalid Huffman code"};
    }

private:
    static int reverse(int code, int len) {
        int r = 0;
        for (int i = 0; i < len; ++i) {
            r = (r << 1) | (code & 1);
            code >>= 1;
        }
        return r;
    }
    std::uint16_t count_[16];
    std::uint16_t symbol_[320];
    std::array<std::uint16_t, 1 << kFast> fast_;
    int used_ = 0;
};

constexpr std::uint16_t kLenBase[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
constexpr std::uint8_t kLenExtra[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
constexpr std::uint16_t kDistBase[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
constexpr std::uint8_t kDistExtra[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

struct Limit {};   // output limit reached

void put(std::vector<std::uint8_t>& out, std::uint8_t b, std::size_t max_out) {
    if (out.size() >= max_out) throw Limit{};
    out.push_back(b);
}

void codes(Bits& in, std::vector<std::uint8_t>& out, const Huffman& lit, const Huffman& dist, std::size_t max_out) {
    for (;;) {
        const int sym = lit.decode(in);
        if (sym < 256) {
            put(out, static_cast<std::uint8_t>(sym), max_out);
        } else if (sym == 256) {
            return;
        } else {
            const int li = sym - 257;
            if (li >= 29) throw Error{"invalid length symbol"};
            const std::size_t len = kLenBase[li] + in.get(kLenExtra[li]);
            const int di = dist.decode(in);
            if (di >= 30) throw Error{"invalid distance symbol"};
            const std::size_t d = kDistBase[di] + in.get(kDistExtra[di]);
            if (d > out.size()) throw Error{"distance too far back"};
            for (std::size_t k = 0; k < len; ++k) put(out, out[out.size() - d], max_out);
        }
    }
}

void fixed_block(Bits& in, std::vector<std::uint8_t>& out, std::size_t max_out) {
    static const auto tables = [] {
        std::pair<Huffman, Huffman> t;
        std::uint8_t l[288];
        int i = 0;
        for (; i < 144; ++i) l[i] = 8;
        for (; i < 256; ++i) l[i] = 9;
        for (; i < 280; ++i) l[i] = 7;
        for (; i < 288; ++i) l[i] = 8;
        t.first.build(l, 288);
        std::uint8_t d[30];
        for (auto& x : d) x = 5;
        t.second.build(d, 30);
        return t;
    }();
    codes(in, out, tables.first, tables.second, max_out);
}

// Incomplete codes are allowed only for the degenerate single-code case (RFC 1951 3.2.7),
// which build() accepts since it only rejects over-subscription.
void dynamic_block(Bits& in, std::vector<std::uint8_t>& out, std::size_t max_out) {
    const int nlen = static_cast<int>(in.get(5)) + 257;
    const int ndist = static_cast<int>(in.get(5)) + 1;
    const int ncode = static_cast<int>(in.get(4)) + 4;
    if (nlen > 286 || ndist > 30) throw Error{"bad counts in dynamic block"};
    static constexpr std::uint8_t order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    std::uint8_t lengths[320] = {};
    for (int i = 0; i < ncode; ++i) lengths[order[i]] = static_cast<std::uint8_t>(in.get(3));
    Huffman lencode;
    lencode.build(lengths, 19);
    int index = 0;
    while (index < nlen + ndist) {
        int sym = lencode.decode(in);
        if (sym < 16) {
            lengths[index++] = static_cast<std::uint8_t>(sym);
        } else {
            std::uint8_t len = 0;
            int repeat;
            if (sym == 16) {
                if (index == 0) throw Error{"repeat with no previous length"};
                len = lengths[index - 1];
                repeat = 3 + static_cast<int>(in.get(2));
            } else if (sym == 17) {
                repeat = 3 + static_cast<int>(in.get(3));
            } else {
                repeat = 11 + static_cast<int>(in.get(7));
            }
            if (index + repeat > nlen + ndist) throw Error{"too many code lengths"};
            while (repeat--) lengths[index++] = len;
        }
    }
    if (lengths[256] == 0) throw Error{"no end-of-block code"};
    Huffman lit, dist;
    lit.build(lengths, nlen);
    dist.build(lengths + nlen, ndist);
    codes(in, out, lit, dist, max_out);
}

}  // namespace

InflateResult inflate_raw(std::span<const std::uint8_t> input, std::size_t max_out) {
    InflateResult r;
    Bits in(input);
    try {
        bool last = false;
        while (!last) {
            last = in.get(1);
            const auto type = in.get(2);
            if (type == 0) {
                in.align();
                const auto hdr = in.take_bytes(4);
                const std::uint16_t len = static_cast<std::uint16_t>(hdr[0] | (hdr[1] << 8));
                const std::uint16_t nlen = static_cast<std::uint16_t>(hdr[2] | (hdr[3] << 8));
                if (len != static_cast<std::uint16_t>(~nlen)) throw Error{"stored block length check failed"};
                const auto bytes = in.take_bytes(len);
                for (auto b : bytes) put(r.data, b, max_out);
            } else if (type == 1) {
                fixed_block(in, r.data, max_out);
            } else if (type == 2) {
                dynamic_block(in, r.data, max_out);
            } else {
                throw Error{"invalid block type"};
            }
        }
        r.ok = true;
    } catch (const Error& e) {
        r.error = e.what;
    } catch (const Limit&) {
        r.limit_hit = true;
        r.error = "output limit reached";
    }
    r.consumed = in.consumed();
    return r;
}

std::uint32_t adler32(std::span<const std::uint8_t> data) {
    std::uint32_t a = 1, b = 0;
    for (auto x : data) {
        a = (a + x) % 65521;
        b = (b + a) % 65521;
    }
    return (b << 16) | a;
}

std::uint32_t crc32(std::span<const std::uint8_t> data) {
    static const auto table = [] {
        std::array<std::uint32_t, 256> t{};
        for (std::uint32_t i = 0; i < 256; ++i) {
            std::uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1) ? 0xedb88320u ^ (c >> 1) : c >> 1;
            t[i] = c;
        }
        return t;
    }();
    std::uint32_t c = 0xffffffffu;
    for (auto x : data) c = table[(c ^ x) & 0xff] ^ (c >> 8);
    return c ^ 0xffffffffu;
}

InflateResult inflate_zlib(std::span<const std::uint8_t> in, std::size_t max_out) {
    InflateResult r;
    if (in.size() < 2) {
        r.error = "truncated zlib header";
        return r;
    }
    const std::uint8_t cmf = in[0], flg = in[1];
    if ((cmf & 15) != 8 || ((cmf << 8) | flg) % 31 != 0) {
        r.error = "not a zlib stream";
        return r;
    }
    if (flg & 0x20) {
        r.error = "preset dictionary not supported";
        return r;
    }
    r = inflate_raw(in.subspan(2), max_out);
    r.consumed += 2;
    if (r.ok) {
        if (r.consumed + 4 <= in.size()) {
            const auto* p = in.data() + r.consumed;
            const std::uint32_t want = (std::uint32_t(p[0]) << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
            if (want != adler32(r.data)) {
                r.ok = false;
                r.error = "Adler-32 mismatch";
            }
            r.consumed += 4;
        }
        // a missing checksum is tolerated: many PDF writers truncate it
    }
    return r;
}

}  // namespace filescope
