// OLE2 / Compound File Binary ([MS-CFB]) and VBA projects ([MS-OVBA]).
#include <algorithm>
#include <cctype>
#include <map>
#include <set>

#include "reader.hpp"

namespace filescope {

// [MS-OVBA] 2.4.1: a signature byte (1), then chunks of at most 4096 decompressed bytes. Each
// chunk is raw or a sequence of flag bytes, each followed by 8 tokens: literal bytes or 16-bit
// copy tokens whose offset/length split depends on the position inside the chunk.
std::string ovba_decompress(std::span<const std::uint8_t> in, std::size_t max_out) {
    std::string out;
    if (in.empty() || in[0] != 1) throw ParseError("VBA compressed container: bad signature byte");
    std::size_t pos = 1;
    while (pos + 2 <= in.size()) {
        const std::uint16_t header = static_cast<std::uint16_t>(in[pos] | (in[pos + 1] << 8));
        const std::size_t chunk_size = (header & 0x0fff) + 3;
        const bool compressed = header & 0x8000;
        if (((header >> 12) & 7) != 3) throw ParseError("VBA compressed chunk: bad signature");
        const std::size_t chunk_end = std::min(in.size(), pos + chunk_size);
        const std::size_t chunk_start = out.size();
        pos += 2;
        if (!compressed) {
            const std::size_t n = std::min<std::size_t>(4096, in.size() - pos);
            out.append(reinterpret_cast<const char*>(in.data() + pos), n);
            pos += 4096;
        } else {
            while (pos < chunk_end) {
                const std::uint8_t flags = in[pos++];
                for (int bit = 0; bit < 8 && pos < chunk_end; ++bit) {
                    if (!(flags & (1 << bit))) {
                        out.push_back(static_cast<char>(in[pos++]));
                    } else {
                        if (pos + 2 > chunk_end) throw ParseError("VBA compressed chunk: truncated copy token");
                        const std::uint16_t token = static_cast<std::uint16_t>(in[pos] | (in[pos + 1] << 8));
                        pos += 2;
                        const std::size_t diff = out.size() - chunk_start;
                        int bits = 4;
                        while ((1u << bits) < diff) ++bits;
                        if (bits > 12) bits = 12;
                        const std::uint16_t length_mask = static_cast<std::uint16_t>(0xffff >> bits);
                        const std::size_t length = (token & length_mask) + 3;
                        const std::size_t offset = (static_cast<std::size_t>(token & ~length_mask) >> (16 - bits)) + 1;
                        if (offset > diff) throw ParseError("VBA compressed chunk: copy before chunk start");
                        for (std::size_t k = 0; k < length; ++k) out.push_back(out[out.size() - offset]);
                    }
                    if (out.size() > max_out) throw ParseError("VBA source larger than the limit");
                }
            }
        }
        pos = chunk_end > pos ? chunk_end : pos;
        if (out.size() > max_out) throw ParseError("VBA source larger than the limit");
    }
    return out;
}

namespace {

constexpr std::uint32_t kFree = 0xffffffff;

struct DirEntry {
    std::string name;
    std::uint8_t type = 0;   // 1 storage, 2 stream, 5 root
    std::uint32_t left = kFree, right = kFree, child = kFree, start = 0;
    std::uint64_t size = 0;
    std::string path;
};

class Cfb {
public:
    explicit Cfb(std::span<const std::uint8_t> d) : r_(d) {
        const std::uint16_t shift = r_.u16(0x1e);
        if (shift != 9 && shift != 12) throw ParseError("unsupported sector size");
        sector_ = 1u << shift;
        mini_cutoff_ = r_.u32(0x38);
        const std::uint32_t nfat = r_.u32(0x2c);
        // DIFAT: 109 entries in the header, then a chain of DIFAT sectors
        std::vector<std::uint32_t> fat_sectors;
        for (int i = 0; i < 109 && fat_sectors.size() < nfat; ++i) fat_sectors.push_back(r_.u32(0x4c + 4 * i));
        std::uint32_t dif = r_.u32(0x44);
        std::set<std::uint32_t> seen;
        while (dif < 0xfffffffa && fat_sectors.size() < nfat) {
            if (!seen.insert(dif).second) throw ParseError("cycle in the DIFAT chain");
            const std::uint64_t off = offset(dif);
            for (std::uint32_t k = 0; k + 1 < sector_ / 4 && fat_sectors.size() < nfat; ++k) fat_sectors.push_back(r_.u32(off + 4 * k));
            dif = r_.u32(off + sector_ - 4);
        }
        for (auto s : fat_sectors) {
            if (s >= 0xfffffffa) continue;
            const std::uint64_t off = offset(s);
            for (std::uint32_t k = 0; k < sector_ / 4; ++k) fat_.push_back(r_.u32(off + 4 * k));
        }
        // directory
        const auto dir = chain_bytes(r_.u32(0x30), fat_, sector_, false, UINT64_MAX);
        Reader dr(dir);
        for (std::uint64_t p = 0; p + 128 <= dir.size(); p += 128) {
            DirEntry e;
            const std::uint16_t nlen = dr.u16(p + 0x40);
            for (std::uint16_t i = 0; i + 1 < nlen && i < 64; i += 2) {
                const std::uint16_t ch = dr.u16(p + i);
                if (ch == 0) break;   // the length includes the terminating NUL
                e.name.push_back(ch < 0x80 ? static_cast<char>(ch) : '?');
            }
            e.type = dr.u8(p + 0x42);
            e.left = dr.u32(p + 0x44);
            e.right = dr.u32(p + 0x48);
            e.child = dr.u32(p + 0x4c);
            e.start = dr.u32(p + 0x74);
            e.size = dr.u32(p + 0x78) | (sector_ == 4096 ? std::uint64_t(dr.u32(p + 0x7c)) << 32 : 0);
            entries_.push_back(std::move(e));
        }
        if (entries_.empty() || entries_[0].type != 5) throw ParseError("no root directory entry");
        // mini stream and mini FAT
        minifat_ = to_u32(chain_bytes(r_.u32(0x3c), fat_, sector_, false, UINT64_MAX));
        mini_stream_ = chain_bytes(entries_[0].start, fat_, sector_, false, entries_[0].size);
        // paths: walk the red-black trees of every storage
        std::set<std::uint32_t> visited;
        walk(entries_[0].child, "", visited, 0);
    }

    const std::vector<DirEntry>& entries() const { return entries_; }
    std::uint32_t sector_size() const { return sector_; }

    std::vector<std::uint8_t> read(const DirEntry& e, std::uint64_t max) const {
        if (e.size > max) throw ParseError("stream '" + e.path + "' larger than the limit");
        if (e.size < mini_cutoff_) return chain_bytes(e.start, minifat_, 64, true, e.size);
        return chain_bytes(e.start, fat_, sector_, false, e.size);
    }

    const DirEntry* find(const std::string& path) const {
        for (const auto& e : entries_)
            if (e.type == 2 && lower(e.path) == lower(path)) return &e;
        return nullptr;
    }

    static std::string lower(std::string s) {
        for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return s;
    }

private:
    std::uint64_t offset(std::uint32_t sector) const { return (static_cast<std::uint64_t>(sector) + 1) * sector_; }

    static std::vector<std::uint32_t> to_u32(const std::vector<std::uint8_t>& b) {
        std::vector<std::uint32_t> v(b.size() / 4);
        for (std::size_t i = 0; i < v.size(); ++i) v[i] = b[4 * i] | (b[4 * i + 1] << 8) | (b[4 * i + 2] << 16) | (std::uint32_t(b[4 * i + 3]) << 24);
        return v;
    }

    // Follows a sector chain; cycles and out-of-range sectors are errors, never infinite loops.
    std::vector<std::uint8_t> chain_bytes(std::uint32_t start, const std::vector<std::uint32_t>& fat, std::uint32_t size, bool mini,
                                          std::uint64_t want) const {
        std::vector<std::uint8_t> out;
        std::uint32_t s = start;
        std::size_t steps = 0;
        while (s < 0xfffffffa && out.size() < want) {
            if (++steps > fat.size() + 1) throw ParseError("cycle in a sector chain");
            if (mini) {
                const std::uint64_t off = static_cast<std::uint64_t>(s) * 64;
                if (off + 64 > mini_stream_.size()) throw ParseError("mini sector outside the mini stream");
                out.insert(out.end(), mini_stream_.begin() + static_cast<std::ptrdiff_t>(off), mini_stream_.begin() + static_cast<std::ptrdiff_t>(off + 64));
            } else {
                const auto b = r_.bytes(offset(s), size);
                out.insert(out.end(), b.begin(), b.end());
            }
            if (s >= fat.size()) throw ParseError("sector chain points outside the FAT");
            s = fat[s];
        }
        if (want != UINT64_MAX) {
            if (out.size() < want) throw ParseError("stream shorter than its declared size");
            out.resize(static_cast<std::size_t>(want));
        }
        return out;
    }

    void walk(std::uint32_t id, const std::string& prefix, std::set<std::uint32_t>& visited, int depth) {
        if (id >= entries_.size() || depth > 64 || !visited.insert(id).second) return;
        DirEntry& e = entries_[id];
        e.path = prefix.empty() ? e.name : prefix + "/" + e.name;
        walk(e.left, prefix, visited, depth + 1);
        walk(e.right, prefix, visited, depth + 1);
        if (e.type == 1) walk(e.child, e.path, visited, depth + 1);
    }

    Reader r_;
    std::uint32_t sector_ = 512, mini_cutoff_ = 4096;
    std::vector<std::uint32_t> fat_, minifat_;
    std::vector<std::uint8_t> mini_stream_;
    std::vector<DirEntry> entries_;
};

std::string lower(std::string_view s) {
    std::string o(s);
    for (auto& c : o) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return o;
}

// Findings for VBA source code.
void analyze_vba(Node& n, const std::string& src) {
    const std::string l = lower(src);
    auto has = [&](std::string_view s) { return l.find(s) != std::string::npos; };
    std::vector<std::string> autoexec;
    for (std::string_view k : {"autoopen", "auto_open", "autoexec", "autoclose", "auto_close", "document_open", "documentopen",
                               "document_close", "document_new", "autonew", "workbook_open", "workbook_activate", "workbook_beforeclose"})
        if (l.find("sub " + std::string(k)) != std::string::npos || l.find("function " + std::string(k)) != std::string::npos) autoexec.emplace_back(k);
    for (std::string_view ev : {"_layout(", "_painted(", "_gotfocus(", "_mousemove("})
        if (has(ev)) autoexec.push_back("ActiveX event " + std::string(ev.substr(1, ev.size() - 2)));

    std::vector<std::string> actions;
    if (has("shell(") || has("shell ") || has("wscript.shell") || has("shell.application") || has(".shellexecute")) actions.push_back("starts processes");
    if (has("urldownloadtofile") || has("xmlhttp") || has("winhttp") || has("internetexplorer.application")) actions.push_back("downloads from the network");
    if (has("adodb.stream") || has("savetofile") || (has("open ") && has("for binary"))) actions.push_back("writes files");
    if (has("virtualalloc") || has("rtlmovememory") || has("createthread") || has("enumsystemlocales")) actions.push_back("allocates and runs machine code through the Win32 API");
    if (has("winmgmts") || has("win32_process")) actions.push_back("uses WMI to create processes");
    if (has("executeexcel4macro")) actions.push_back("runs Excel 4.0 macro code");
    if (has("powershell") || has("cmd /c") || has("cmd.exe")) actions.push_back("invokes PowerShell or cmd");

    if (!autoexec.empty()) {
        std::string list;
        for (const auto& k : autoexec) list += (list.empty() ? "" : ", ") + k;
        n.add(actions.empty() ? Severity::Medium : Severity::High, "macro", "macro runs automatically when the document opens", list);
    }
    for (const auto& a : actions) n.add(Severity::High, "macro", "macro " + a);
    if (has("declare ptrsafe function") || has("declare function")) n.add(Severity::Medium, "macro", "declares Win32 API functions");
    std::size_t chr = 0;
    for (std::size_t p = l.find("chr("); p != std::string::npos; p = l.find("chr(", p + 1)) ++chr;
    for (std::size_t p = l.find("chrw("); p != std::string::npos; p = l.find("chrw(", p + 1)) ++chr;
    if (chr >= 20 || has("strreverse(") || has("callbyname")) n.add(Severity::Medium, "macro", "obfuscated strings or indirect calls (Chr/StrReverse/CallByName)");
    if (has("environ(")) n.add(Severity::Low, "macro", "reads environment variables (paths for dropped files)");
}

// Excel BIFF8 BOUNDSHEET records: macro sheets (Excel 4.0 / XLM) and hidden sheets.
void check_workbook(Node& n, std::span<const std::uint8_t> wb) {
    Reader r(wb);
    std::uint64_t p = 0;
    for (int records = 0; p + 4 <= wb.size() && records < 100000; ++records) {
        const std::uint16_t id = r.u16(p), len = r.u16(p + 2);
        if (id == 0x0085 && len >= 8 && r.has(p + 4, len)) {
            const std::uint8_t state = r.u8(p + 8), kind = r.u8(p + 9);
            const std::uint8_t nchars = r.u8(p + 10);
            std::string name;
            for (int i = 0; i < nchars && p + 12 + i < p + 4 + len; ++i) name.push_back(static_cast<char>(r.u8(p + 12 + static_cast<std::uint64_t>(i))));
            if (kind == 1) n.add(Severity::High, "macro", "Excel 4.0 (XLM) macro sheet", name);
            if (state == 2) n.add(Severity::Medium, "document", "very hidden sheet (hidden from the Excel UI)", name);
            else if (state == 1 && kind == 1) n.add(Severity::Medium, "document", "hidden macro sheet", name);
        }
        if (id == 0x000a) break;   // EOF of the globals substream
        p += 4ull + len;
    }
}

}  // namespace

void parse_ole(Analyzer& a, Node& node, std::span<const std::uint8_t> data, int depth) {
    Cfb cfb(data);
    std::size_t streams = 0;
    std::set<std::string> names;
    for (const auto& e : cfb.entries())
        if (e.type == 2) {
            ++streams;
            names.insert(Cfb::lower(e.path));
        }
    node.info.push_back({"streams", std::to_string(streams)});
    node.info.push_back({"sector size", std::to_string(cfb.sector_size())});
    auto has_stream = [&](const std::string& n) { return std::any_of(names.begin(), names.end(), [&](const std::string& x) { return x == n || x.ends_with("/" + n); }); };
    if (has_stream("worddocument")) node.description = "Word 97-2003 document (OLE2)";
    else if (has_stream("workbook") || has_stream("book")) node.description = "Excel 97-2003 workbook (OLE2)";
    else if (has_stream("powerpoint document")) node.description = "PowerPoint 97-2003 presentation (OLE2)";
    else if (has_stream("__properties_version1.0")) node.description = "Outlook message (MSG)";
    if (has_stream("encryptedpackage")) node.add(Severity::Medium, "document", "password-encrypted Office document (content cannot be inspected)");

    for (const auto& e : cfb.entries()) {
        if (e.type != 2) continue;
        const std::string ln = Cfb::lower(e.name);
        if (ln == "equation native") node.add(Severity::High, "document", "Equation Editor object (exploited by CVE-2017-11882 / CVE-2018-0802)", e.path);
        if (ln == "workbook" || ln == "book") {
            const auto wb = cfb.read(e, a.limits().max_object);
            check_workbook(node, wb);
        }
        if (e.name == "\x01Ole10Native" || ln == "?ole10native" || ln.ends_with("ole10native")) {
            // packaged file: size, flags, label, source path, unknown, temp path, data
            const auto raw = cfb.read(e, a.limits().max_object);
            Reader r(raw);
            try {
                std::uint64_t p = 6;
                const std::string label = r.cstr(p, 260);
                p += label.size() + 1;
                const std::string path = r.cstr(p, 260);
                p += path.size() + 1 + 4;
                const std::uint32_t tlen = r.u32(p);
                p += 4 + tlen;
                const std::uint32_t dlen = r.u32(p);
                const auto payload = r.bytes(p + 4, dlen);
                node.add(Severity::Medium, "document", "embedded package (Ole10Native)", label + " (" + path + ")");
                if (a.reserve_output(payload.size())) node.children.push_back(a.analyze_child(payload, "embedded: " + label, depth + 1));
            } catch (const ParseError&) {
                node.add(Severity::Low, "structure", "malformed Ole10Native stream", e.path);
            }
        }
    }

    // VBA projects: every storage that holds a "dir" stream
    for (const auto& e : cfb.entries()) {
        if (e.type != 2 || Cfb::lower(e.name) != "dir") continue;
        const std::string storage = e.path.substr(0, e.path.size() - 3);   // ".../VBA/"
        std::string dir;
        try {
            dir = ovba_decompress(cfb.read(e, 16u << 20), 16u << 20);
        } catch (const ParseError& err) {
            node.add(Severity::Low, "macro", "VBA project with an unreadable dir stream", err.what());
            continue;
        }
        Reader r({reinterpret_cast<const std::uint8_t*>(dir.data()), dir.size()});
        struct Module { std::string stream; std::uint32_t offset = 0; };
        std::vector<Module> modules;
        Module cur;
        std::uint64_t p = 0;
        while (p + 6 <= dir.size()) {
            const std::uint16_t id = r.u16(p);
            const std::uint32_t size = r.u32(p + 2);
            if (id != 0x0009 && !r.has(p + 6, size)) break;
            if (id == 0x001a) cur.stream.assign(dir.data() + p + 6, size);
            if (id == 0x0031 && size == 4) cur.offset = r.u32(p + 6);
            if (id == 0x002b) {
                modules.push_back(cur);
                cur = {};
            }
            // PROJECTVERSION: its "size" is a reserved constant 4, followed by 6 bytes of data
            p += id == 0x0009 ? 12ull : 6ull + size;
        }
        node.info.push_back({"VBA modules", std::to_string(modules.size())});
        for (const auto& m : modules) {
            const DirEntry* s = cfb.find(storage + m.stream);
            if (!s) continue;
            try {
                const auto stream = cfb.read(*s, 64u << 20);
                if (m.offset > stream.size()) throw ParseError("module offset past the stream");
                const std::string src = ovba_decompress(std::span(stream).subspan(m.offset), 32u << 20);
                if (!a.reserve_output(src.size())) break;
                Node child = a.analyze_child({reinterpret_cast<const std::uint8_t*>(src.data()), src.size()}, "VBA module " + m.stream, depth + 1);
                child.type = "vba";
                child.description = "VBA macro source";
                child.findings.clear();     // replaced by the VBA-specific analysis below
                child.indicators.clear();
                child.children.clear();
                child.info.clear();
                analyze_vba(child, src);
                child.code = src.substr(0, 256 * 1024);
                analyze_text(a, child, src, depth + 1, true);
                node.children.push_back(std::move(child));
            } catch (const ParseError& err) {
                node.add(Severity::Low, "macro", "unreadable VBA module " + m.stream, err.what());
            }
        }
        if (!modules.empty()) node.add(Severity::Medium, "macro", "document contains VBA macros");
    }
}

}  // namespace filescope
