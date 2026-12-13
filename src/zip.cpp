// ZIP archives (PKWARE APPNOTE), including OOXML / JAR / APK containers.
#include <algorithm>
#include <cctype>
#include <map>
#include <set>

#include "filescope/inflate.hpp"
#include "reader.hpp"

namespace filescope {
namespace {

struct Entry {
    std::string name;
    std::uint16_t flags = 0, method = 0;
    std::uint32_t crc = 0;
    std::uint64_t csize = 0, usize = 0, local_offset = 0;
};

std::string lower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// Office Open XML relationship files: external targets load remote content when the document
// opens (remote template injection, external OLE objects such as the MSDT "Follina" pattern).
void check_relationships(Node& node, const std::string& entry, std::string_view xml) {
    for (std::size_t p = xml.find("<Relationship "); p != std::string_view::npos; p = xml.find("<Relationship ", p + 1)) {
        const std::size_t e = xml.find('>', p);
        if (e == std::string_view::npos) break;
        const std::string_view tag = xml.substr(p, e - p);
        if (tag.find("TargetMode=\"External\"") == std::string_view::npos) continue;
        auto attr = [&](std::string_view name) -> std::string {
            const auto a = tag.find(name);
            if (a == std::string_view::npos) return {};
            const auto q = tag.find('"', a + name.size());
            const auto q2 = q == std::string_view::npos ? q : tag.find('"', q + 1);
            return q2 == std::string_view::npos ? std::string() : std::string(tag.substr(q + 1, q2 - q - 1));
        };
        const std::string target = attr("Target="), type = attr("Type=");
        const std::string lt = lower(target);
        node.indicators.push_back({"url", target});
        if (type.find("attachedTemplate") != std::string::npos)
            node.add(Severity::High, "document", "remote template injection: the document loads a template from " + target, entry);
        else if (type.find("oleObject") != std::string::npos || lt.starts_with("mhtml:") || lt.find("ms-msdt:") != std::string::npos)
            node.add(Severity::High, "document", "external OLE object loaded from " + target, entry);
        else if (lt.starts_with("http") || lt.starts_with("\\\\") || lt.starts_with("file:"))
            node.add(Severity::Low, "document", "external relationship to " + target, entry);
    }
}

}  // namespace

void parse_zip(Analyzer& a, Node& node, std::span<const std::uint8_t> data, int depth) {
    Reader r(data);
    // End of central directory: the last "PK\5\6" within the final 64 KiB + 22 bytes
    std::uint64_t eocd = UINT64_MAX;
    const std::uint64_t lo = data.size() > 65557 ? data.size() - 65557 : 0;
    if (data.size() < 22) throw ParseError("too short for a ZIP archive");
    for (std::uint64_t p = data.size() - 22;; --p) {
        if (starts_with(data, "PK\x05\x06", p)) { eocd = p; break; }
        if (p == lo) break;
    }
    if (eocd == UINT64_MAX) throw ParseError("no end-of-central-directory record");
    std::uint64_t count = r.u16(eocd + 10), cd_size = r.u32(eocd + 12), cd_off = r.u32(eocd + 16);
    // ZIP64
    if ((count == 0xffff || cd_off == 0xffffffff) && eocd >= 20 && starts_with(data, "PK\x06\x07", eocd - 20)) {
        const std::uint64_t z64 = r.u64(eocd - 20 + 8);
        if (starts_with(data, "PK\x06\x06", z64)) {
            count = r.u64(z64 + 32);
            cd_size = r.u64(z64 + 40);
            cd_off = r.u64(z64 + 48);
        }
    }
    if (count > a.limits().max_entries) {
        node.add(Severity::Medium, "archive", "archive declares " + std::to_string(count) + " entries; only the first " + std::to_string(a.limits().max_entries) + " are read");
        count = a.limits().max_entries;
    }
    if (eocd + 22 < data.size()) node.info.push_back({"trailing data", human_size(data.size() - eocd - 22)});

    std::vector<Entry> entries;
    std::uint64_t p = cd_off;
    for (std::uint64_t i = 0; i < count; ++i) {
        if (!starts_with(data, "PK\x01\x02", p)) throw ParseError("bad central directory entry " + std::to_string(i));
        Entry e;
        e.flags = r.u16(p + 8);
        e.method = r.u16(p + 10);
        e.crc = r.u32(p + 16);
        e.csize = r.u32(p + 20);
        e.usize = r.u32(p + 24);
        const std::uint16_t nlen = r.u16(p + 28), xlen = r.u16(p + 30), clen = r.u16(p + 32);
        e.local_offset = r.u32(p + 42);
        const auto name = r.bytes(p + 46, nlen);
        e.name.assign(name.begin(), name.end());
        // ZIP64 extra field
        for (std::uint64_t x = p + 46 + nlen; x + 4 <= p + 46 + nlen + xlen;) {
            const std::uint16_t id = r.u16(x), sz = r.u16(x + 2);
            if (id == 1) {
                std::uint64_t q = x + 4;
                if (e.usize == 0xffffffff && q + 8 <= x + 4 + sz) { e.usize = r.u64(q); q += 8; }
                if (e.csize == 0xffffffff && q + 8 <= x + 4 + sz) { e.csize = r.u64(q); q += 8; }
                if (e.local_offset == 0xffffffff && q + 8 <= x + 4 + sz) { e.local_offset = r.u64(q); }
            }
            x += 4 + sz;
        }
        entries.push_back(std::move(e));
        p += 46ull + nlen + xlen + clen;
    }
    (void)cd_size;

    // container flavour
    std::set<std::string> names;
    for (const auto& e : entries) names.insert(e.name);
    if (names.count("[Content_Types].xml")) {
        node.type = "ooxml";
        const bool word = std::any_of(names.begin(), names.end(), [](const std::string& n) { return n.starts_with("word/"); });
        const bool xl = std::any_of(names.begin(), names.end(), [](const std::string& n) { return n.starts_with("xl/"); });
        const bool ppt = std::any_of(names.begin(), names.end(), [](const std::string& n) { return n.starts_with("ppt/"); });
        node.description = word ? "Word document (OOXML)" : xl ? "Excel workbook (OOXML)" : ppt ? "PowerPoint presentation (OOXML)" : "Office Open XML document";
    } else if (names.count("AndroidManifest.xml") && names.count("classes.dex")) {
        node.type = "apk";
        node.description = "Android application (APK)";
    } else if (names.count("META-INF/MANIFEST.MF")) {
        node.type = "jar";
        node.description = "Java archive (JAR)";
    }
    node.info.push_back({"entries", std::to_string(entries.size())});

    // overlapping local data: several entries sharing bytes is a decompression-bomb technique
    std::vector<std::pair<std::uint64_t, std::uint64_t>> ranges;
    for (const auto& e : entries) ranges.push_back({e.local_offset, e.local_offset + 30 + e.csize});
    std::sort(ranges.begin(), ranges.end());
    for (std::size_t i = 1; i < ranges.size(); ++i)
        if (ranges[i].first < ranges[i - 1].second) {
            node.add(Severity::High, "archive", "entries overlap each other (overlapping-file zip bomb technique)");
            break;
        }

    std::uint64_t total_declared = 0;
    for (const auto& e : entries) total_declared += e.usize;
    if (total_declared > (4ull << 30) || (data.size() && static_cast<double>(total_declared) / static_cast<double>(data.size()) > a.limits().max_ratio))
        node.add(Severity::High, "archive", "decompression bomb: " + human_size(total_declared) + " declared from " + human_size(data.size()));

    bool vba = false;
    for (const auto& e : entries) {
        const std::string ln = lower(e.name);
        if (e.name.find("..") != std::string::npos && (e.name.find("../") != std::string::npos || e.name.find("..\\") != std::string::npos))
            node.add(Severity::High, "archive", "path traversal in entry name (zip slip)", e.name);
        else if (e.name.starts_with("/") || (e.name.size() > 2 && e.name[1] == ':'))
            node.add(Severity::Medium, "archive", "absolute path in entry name", e.name);
        if (e.flags & 1) {
            node.add(Severity::Medium, "archive", "encrypted entries (content cannot be inspected)", e.name);
            continue;
        }
        if (e.name.ends_with("/")) continue;
        for (std::string_view ext : {".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".hta", ".lnk", ".bat", ".cmd", ".ps1", ".iso", ".wsf", ".dll"})
            if (ln.ends_with(ext)) {
                node.add(Severity::Medium, "archive", "contains an executable or script file type", e.name);
                break;
            }
        if (ln.ends_with("vbaproject.bin")) vba = true;

        // extract
        if (!starts_with(data, "PK\x03\x04", e.local_offset)) {
            node.add(Severity::Low, "structure", "missing local header", e.name);
            continue;
        }
        const std::uint64_t body = e.local_offset + 30 + r.u16(e.local_offset + 26) + r.u16(e.local_offset + 28);
        if (!r.has(body, e.csize)) {
            node.add(Severity::Low, "structure", "entry data runs past the end of the file", e.name);
            continue;
        }
        const auto comp = r.bytes(body, e.csize);
        std::vector<std::uint8_t> out;
        const std::uint64_t limit = std::min<std::uint64_t>(a.limits().max_object, std::max<std::uint64_t>(e.usize, 1) + 1);
        if (e.method == 0) {
            out.assign(comp.begin(), comp.end());
        } else if (e.method == 8) {
            auto res = inflate_raw(comp, static_cast<std::size_t>(std::min<std::uint64_t>(limit, a.limits().max_object)));
            if (res.limit_hit) {
                node.add(Severity::High, "archive", "entry expands beyond its declared size or the size limit (bomb)", e.name);
                continue;
            }
            if (!res.ok) {
                node.add(Severity::Low, "structure", "corrupt compressed data: " + res.error, e.name);
                continue;
            }
            out = std::move(res.data);
        } else {
            node.add(Severity::Info, "archive", "compression method " + std::to_string(e.method) + " not supported", e.name);
            continue;
        }
        if (e.csize && static_cast<double>(out.size()) / static_cast<double>(e.csize) > a.limits().max_ratio && out.size() > (1u << 20))
            node.add(Severity::High, "archive", "compression ratio over " + std::to_string(static_cast<int>(a.limits().max_ratio)) + ":1 (bomb)", e.name);
        if (crc32(out) != e.crc) node.add(Severity::Low, "structure", "CRC mismatch", e.name);
        if (!a.reserve_output(out.size())) {
            node.add(Severity::Medium, "archive", "total extracted size limit reached; remaining entries skipped");
            break;
        }
        // OOXML parts with no security relevance are summarized instead of listed as children
        if (node.type == "ooxml") {
            if (ln.ends_with(".rels")) check_relationships(node, e.name, as_text(out));
            if (ln.ends_with(".xml") && (as_text(out).find("DDEAUTO") != std::string_view::npos || as_text(out).find(" DDE ") != std::string_view::npos))
                node.add(Severity::High, "document", "DDE field (runs a command when fields update)", e.name);
            const bool boring = (ln.ends_with(".xml") || ln.ends_with(".rels") || ln.ends_with(".png") || ln.ends_with(".jpeg") ||
                                 ln.ends_with(".jpg") || ln.ends_with(".emf") || ln.ends_with(".wmf"));
            if (boring) continue;
        }
        node.children.push_back(a.analyze_child(out, e.name, depth + 1));
    }
    if (vba) {
        node.add(Severity::Info, "macro", "macro project present (vbaProject.bin)");
        if (node.type == "ooxml") node.description += ", macro-enabled";
    }
}

}  // namespace filescope
