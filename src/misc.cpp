// RTF embedded objects and gzip.
#include <algorithm>
#include <cctype>

#include "filescope/inflate.hpp"
#include "reader.hpp"

namespace filescope {

void parse_rtf(Analyzer& a, Node& node, std::span<const std::uint8_t> data, int depth) {
    const std::string_view t = as_text(data);
    std::size_t objects = 0;
    for (std::size_t p = t.find("\\object"); p != std::string_view::npos; p = t.find("\\object", p + 7)) ++objects;
    if (objects) node.info.push_back({"embedded objects", std::to_string(objects)});
    if (t.find("\\objupdate") != std::string_view::npos) node.add(Severity::Medium, "document", "embedded object set to update automatically (\\objupdate)");
    for (std::size_t p = t.find("\\objclass"); p != std::string_view::npos; p = t.find("\\objclass", p + 9)) {
        std::size_t s = p + 9;
        while (s < t.size() && t[s] == ' ') ++s;
        std::size_t e = s;
        while (e < t.size() && t[e] != '}' && t[e] != '\\') ++e;
        const std::string cls(t.substr(s, e - s));
        node.info.push_back({"object class", cls});
        if (cls.find("Equation") != std::string::npos) node.add(Severity::High, "document", "Equation Editor object (exploited by CVE-2017-11882 / CVE-2018-0802)", cls);
        if (cls.find("Package") != std::string::npos) node.add(Severity::Medium, "document", "embedded package object", cls);
    }
    // \objdata: hex-encoded OLE 1.0 object; its native data is usually an OLE2 file
    int found = 0;
    for (std::size_t p = t.find("\\objdata"); p != std::string_view::npos && found < 16; p = t.find("\\objdata", p + 8)) {
        std::vector<std::uint8_t> raw;
        int hi = -1;
        for (std::size_t i = p + 8; i < t.size() && t[i] != '}'; ++i) {
            const char c = t[i];
            if (c == '\\') {   // skip control words inside the data
                while (i + 1 < t.size() && std::isalpha(static_cast<unsigned char>(t[i + 1]))) ++i;
                continue;
            }
            if (!std::isxdigit(static_cast<unsigned char>(c))) continue;
            const int v = std::isdigit(static_cast<unsigned char>(c)) ? c - '0' : std::tolower(c) - 'a' + 10;
            if (hi < 0) hi = v;
            else { raw.push_back(static_cast<std::uint8_t>(hi * 16 + v)); hi = -1; }
            if (raw.size() > a.limits().max_object) break;
        }
        if (raw.empty() || !a.reserve_output(raw.size())) continue;
        ++found;
        std::span<const std::uint8_t> payload(raw);
        // OLE 1.0 header: version, format, class name, topic, item, native data size
        try {
            Reader r(raw);
            std::uint64_t q = 8;
            const std::uint32_t cl = r.u32(q);
            const std::string cls = r.cstr(q + 4, cl);
            q += 4 + cl;
            q += 4 + r.u32(q);   // topic
            q += 4 + r.u32(q);   // item
            const std::uint32_t n = r.u32(q);
            payload = r.bytes(q + 4, n);
            if (!cls.empty()) node.info.push_back({"OLE1 class", cls});
            const bool reported = std::any_of(node.findings.begin(), node.findings.end(), [](const Finding& f) { return f.message.starts_with("Equation Editor"); });
            if (cls.find("Equation") != std::string::npos && !reported)
                node.add(Severity::High, "document", "Equation Editor object (exploited by CVE-2017-11882 / CVE-2018-0802)", cls);
        } catch (const ParseError&) {
        }
        node.children.push_back(a.analyze_child(payload, "RTF \\objdata #" + std::to_string(found), depth + 1));
    }
}

void parse_gzip(Analyzer& a, Node& node, std::span<const std::uint8_t> data, int depth) {
    Reader r(data);
    const std::uint8_t flags = r.u8(3);
    std::uint64_t p = 10;
    if (flags & 4) p += 2 + r.u16(p);
    std::string name;
    if (flags & 8) { name = r.cstr(p, 1024); p += name.size() + 1; }
    if (flags & 16) p += r.cstr(p, 65536).size() + 1;
    if (flags & 2) p += 2;
    if (p > data.size()) throw ParseError("truncated gzip header");
    auto res = inflate_raw(data.subspan(p), static_cast<std::size_t>(a.limits().max_object));
    if (res.limit_hit) {
        node.add(Severity::High, "archive", "gzip stream expands past the size limit (bomb)");
        return;
    }
    if (!res.ok) throw ParseError("corrupt gzip data: " + res.error);
    if (data.size() >= 8) {
        const std::uint32_t isize = r.u32(data.size() - 4);
        if (static_cast<std::uint32_t>(res.data.size()) != isize) node.add(Severity::Low, "structure", "gzip size field does not match the data");
    }
    if (static_cast<double>(res.data.size()) / static_cast<double>(std::max<std::size_t>(data.size(), 1)) > a.limits().max_ratio && res.data.size() > (1u << 20))
        node.add(Severity::High, "archive", "compression ratio over " + std::to_string(static_cast<int>(a.limits().max_ratio)) + ":1 (bomb)");
    if (!a.reserve_output(res.data.size())) return;
    node.children.push_back(a.analyze_child(res.data, name.empty() ? "decompressed" : name, depth + 1));
}

}  // namespace filescope
