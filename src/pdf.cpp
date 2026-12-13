// PDF documents: objects, streams (FlateDecode, ASCIIHex, ASCII85), object streams, actions,
// JavaScript and embedded files. Tolerant of malformed files, as readers are.
#include <algorithm>
#include <cctype>
#include <map>
#include <set>

#include "filescope/inflate.hpp"
#include "reader.hpp"

namespace filescope {
namespace {

bool is_ws(char c) { return c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '\f' || c == '\0'; }
bool is_delim(char c) { return is_ws(c) || std::string_view("()<>[]{}/%").find(c) != std::string_view::npos; }

struct Object {
    int num = 0, gen = 0;
    std::string dict;                 // dictionary text with #xx escapes in names decoded
    std::vector<std::uint8_t> stream; // decoded stream data (if any)
    bool has_stream = false;
    bool decoded = true;
    std::string filters;
};

// Decodes #xx escapes inside names (/J#61vaScript -> /JavaScript); reports whether any were used.
std::string normalize_names(std::string_view s, bool& escaped) {
    std::string out;
    out.reserve(s.size());
    bool in_name = false;
    for (std::size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '/') in_name = true;
        else if (is_delim(c)) in_name = false;
        if (in_name && c == '#' && i + 2 < s.size() && std::isxdigit(static_cast<unsigned char>(s[i + 1])) && std::isxdigit(static_cast<unsigned char>(s[i + 2]))) {
            out.push_back(static_cast<char>(std::stoi(std::string(s.substr(i + 1, 2)), nullptr, 16)));
            escaped = true;
            i += 2;
            continue;
        }
        out.push_back(c);
    }
    return out;
}

std::vector<std::uint8_t> ascii_hex(std::span<const std::uint8_t> in) {
    std::vector<std::uint8_t> out;
    int hi = -1;
    for (auto c : in) {
        if (c == '>') break;
        if (!std::isxdigit(c)) continue;
        const int v = std::isdigit(c) ? c - '0' : (std::tolower(c) - 'a' + 10);
        if (hi < 0) hi = v;
        else { out.push_back(static_cast<std::uint8_t>(hi * 16 + v)); hi = -1; }
    }
    if (hi >= 0) out.push_back(static_cast<std::uint8_t>(hi * 16));
    return out;
}

std::vector<std::uint8_t> ascii85(std::span<const std::uint8_t> in) {
    std::vector<std::uint8_t> out;
    std::uint32_t acc = 0;
    int n = 0;
    for (std::size_t i = 0; i < in.size(); ++i) {
        const auto c = in[i];
        if (c == '~') break;
        if (is_ws(static_cast<char>(c))) continue;
        if (c == 'z' && n == 0) { out.insert(out.end(), 4, 0); continue; }
        if (c < '!' || c > 'u') continue;
        acc = acc * 85 + (c - '!');
        if (++n == 5) {
            for (int k = 3; k >= 0; --k) out.push_back(static_cast<std::uint8_t>(acc >> (8 * k)));
            acc = 0;
            n = 0;
        }
    }
    if (n > 1) {
        for (int k = n; k < 5; ++k) acc = acc * 85 + 84;
        for (int k = 3; k >= 5 - n; --k) out.push_back(static_cast<std::uint8_t>(acc >> (8 * k)));
    }
    return out;
}

// Value after a key in a dictionary: "/Key value" -> value token (or array / dict text)
std::string dict_value(const std::string& dict, std::string_view key) {
    std::size_t p = 0;
    while ((p = dict.find(key, p)) != std::string::npos) {
        const std::size_t after = p + key.size();
        if (after < dict.size() && !is_delim(dict[after])) { p = after; continue; }   // "/Length" vs "/Length1"
        std::size_t s = after;
        while (s < dict.size() && is_ws(dict[s])) ++s;
        if (s >= dict.size()) return {};
        if (dict[s] == '[') return dict.substr(s, dict.find(']', s) == std::string::npos ? std::string::npos : dict.find(']', s) - s + 1);
        std::size_t e = s + 1;
        while (e < dict.size() && !is_delim(dict[e])) ++e;
        // "N G R" indirect reference
        std::size_t q = e;
        while (q < dict.size() && is_ws(dict[q])) ++q;
        std::size_t q2 = q;
        while (q2 < dict.size() && std::isdigit(static_cast<unsigned char>(dict[q2]))) ++q2;
        std::size_t q3 = q2;
        while (q3 < dict.size() && is_ws(dict[q3])) ++q3;
        if (q2 > q && q3 < dict.size() && dict[q3] == 'R' && std::isdigit(static_cast<unsigned char>(dict[s]))) return dict.substr(s, q3 - s + 1);
        return dict.substr(s, e - s);
    }
    return {};
}

// PDF string literal "(...)" starting at `p` (balanced parentheses, escapes) or hex "<...>".
std::string pdf_string(const std::string& s, std::size_t p) {
    std::string out;
    if (p >= s.size()) return out;
    if (s[p] == '<') {
        const auto b = ascii_hex({reinterpret_cast<const std::uint8_t*>(s.data()) + p + 1, s.size() - p - 1});
        if (b.size() >= 2 && b[0] == 0xfe && b[1] == 0xff)
            for (std::size_t i = 3; i < b.size(); i += 2) out.push_back(static_cast<char>(b[i]));
        else out.assign(b.begin(), b.end());
        return out;
    }
    if (s[p] != '(') return out;
    int depth = 0;
    for (std::size_t i = p; i < s.size(); ++i) {
        char c = s[i];
        if (c == '\\' && i + 1 < s.size()) {
            const char n = s[++i];
            switch (n) {
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case '\r': case '\n': break;
                default:
                    if (n >= '0' && n <= '7') {
                        int v = n - '0', k = 1;
                        while (k < 3 && i + 1 < s.size() && s[i + 1] >= '0' && s[i + 1] <= '7') { v = v * 8 + (s[++i] - '0'); ++k; }
                        out.push_back(static_cast<char>(v));
                    } else {
                        out.push_back(n);
                    }
            }
            continue;
        }
        if (c == '(') { if (depth++ > 0) out.push_back(c); continue; }
        if (c == ')') { if (--depth == 0) break; out.push_back(c); continue; }
        out.push_back(c);
    }
    return out;
}

// Decodes a stream through its filter chain; unsupported filters leave the data encoded.
bool decode_stream(Analyzer& a, Object& o, std::span<const std::uint8_t> raw) {
    std::vector<std::uint8_t> cur(raw.begin(), raw.end());
    std::string f = dict_value(o.dict, "/Filter");
    o.filters = f;
    std::vector<std::string> names;
    for (std::size_t p = f.find('/'); p != std::string::npos; p = f.find('/', p + 1)) {
        std::size_t e = p + 1;
        while (e < f.size() && !is_delim(f[e])) ++e;
        names.push_back(f.substr(p, e - p));
    }
    for (const auto& n : names) {
        if (n == "/FlateDecode" || n == "/Fl") {
            auto r = inflate_zlib(cur, static_cast<std::size_t>(a.limits().max_object));
            if (!r.ok && !r.limit_hit && !r.data.empty()) r.ok = true;   // tolerate truncated streams
            if (r.limit_hit) return false;
            if (!r.ok) {
                // some writers omit the zlib header
                r = inflate_raw(cur, static_cast<std::size_t>(a.limits().max_object));
                if (!r.ok && r.data.empty()) return false;
            }
            cur = std::move(r.data);
        } else if (n == "/ASCIIHexDecode" || n == "/AHx") {
            cur = ascii_hex(cur);
        } else if (n == "/ASCII85Decode" || n == "/A85") {
            cur = ascii85(cur);
        } else {
            o.decoded = false;   // image codecs and LZW are left alone
            break;
        }
    }
    o.stream = std::move(cur);
    return true;
}

}  // namespace

void parse_pdf(Analyzer& a, Node& node, std::span<const std::uint8_t> data, int depth) {
    const std::string text(as_text(data));
    const auto header = text.find("%PDF-");
    if (header != std::string::npos) {
        node.info.push_back({"version", text.substr(header + 5, 3)});
        if (header > 0) node.add(Severity::Low, "pdf", "PDF header is not at the start of the file (polyglot)", "offset " + std::to_string(header));
    }
    std::size_t eofs = 0;
    for (std::size_t p = text.find("%%EOF"); p != std::string::npos; p = text.find("%%EOF", p + 5)) ++eofs;
    if (eofs > 1) node.info.push_back({"incremental updates", std::to_string(eofs - 1)});

    // objects: "<num> <gen> obj ... endobj"
    std::map<int, Object> objects;
    bool escaped_names = false;
    std::size_t count = 0;
    for (std::size_t p = text.find("obj"); p != std::string::npos && count < 200000; p = text.find("obj", p + 3)) {
        if (p >= 3 && text.compare(p - 3, 3, "end") == 0) continue;
        if (p + 3 < text.size() && !is_delim(text[p + 3])) continue;
        std::size_t q = p;
        while (q > 0 && is_ws(text[q - 1])) --q;
        std::size_t g = q;
        while (g > 0 && std::isdigit(static_cast<unsigned char>(text[g - 1]))) --g;
        if (g == q) continue;
        std::size_t q2 = g;
        while (q2 > 0 && is_ws(text[q2 - 1])) --q2;
        std::size_t n = q2;
        while (n > 0 && std::isdigit(static_cast<unsigned char>(text[n - 1]))) --n;
        if (n == q2 || q2 == g || q - g > 6 || q2 - n > 10) continue;
        Object o;
        o.num = std::stoi(text.substr(n, q2 - n));
        o.gen = std::stoi(text.substr(g, q - g));
        const std::size_t body = p + 3;
        std::size_t end = text.find("endobj", body);
        if (end == std::string::npos) end = text.size();
        std::size_t s = text.find("stream", body);
        if (s != std::string::npos && s < end && (s < 3 || text.compare(s - 3, 3, "end") != 0)) {
            o.dict = normalize_names(std::string_view(text).substr(body, s - body), escaped_names);
            std::size_t start = s + 6;
            if (start < text.size() && text[start] == '\r') ++start;
            if (start < text.size() && text[start] == '\n') ++start;
            std::size_t len = std::string::npos;
            const std::string lv = dict_value(o.dict, "/Length");
            if (!lv.empty() && lv.back() != 'R' && std::isdigit(static_cast<unsigned char>(lv[0]))) len = std::stoull(lv.substr(0, 12));
            const std::size_t es = text.find("endstream", start);
            if (len == std::string::npos || start + len > text.size() || (es != std::string::npos && start + len > es + 2))
                len = (es == std::string::npos ? text.size() : es) - start;
            o.has_stream = true;
            if (!decode_stream(a, o, data.subspan(start, len)))
                node.add(Severity::Medium, "pdf", "stream that does not decode or expands past the size limit", "object " + std::to_string(o.num));
            end = text.find("endobj", start + len);
            if (end == std::string::npos) end = text.size();
        } else {
            o.dict = normalize_names(std::string_view(text).substr(body, end - body), escaped_names);
        }
        ++count;
        objects[o.num] = std::move(o);
        p = end;
    }
    node.info.push_back({"objects", std::to_string(objects.size())});

    // object streams hold more objects: scan their decoded text as dictionaries too
    std::vector<std::string> dicts;
    std::size_t objstm = 0;
    for (auto& [num, o] : objects) {
        dicts.push_back(o.dict);
        if (o.dict.find("/ObjStm") != std::string::npos && o.has_stream) {
            ++objstm;
            dicts.push_back(normalize_names(as_text(o.stream), escaped_names));
        }
    }
    if (objstm) node.info.push_back({"object streams", std::to_string(objstm)});
    if (escaped_names) node.add(Severity::Medium, "pdf", "names obfuscated with #xx escapes (e.g. /J#61vaScript)");

    std::map<std::string, int> keys;
    for (const auto& d : dicts)
        for (std::string_view k : {"/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/URI", "/SubmitForm", "/GoToR", "/GoToE",
                                   "/RichMedia", "/XFA", "/AcroForm", "/Encrypt", "/ImportData"})
            for (std::size_t p = d.find(k); p != std::string::npos; p = d.find(k, p + 1))
                if (p + k.size() >= d.size() || is_delim(d[p + k.size()])) ++keys[std::string(k)];
    std::string summary;
    for (const auto& [k, n] : keys) summary += (summary.empty() ? "" : " ") + k + "=" + std::to_string(n);
    if (!summary.empty()) node.info.push_back({"keywords", summary});

    const bool js = keys.count("/JavaScript") || keys.count("/JS");
    const bool auto_action = keys.count("/OpenAction") || keys.count("/AA");
    if (js && auto_action) node.add(Severity::High, "pdf", "JavaScript that runs automatically (OpenAction / AA)");
    else if (js) node.add(Severity::Medium, "pdf", "contains JavaScript");
    if (keys.count("/Launch")) node.add(Severity::High, "pdf", "Launch action (opens files or runs programs)");
    if (keys.count("/EmbeddedFile")) node.add(Severity::Medium, "pdf", "embedded files");
    if (keys.count("/SubmitForm") || keys.count("/ImportData")) node.add(Severity::Low, "pdf", "form submission / data import actions");
    if (keys.count("/GoToR") || keys.count("/GoToE")) node.add(Severity::Low, "pdf", "actions that open other documents");
    if (keys.count("/RichMedia")) node.add(Severity::Medium, "pdf", "RichMedia (Flash) content");
    if (keys.count("/XFA")) node.add(Severity::Low, "pdf", "XFA forms (scriptable)");
    if (keys.count("/Encrypt")) node.info.push_back({"encrypted", "yes"});

    // URIs
    for (const auto& d : dicts)
        for (std::size_t p = d.find("/URI"); p != std::string::npos; p = d.find("/URI", p + 4)) {
            std::size_t s = p + 4;
            while (s < d.size() && is_ws(d[s])) ++s;
            if (s < d.size() && (d[s] == '(' || d[s] == '<')) {
                const std::string u = pdf_string(d, s);
                if (!u.empty() && node.indicators.size() < a.limits().max_indicators) node.indicators.push_back({"url", u});
            }
        }

    // JavaScript code: /JS (string) or /JS n 0 R (stream)
    int js_count = 0;
    auto add_js = [&](const std::string& code, const std::string& where) {
        if (code.empty() || js_count >= 32 || !a.reserve_output(code.size())) return;
        ++js_count;
        Node child = a.analyze_child({reinterpret_cast<const std::uint8_t*>(code.data()), code.size()}, "JavaScript in " + where, depth + 1);
        child.type = "javascript";
        child.code = code.substr(0, 256 * 1024);
        child.description = "PDF JavaScript";
        std::string l = code;
        for (auto& c : l) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        for (std::string_view api : {"util.printf", "collab.geticon", "collab.collectemailinfo", "spell.customdictionaryopen", "media.newplayer",
                                     "getannots", "this.exportdataobject", "app.launchurl", "app.openfdf"})
            if (l.find(api) != std::string::npos) child.add(Severity::High, "pdf", "calls an API used by known exploits or droppers", std::string(api));
        if (l.find("eval(") != std::string::npos || l.find("unescape(") != std::string::npos || l.find("fromcharcode") != std::string::npos)
            child.add(Severity::Medium, "pdf", "dynamically built or decoded script (eval / unescape / fromCharCode)");
        if (l.find("%u9090") != std::string::npos || l.find("%u0c0c") != std::string::npos)
            child.add(Severity::High, "pdf", "heap-spray pattern (%u9090 / %u0c0c)");
        node.children.push_back(std::move(child));
    };
    for (const auto& [num, o] : objects) {
        for (std::size_t p = o.dict.find("/JS"); p != std::string::npos; p = o.dict.find("/JS", p + 3)) {
            if (p + 3 < o.dict.size() && !is_delim(o.dict[p + 3])) continue;
            std::size_t s = p + 3;
            while (s < o.dict.size() && is_ws(o.dict[s])) ++s;
            if (s < o.dict.size() && (o.dict[s] == '(' || o.dict[s] == '<')) {
                add_js(pdf_string(o.dict, s), "object " + std::to_string(num));
            } else {
                const std::string ref = dict_value(o.dict, "/JS");
                if (!ref.empty() && ref.back() == 'R') {
                    const int target = std::atoi(ref.c_str());
                    auto it = objects.find(target);
                    if (it != objects.end() && it->second.has_stream && it->second.decoded)
                        add_js(std::string(as_text(it->second.stream)), "object " + std::to_string(target));
                }
            }
        }
    }

    // embedded files: analyze their decoded contents
    for (const auto& [num, o] : objects) {
        if (!o.has_stream || o.dict.find("/EmbeddedFile") == std::string::npos || !o.decoded) continue;
        if (!a.reserve_output(o.stream.size())) break;
        node.children.push_back(a.analyze_child(o.stream, "embedded file (object " + std::to_string(num) + ")", depth + 1));
    }
}

}  // namespace filescope
