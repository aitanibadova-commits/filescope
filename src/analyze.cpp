#include <algorithm>
#include <cstdio>

#include "filescope/analyze.hpp"
#include "filescope/hash.hpp"
#include "reader.hpp"

namespace filescope {

const char* severity_name(Severity s) {
    switch (s) {
        case Severity::Info: return "info";
        case Severity::Low: return "low";
        case Severity::Medium: return "medium";
        case Severity::High: return "high";
    }
    return "?";
}

std::string human_size(std::uint64_t n) {
    char b[32];
    if (n < 1024) std::snprintf(b, sizeof b, "%llu B", static_cast<unsigned long long>(n));
    else if (n < 1024 * 1024) std::snprintf(b, sizeof b, "%.1f KiB", static_cast<double>(n) / 1024);
    else std::snprintf(b, sizeof b, "%.1f MiB", static_cast<double>(n) / (1024 * 1024));
    return b;
}

namespace {

bool mostly_text(std::span<const std::uint8_t> d) {
    if (d.empty()) return false;
    const std::size_t n = std::min<std::size_t>(d.size(), 4096);
    std::size_t printable = 0;
    for (std::size_t i = 0; i < n; ++i) {
        const auto c = d[i];
        printable += (c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r' || c == '\t' || c >= 0x80;
    }
    return printable * 100 >= n * 95;
}

// Magic-number based type detection.
void detect(Node& n, std::span<const std::uint8_t> d) {
    auto set = [&](const char* type, const char* desc) {
        n.type = type;
        n.description = desc;
    };
    if (starts_with(d, "\x7f" "ELF")) return set("elf", "ELF executable");
    if (starts_with(d, "MZ") && d.size() >= 0x40) {
        Reader r(d);
        const std::uint32_t pe = r.u32(0x3c);
        if (r.has(pe, 4) && starts_with(d, std::string_view("PE\0\0", 4), pe)) return set("pe", "PE executable");
        return set("mz", "DOS MZ executable");
    }
    if (starts_with(d, "\xcf\xfa\xed\xfe") || starts_with(d, "\xce\xfa\xed\xfe")) return set("macho", "Mach-O executable");
    if (starts_with(d, "\xca\xfe\xba\xbe") && d.size() >= 8) {
        // Java class files share the magic: their bytes 4..7 are the version (major >= 45)
        if (d[6] == 0 && d[7] >= 45) return set("java-class", "Java class file");
        return set("macho", "Mach-O universal binary");
    }
    if (starts_with(d, "PK\x03\x04") || starts_with(d, "PK\x05\x06")) return set("zip", "ZIP archive");
    if (starts_with(d, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")) return set("ole", "OLE2 compound file");
    {
        const std::string_view head = as_text(d.subspan(0, std::min<std::size_t>(d.size(), 1024)));
        if (head.find("%PDF-") != std::string_view::npos) return set("pdf", "PDF document");
    }
    if (starts_with(d, "{\\rt")) return set("rtf", "RTF document");
    if (starts_with(d, "\x1f\x8b")) return set("gzip", "gzip data");
    if (starts_with(d, "7z\xbc\xaf\x27\x1c")) return set("7z", "7-Zip archive");
    if (starts_with(d, "Rar!\x1a\x07")) return set("rar", "RAR archive");
    if (starts_with(d, "\x89PNG\r\n\x1a\n")) return set("png", "PNG image");
    if (starts_with(d, "\xff\xd8\xff")) return set("jpeg", "JPEG image");
    if (starts_with(d, "GIF87a") || starts_with(d, "GIF89a")) return set("gif", "GIF image");
    if (starts_with(d, std::string_view("L\0\0\0\x01\x14\x02\0", 8))) return set("lnk", "Windows shortcut (LNK)");
    if (starts_with(d, "dex\n")) return set("dex", "Android DEX bytecode");
    if (starts_with(d, "#!")) return set("script", "script (shebang)");
    if (mostly_text(d)) return set("text", "text");
    set("data", "data");
}

}  // namespace

bool Analyzer::reserve_output(std::uint64_t bytes) {
    if (total_extracted_ + bytes > limits_.max_total) return false;
    total_extracted_ += bytes;
    return true;
}

Node Analyzer::analyze(std::span<const std::uint8_t> data, const std::string& name) {
    total_extracted_ = 0;
    return analyze_child(data, name, 0);
}

Node Analyzer::analyze_child(std::span<const std::uint8_t> data, const std::string& name, int depth) {
    Node n;
    n.name = name;
    n.size = data.size();
    n.entropy = entropy(data);
    n.md5 = md5_hex(data);
    n.sha1 = sha1_hex(data);
    n.sha256 = sha256_hex(data);
    detect(n, data);
    if (depth > limits_.max_depth) {
        n.add(Severity::Medium, "archive", "nesting deeper than " + std::to_string(limits_.max_depth) + " levels: not analyzed further",
              "deep nesting is used to exhaust scanners");
        return n;
    }
    try {
        if (n.type == "zip") parse_zip(*this, n, data, depth);
        else if (n.type == "ole") parse_ole(*this, n, data, depth);
        else if (n.type == "pdf") parse_pdf(*this, n, data, depth);
        else if (n.type == "pe") parse_pe(*this, n, data, depth);
        else if (n.type == "elf") parse_elf(*this, n, data, depth);
        else if (n.type == "rtf") parse_rtf(*this, n, data, depth);
        else if (n.type == "gzip") parse_gzip(*this, n, data, depth);
        else if (n.type == "text" || n.type == "script") analyze_text(*this, n, as_text(data), depth, n.type == "script");
        else if (n.type == "lnk") n.add(Severity::Medium, "document", "Windows shortcut file", "LNK files are a common phishing payload that run commands");
    } catch (const ParseError& e) {
        n.add(Severity::Low, "structure", "malformed " + n.description, e.what());
    } catch (const std::exception& e) {   // e.g. out-of-range numbers in hostile text formats
        n.add(Severity::Low, "structure", "malformed " + n.description, e.what());
    }
    // printable strings: indicators for every binary type (text types were scanned already)
    if (n.type != "text" && n.type != "script" && n.type != "vba" && n.type != "javascript") {
        extract_indicators(n, data, limits_.max_indicators);
        scan_strings_for_findings(n, data);
    }
    return n;
}

// ------------------------------------------------------------------------------------ verdict
namespace {
void collect(const Node& n, std::vector<const Finding*>& out) {
    for (const auto& f : n.findings) out.push_back(&f);
    for (const auto& c : n.children) collect(c, out);
}
}  // namespace

Verdict verdict(const Node& root) {
    std::vector<const Finding*> all;
    collect(root, all);
    // each distinct (category, message) counts once, so repeated evidence does not inflate the score
    std::vector<std::pair<std::string, Severity>> seen;
    int score = 0;
    for (const auto* f : all) {
        const std::string key = f->category + "|" + f->message;
        if (std::any_of(seen.begin(), seen.end(), [&](const auto& s) { return s.first == key; })) continue;
        seen.emplace_back(key, f->severity);
        switch (f->severity) {
            case Severity::High: score += 35; break;
            case Severity::Medium: score += 12; break;
            case Severity::Low: score += 3; break;
            case Severity::Info: break;
        }
    }
    Verdict v;
    v.score = std::min(score, 100);
    v.label = v.score >= 60 ? "likely malicious" : v.score >= 20 ? "suspicious" : "no known-bad indicators";
    return v;
}

}  // namespace filescope
