#include <cstdio>
#include <functional>
#include <set>

#include "filescope/analyze.hpp"
#include "reader.hpp"

namespace filescope {
namespace {

std::string json_str(const std::string& s) {
    std::string o = "\"";
    for (unsigned char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (c < 0x20 || c >= 0x7f) {
                    char b[8];
                    std::snprintf(b, sizeof b, "\\u%04x", c);
                    o += b;
                } else {
                    o += static_cast<char>(c);
                }
        }
    }
    return o + "\"";
}

void node_json(const Node& n, std::string& o, int indent) {
    const std::string pad(indent, ' ');
    char ent[16];
    std::snprintf(ent, sizeof ent, "%.3f", n.entropy);
    o += pad + "{\n";
    o += pad + "  \"name\": " + json_str(n.name) + ",\n";
    o += pad + "  \"type\": " + json_str(n.type) + ",\n";
    o += pad + "  \"description\": " + json_str(n.description) + ",\n";
    o += pad + "  \"size\": " + std::to_string(n.size) + ",\n";
    o += pad + "  \"entropy\": " + ent + ",\n";
    o += pad + "  \"md5\": " + json_str(n.md5) + ",\n  " + pad + "\"sha1\": " + json_str(n.sha1) + ",\n  " + pad + "\"sha256\": " + json_str(n.sha256) + ",\n";
    o += pad + "  \"info\": {";
    for (std::size_t i = 0; i < n.info.size(); ++i) o += (i ? ", " : "") + json_str(n.info[i].first) + ": " + json_str(n.info[i].second);
    o += "},\n" + pad + "  \"findings\": [";
    for (std::size_t i = 0; i < n.findings.size(); ++i) {
        const auto& f = n.findings[i];
        o += std::string(i ? "," : "") + "\n" + pad + "    {\"severity\": " + json_str(severity_name(f.severity)) + ", \"category\": " + json_str(f.category) +
             ", \"message\": " + json_str(f.message) + ", \"detail\": " + json_str(f.detail) + "}";
    }
    o += std::string(n.findings.empty() ? "" : "\n" + pad + "  ") + "],\n" + pad + "  \"indicators\": [";
    for (std::size_t i = 0; i < n.indicators.size(); ++i)
        o += std::string(i ? ", " : "") + "{\"kind\": " + json_str(n.indicators[i].kind) + ", \"value\": " + json_str(n.indicators[i].value) + "}";
    o += "],\n";
    if (!n.code.empty()) o += pad + "  \"code\": " + json_str(n.code) + ",\n";
    o += pad + "  \"children\": [";
    for (std::size_t i = 0; i < n.children.size(); ++i) {
        o += i ? ",\n" : "\n";
        node_json(n.children[i], o, indent + 4);
    }
    o += std::string(n.children.empty() ? "" : "\n" + pad + "  ") + "]\n" + pad + "}";
}

struct Ctx {
    bool color;
    const char* sev_color(Severity s) const {
        if (!color) return "";
        switch (s) {
            case Severity::High: return "\033[1;31m";
            case Severity::Medium: return "\033[33m";
            case Severity::Low: return "\033[36m";
            default: return "\033[2m";
        }
    }
    const char* reset() const { return color ? "\033[0m" : ""; }
};

void findings_text(const Node& n, const std::string& path, const Ctx& c, std::string& o) {
    for (const auto& f : n.findings) {
        char sev[16];
        std::snprintf(sev, sizeof sev, "%-6s", severity_name(f.severity));
        o += "  " + std::string(c.sev_color(f.severity)) + sev + c.reset() + " " + f.message;
        if (!f.detail.empty()) o += ": " + f.detail;
        if (!path.empty()) o += "  [" + path + "]";
        o += "\n";
    }
    for (const auto& ch : n.children) findings_text(ch, path.empty() ? ch.name : path + " > " + ch.name, c, o);
}

void indicators_text(const Node& n, std::set<std::pair<std::string, std::string>>& seen, std::string& o) {
    for (const auto& i : n.indicators)
        if (seen.insert({i.kind, i.value}).second && seen.size() <= 60) {
            char k[16];
            std::snprintf(k, sizeof k, "%-9s", i.kind.c_str());
            o += "  " + std::string(k) + " " + i.value + "\n";
        }
    for (const auto& ch : n.children) indicators_text(ch, seen, o);
}

void tree_text(const Node& n, const std::string& prefix, bool last, bool root, std::string& o) {
    char line[256];
    std::snprintf(line, sizeof line, "%s (%s, %s, entropy %.2f)", n.name.c_str(), n.description.c_str(), human_size(n.size).c_str(), n.entropy);
    o += prefix + (root ? "" : (last ? "└─ " : "├─ ")) + line + "\n";
    const std::string next = prefix + (root ? "" : (last ? "   " : "│  "));
    for (std::size_t i = 0; i < n.children.size(); ++i) tree_text(n.children[i], next, i + 1 == n.children.size(), false, o);
}

}  // namespace

std::string report_json(const Node& root) {
    const Verdict v = verdict(root);
    std::string o = "{\n  \"verdict\": " + json_str(v.label) + ",\n  \"score\": " + std::to_string(v.score) + ",\n  \"root\":\n";
    node_json(root, o, 2);
    return o + "\n}\n";
}

std::string report_text(const Node& root, bool color, bool show_code) {
    const Ctx c{color};
    const Verdict v = verdict(root);
    std::string o;
    char b[512];
    std::snprintf(b, sizeof b, "%s\n  type     %s\n  size     %s, entropy %.2f\n  md5      %s\n  sha1     %s\n  sha256   %s\n", root.name.c_str(),
                  root.description.c_str(), human_size(root.size).c_str(), root.entropy, root.md5.c_str(), root.sha1.c_str(), root.sha256.c_str());
    o += b;
    for (const auto& [k, val] : root.info) o += "  " + k + ": " + val + "\n";
    const char* vc = !color ? "" : v.score >= 60 ? "\033[1;31m" : v.score >= 20 ? "\033[1;33m" : "\033[1;32m";
    o += std::string("\nverdict: ") + vc + v.label + c.reset() + " (score " + std::to_string(v.score) + "/100)\n";
    std::string f;
    findings_text(root, "", c, f);
    if (!f.empty()) o += "\nfindings:\n" + f;
    std::set<std::pair<std::string, std::string>> seen;
    std::string ind;
    indicators_text(root, seen, ind);
    if (!ind.empty()) o += "\nindicators:\n" + ind;
    if (!root.children.empty()) {
        o += "\nstructure:\n";
        std::string t;
        tree_text(root, "  ", true, true, t);
        o += t;
        // info lines of nested objects
        std::function<void(const Node&, const std::string&)> details = [&](const Node& n, const std::string& path) {
            for (const auto& ch : n.children) {
                const std::string p = path.empty() ? ch.name : path + " > " + ch.name;
                if (!ch.info.empty()) {
                    o += "\n  " + p + "\n";
                    for (const auto& [k, val] : ch.info) o += "    " + k + ": " + val + "\n";
                }
                details(ch, p);
            }
        };
        details(root, "");
    }
    if (show_code) {
        std::function<void(const Node&, const std::string&)> code = [&](const Node& n, const std::string& path) {
            if (!n.code.empty()) o += "\n----- " + path + " (" + n.description + ") -----\n" + n.code + (n.code.ends_with("\n") ? "" : "\n");
            for (const auto& ch : n.children) code(ch, path + " > " + ch.name);
        };
        code(root, root.name);
    }
    return o;
}

}  // namespace filescope
