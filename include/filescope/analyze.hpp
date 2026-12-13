#pragma once

#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace filescope {

enum class Severity { Info, Low, Medium, High };
const char* severity_name(Severity s);

struct Finding {
    Severity severity;
    std::string category;   // macro, pdf, pe, archive, document, script, ...
    std::string message;
    std::string detail;
};

struct Indicator {
    std::string kind;       // url, ipv4, email, registry, path, command
    std::string value;
};

// One analyzed object: the input file, or anything extracted from it (archive entry, OLE
// stream, VBA module source, PDF stream, embedded file, decoded command...).
struct Node {
    std::string name;
    std::string type;                 // short type id: pe, elf, zip, ooxml, ole, pdf, rtf, vba, text...
    std::string description;          // human-readable type
    std::uint64_t size = 0;
    double entropy = 0;
    std::string md5, sha1, sha256;
    std::vector<std::pair<std::string, std::string>> info;
    std::vector<Finding> findings;
    std::vector<Indicator> indicators;
    std::vector<Node> children;
    std::string code;                 // extracted source (VBA, JavaScript, decoded commands), capped

    void add(Severity s, std::string category, std::string message, std::string detail = {}) {
        findings.push_back({s, std::move(category), std::move(message), std::move(detail)});
    }
};

struct Limits {
    int max_depth = 8;                          // nesting of extracted objects
    std::uint64_t max_object = 256ull << 20;    // largest single extracted object
    std::uint64_t max_total = 1ull << 30;       // all extracted bytes together
    double max_ratio = 250.0;                   // compression ratio that counts as a bomb
    std::size_t max_entries = 20000;            // archive entries
    std::size_t max_indicators = 300;           // per node
};

// Thrown by parsers on malformed input; reported as a finding, never fatal to the analysis.
struct ParseError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

class Analyzer {
public:
    explicit Analyzer(Limits limits = {}) : limits_(limits) {}

    // Analyzes `data` without executing anything in it.
    Node analyze(std::span<const std::uint8_t> data, const std::string& name);

    // Used by the format parsers for nested objects.
    Node analyze_child(std::span<const std::uint8_t> data, const std::string& name, int depth);
    bool reserve_output(std::uint64_t bytes);   // false once max_total is exhausted
    const Limits& limits() const { return limits_; }

private:
    Limits limits_;
    std::uint64_t total_extracted_ = 0;
};

// Score and verdict over a whole tree.
struct Verdict {
    int score = 0;
    std::string label;   // "no known-bad indicators", "suspicious", "likely malicious"
};
Verdict verdict(const Node& root);

std::string report_text(const Node& root, bool color, bool show_code = false);
std::string report_json(const Node& root);

}  // namespace filescope
