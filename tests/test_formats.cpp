// End-to-end analysis of the generated fixtures (tools/make_fixtures.py).
#include <algorithm>
#include <fstream>
#include <functional>
#include <iterator>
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

Node run(const std::string& name) {
    Analyzer a;
    return a.analyze(slurp(name), name);
}

bool has_finding(const Node& n, Severity s, const std::string& text) {
    for (const auto& f : n.findings)
        if (f.severity == s && (f.message.find(text) != std::string::npos || f.detail.find(text) != std::string::npos)) return true;
    return std::any_of(n.children.begin(), n.children.end(), [&](const Node& c) { return has_finding(c, s, text); });
}

bool has_indicator(const Node& n, const std::string& value) {
    for (const auto& i : n.indicators)
        if (i.value == value) return true;
    return std::any_of(n.children.begin(), n.children.end(), [&](const Node& c) { return has_indicator(c, value); });
}

const Node* find_type(const Node& n, const std::string& type) {
    if (n.type == type) return &n;
    for (const auto& c : n.children)
        if (const Node* f = find_type(c, type)) return f;
    return nullptr;
}

}  // namespace

TEST(ole_macro_source_is_extracted) {
    const Node n = run("macro.doc");
    CHECK_EQ(n.type, std::string("ole"));
    CHECK(n.description.find("Word 97-2003") != std::string::npos);
    const Node* vba = find_type(n, "vba");
    CHECK(vba != nullptr);
    if (vba) {
        CHECK_EQ(vba->size, static_cast<std::uint64_t>(slurp("ovba_text.bin").size()));   // exact source recovered
        CHECK(has_finding(*vba, Severity::High, "runs automatically"));
        CHECK(has_finding(*vba, Severity::High, "starts processes"));
    }
    CHECK_EQ(verdict(n).label, std::string("likely malicious"));
}

TEST(ooxml_with_vba_project) {
    const Node n = run("macro.docm");
    CHECK_EQ(n.type, std::string("ooxml"));
    CHECK(n.description.find("macro-enabled") != std::string::npos);
    CHECK(find_type(n, "vba") != nullptr);
}

TEST(remote_template_injection) {
    const Node n = run("template-injection.docx");
    CHECK(has_finding(n, Severity::High, "remote template injection"));
    CHECK(has_indicator(n, "http://template.example.com/invoice.dotm"));
}

TEST(pdf_javascript_embedded_file_and_encoded_powershell) {
    const Node n = run("javascript.pdf");
    CHECK(has_finding(n, Severity::Medium, "#xx escapes"));
    CHECK(has_finding(n, Severity::High, "runs automatically"));
    const Node* js = find_type(n, "javascript");
    CHECK(js != nullptr);
    if (js) CHECK(has_finding(*js, Severity::Medium, "eval"));
    // embedded file -> -EncodedCommand decoded -> download-and-execute
    CHECK(has_finding(n, Severity::High, "encoded command"));
    CHECK(has_finding(n, Severity::High, "downloads code from the network and executes it"));
    CHECK(has_indicator(n, "http://example.com/a.ps1"));
    CHECK(has_indicator(n, "http://phish.example.com/login"));
}

TEST(clean_pdf_is_clean) {
    const Node n = run("clean.pdf");
    CHECK_EQ(verdict(n).score, 0);
}

TEST(zip_bomb_is_detected_without_expanding_it) {
    Limits l;
    l.max_object = 4 << 20;   // smaller than the 20 MiB entry
    Analyzer a(l);
    const Node n = a.analyze(slurp("bomb.zip"), "bomb.zip");
    CHECK(has_finding(n, Severity::High, "decompression bomb"));
    CHECK(has_finding(n, Severity::High, "bomb"));
    CHECK(n.children.empty());   // the oversized entry was never fully extracted
}

TEST(zip_slip_and_nested_archives) {
    CHECK(has_finding(run("zipslip.zip"), Severity::High, "../../../etc/cron.d/job"));
    const Node n = run("nested.zip");
    const Node* inner = nullptr;
    for (const auto& c : n.children)
        if (c.name == "docs/inner.zip") inner = &c;
    CHECK(inner != nullptr);
    if (inner) CHECK(!inner->children.empty() && inner->children[0].name == "install.sh");
    CHECK(has_finding(n, Severity::High, "downloads code"));
}

TEST(rtf_equation_editor_object) {
    const Node n = run("equation.rtf");
    CHECK_EQ(n.type, std::string("rtf"));
    CHECK(has_finding(n, Severity::High, "Equation Editor"));
    CHECK(find_type(n, "ole") != nullptr);   // the OLE2 object inside \objdata was parsed
}

TEST(pe_imports_and_packing) {
    const Node n = run("injector.exe");
    CHECK_EQ(n.type, std::string("pe"));
    CHECK(n.description.find("x86-64") != std::string::npos);
    CHECK(has_finding(n, Severity::Medium, "packer section name"));
    CHECK(has_finding(n, Severity::Medium, "writable and executable"));
    CHECK(has_finding(n, Severity::High, "process injection"));
    bool imports = false;
    for (const auto& [k, v] : n.info) imports |= k == "imports" && v == "1 DLLs, 6 functions";
    CHECK(imports);
}

TEST(system_binaries_look_clean) {
    for (const char* path : {"/bin/ls", "/bin/sh"}) {
        std::ifstream in(path, std::ios::binary);
        std::vector<std::uint8_t> d{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
        if (d.empty()) continue;
        Analyzer a;
        const Node n = a.analyze(d, path);
        CHECK_EQ(n.type, std::string("elf"));
        CHECK(verdict(n).score < 20);
    }
}

TEST(json_report_is_well_formed_enough) {
    const std::string j = report_json(run("macro.docm"));
    CHECK(j.find("\"verdict\": \"likely malicious\"") != std::string::npos);
    CHECK_EQ(std::count(j.begin(), j.end(), '{'), std::count(j.begin(), j.end(), '}'));
    CHECK_EQ(std::count(j.begin(), j.end(), '['), std::count(j.begin(), j.end(), ']'));
}
