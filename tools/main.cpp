// filescope: static analysis of untrusted files. Nothing in the input is ever executed.
#include <unistd.h>

#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "filescope/analyze.hpp"

using namespace filescope;

static void usage() {
    std::fputs(
        "usage: filescope [options] <file>...\n"
        "\n"
        "Identifies the file type, hashes it, extracts nested content (archive entries, OLE streams,\n"
        "VBA macro source, PDF streams and JavaScript, embedded files, encoded commands) and\n"
        "reports suspicious traits and indicators. Nothing is executed.\n"
        "\n"
        "options:\n"
        "  --json            machine-readable report\n"
        "  --max-depth N     nesting limit for extracted objects (default 8)\n"
        "  --max-size BYTES  limit for a single extracted object (default 256 MiB)\n"
        "  --code            print extracted macro / script source\n"
        "  --no-color        plain text output\n"
        "\n"
        "exit status: 0 no known-bad indicators, 1 suspicious, 2 likely malicious, 3 error\n",
        stderr);
}

int main(int argc, char** argv) {
    Limits limits;
    bool json = false, color = ::isatty(1), show_code = false;
    std::vector<std::string> files;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--json") json = true;
        else if (a == "--no-color") color = false;
        else if (a == "--code") show_code = true;
        else if (a == "--max-depth" && i + 1 < argc) limits.max_depth = std::atoi(argv[++i]);
        else if (a == "--max-size" && i + 1 < argc) limits.max_object = std::stoull(argv[++i]);
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else files.push_back(a);
    }
    if (files.empty()) { usage(); return 3; }
    int worst = 0;
    for (const auto& f : files) {
        std::ifstream in(f, std::ios::binary);
        if (!in) {
            std::fprintf(stderr, "filescope: cannot open %s\n", f.c_str());
            worst = 3;
            continue;
        }
        const std::vector<std::uint8_t> data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        Analyzer analyzer(limits);
        const Node root = analyzer.analyze(data, f);
        std::fputs((json ? report_json(root) : report_text(root, color, show_code)).c_str(), stdout);
        if (!json && files.size() > 1) std::puts("");
        const int s = verdict(root).score;
        if (worst < 3) worst = std::max(worst, s >= 60 ? 2 : s >= 20 ? 1 : 0);
    }
    return worst;
}
