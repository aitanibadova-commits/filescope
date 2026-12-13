// Printable-string extraction, indicators (URLs, IPs, e-mails, registry keys, paths, commands)
// and pattern-based findings for scripts and binaries.
#include <algorithm>
#include <cctype>
#include <set>
#include <string>
#include <vector>

#include "filescope/analyze.hpp"
#include "reader.hpp"

namespace filescope {
namespace {

std::string lower(std::string_view s) {
    std::string o(s);
    for (auto& c : o) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return o;
}

bool icontains(std::string_view hay, std::string_view needle) {
    if (needle.size() > hay.size()) return false;
    auto it = std::search(hay.begin(), hay.end(), needle.begin(), needle.end(),
                          [](char a, char b) { return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b)); });
    return it != hay.end();
}

// Printable runs of at least `min` characters, ASCII and UTF-16LE.
std::vector<std::string> printable_runs(std::span<const std::uint8_t> d, std::size_t min, std::size_t max_total) {
    std::vector<std::string> out;
    std::size_t total = 0;
    auto printable = [](std::uint8_t c) { return (c >= 0x20 && c < 0x7f) || c == '\t'; };
    std::string cur;
    for (std::size_t i = 0; i <= d.size(); ++i) {
        if (i < d.size() && printable(d[i])) {
            cur.push_back(static_cast<char>(d[i]));
            continue;
        }
        if (cur.size() >= min) {
            total += cur.size();
            out.push_back(std::move(cur));
        }
        cur.clear();
        if (total > max_total) return out;
    }
    for (std::size_t start = 0; start < 2; ++start) {   // UTF-16LE at both alignments
        cur.clear();
        for (std::size_t i = start; i + 1 < d.size() + 1; i += 2) {
            if (i + 1 < d.size() && printable(d[i]) && d[i + 1] == 0) {
                cur.push_back(static_cast<char>(d[i]));
                continue;
            }
            if (cur.size() >= min) {
                total += cur.size();
                out.push_back(std::move(cur));
            }
            cur.clear();
            if (total > max_total) return out;
        }
    }
    return out;
}

bool url_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || std::string_view("-._~:/?#[]@!$&'()*+,;=%").find(c) != std::string_view::npos;
}

struct Collector {
    Node& node;
    std::size_t max;
    std::set<std::pair<std::string, std::string>> seen;
    void add(const std::string& kind, std::string value) {
        while (!value.empty() && std::string_view(".,;:)'\"]>").find(value.back()) != std::string_view::npos) value.pop_back();
        if (value.size() < 4 || value.size() > 512) return;
        if (node.indicators.size() >= max) return;
        if (seen.insert({kind, value}).second) node.indicators.push_back({kind, value});
    }
};

void scan_line(Collector& c, std::string_view s) {
    const std::string l = lower(s);
    // URLs
    for (std::string_view scheme : {"http://", "https://", "ftp://", "hxxp://", "hxxps://"}) {
        for (std::size_t p = l.find(scheme); p != std::string::npos; p = l.find(scheme, p + 1)) {
            std::size_t e = p + scheme.size();
            while (e < s.size() && url_char(s[e])) ++e;
            if (e > p + scheme.size() + 3) c.add("url", std::string(s.substr(p, e - p)));
        }
    }
    // IPv4 addresses
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (!std::isdigit(static_cast<unsigned char>(s[i])) || (i > 0 && (std::isdigit(static_cast<unsigned char>(s[i - 1])) || s[i - 1] == '.'))) continue;
        std::size_t j = i;
        int parts = 0;
        bool ok = true;
        while (parts < 4) {
            std::size_t k = j;
            int v = 0;
            while (k < s.size() && std::isdigit(static_cast<unsigned char>(s[k])) && k - j < 4) v = v * 10 + (s[k++] - '0');
            if (k == j || k - j > 3 || v > 255) { ok = false; break; }
            ++parts;
            j = k;
            if (parts < 4) {
                if (j >= s.size() || s[j] != '.') { ok = false; break; }
                ++j;
            }
        }
        if (!ok || parts != 4) continue;
        if (j < s.size() && (std::isdigit(static_cast<unsigned char>(s[j])) || (s[j] == '.' && j + 1 < s.size() && std::isdigit(static_cast<unsigned char>(s[j + 1]))))) continue;
        const std::string ip(s.substr(i, j - i));
        // dotted version numbers ("1.2.0.2") look like addresses: skip when every part is < 10,
        // or when the text right before it reads like a version
        bool small = true;
        for (std::size_t k = i; k < j; ++k)
            if (std::isdigit(static_cast<unsigned char>(s[k])) && k + 1 < j && std::isdigit(static_cast<unsigned char>(s[k + 1]))) small = false;
        const std::string before = lower(s.substr(i >= 9 ? i - 9 : 0, i >= 9 ? 9 : i));
        const bool versionish = before.find("version") != std::string::npos || before.ends_with("v") || before.ends_with("ver ");
        if (small || versionish) { i = j; continue; }
        if (ip != "0.0.0.0" && ip != "255.255.255.255" && !ip.starts_with("0.") && ip != "127.0.0.1") c.add("ipv4", ip);
        i = j;
    }
    // e-mail addresses
    for (std::size_t at = s.find('@'); at != std::string_view::npos; at = s.find('@', at + 1)) {
        std::size_t b = at, e = at + 1;
        while (b > 0 && (std::isalnum(static_cast<unsigned char>(s[b - 1])) || std::string_view("._%+-").find(s[b - 1]) != std::string_view::npos)) --b;
        while (e < s.size() && (std::isalnum(static_cast<unsigned char>(s[e])) || s[e] == '.' || s[e] == '-')) ++e;
        const std::string_view dom = s.substr(at + 1, e - at - 1);
        const auto dot = dom.rfind('.');
        if (b < at && dot != std::string_view::npos && dot > 0 && dom.size() - dot >= 3 && std::isalpha(static_cast<unsigned char>(dom.back())))
            c.add("email", std::string(s.substr(b, e - b)));
    }
    // registry keys
    for (std::string_view hive : {"hkey_local_machine\\", "hkey_current_user\\", "hklm\\", "hkcu\\", "software\\microsoft\\windows\\currentversion\\run"}) {
        const auto p = l.find(hive);
        if (p != std::string::npos) {
            std::size_t e = p;
            while (e < s.size() && s[e] >= 0x20 && s[e] != '"' && s[e] != '\'') ++e;
            c.add("registry", std::string(s.substr(p, e - p)));
            break;
        }
    }
    // Windows paths into user-writable or system locations
    for (std::string_view marker : {"%appdata%", "%temp%", "%tmp%", "%programdata%", "%userprofile%", "%public%", "\\appdata\\", "\\temp\\", "\\programdata\\", "\\startup\\"}) {
        const auto p = l.find(marker);
        if (p == std::string::npos) continue;
        std::size_t b = p, e = p;
        while (b > 0 && s[b - 1] != '"' && s[b - 1] != '\'' && s[b - 1] != ' ') --b;
        while (e < s.size() && s[e] != '"' && s[e] != '\'' && s[e] != ' ' && s[e] >= 0x20) ++e;
        c.add("path", std::string(s.substr(b, e - b)));
        break;
    }
    // command lines
    for (std::string_view cmd : {"powershell", "cmd.exe /c", "cmd /c", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin", "wscript",
                                 "cscript", "schtasks", "vssadmin", "bcdedit", "wmic ", "/bin/sh", "/bin/bash", "bash -i", "chmod +x", "nc -e", "curl ", "wget "}) {
        if (l.find(cmd) != std::string::npos && s.size() >= cmd.size() + 4) {
            c.add("command", std::string(s.substr(0, std::min<std::size_t>(s.size(), 300))));
            break;
        }
    }
}

std::string base64_decode(std::string_view in) {
    auto val = [](char ch) -> int {
        if (ch >= 'A' && ch <= 'Z') return ch - 'A';
        if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
        if (ch >= '0' && ch <= '9') return ch - '0' + 52;
        if (ch == '+' || ch == '-') return 62;
        if (ch == '/' || ch == '_') return 63;
        return -1;
    };
    std::string out;
    std::uint32_t acc = 0;
    int bits = 0;
    for (char ch : in) {
        const int v = val(ch);
        if (v < 0) continue;
        acc = (acc << 6) | static_cast<std::uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>((acc >> bits) & 0xff));
        }
    }
    return out;
}

// UTF-16LE text (as produced by PowerShell -EncodedCommand) to ASCII, if it looks like it.
bool utf16_to_ascii(const std::string& in, std::string& out) {
    if (in.size() < 8 || in.size() % 2) return false;
    std::size_t zeros = 0;
    for (std::size_t i = 1; i < in.size(); i += 2) zeros += in[i] == 0;
    if (zeros * 10 < (in.size() / 2) * 9) return false;
    out.clear();
    for (std::size_t i = 0; i + 1 < in.size(); i += 2) out.push_back(in[i + 1] == 0 ? in[i] : '?');
    return true;
}

bool is_b64(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '+' || c == '/' || c == '='; }

}  // namespace

void extract_indicators(Node& node, std::span<const std::uint8_t> data, std::size_t max_indicators) {
    Collector c{node, max_indicators, {}};
    for (const auto& s : printable_runs(data, 6, 64u << 20)) scan_line(c, s);
}

void scan_strings_for_findings(Node& node, std::span<const std::uint8_t> data) {
    std::set<std::string> found;
    static const std::vector<std::string> apis = {
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext",
        "SetWindowsHookEx", "GetAsyncKeyState", "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "URLDownloadToFile",
        "WinExec", "ShellExecute", "InternetOpenUrl", "CryptEncrypt", "AdjustTokenPrivileges", "MiniDumpWriteDump"};
    static const std::vector<std::string> phrases = {"vssadmin delete shadows", "bcdedit /set", "wbadmin delete", "stratum+tcp://",
                                                     "/dev/tcp/", "BEGIN RSA PRIVATE KEY", "/etc/shadow", "LD_PRELOAD", "lsass"};
    const std::size_t max = 64u << 20;
    for (const auto& s : printable_runs(data, 5, max)) {
        for (const auto& a : apis)
            if (s.find(a) != std::string::npos) found.insert(a);
        for (const auto& p : phrases)
            if (icontains(s, p)) found.insert(p);
    }
    auto has = [&](const char* x) { return found.count(x) > 0; };
    const int injection = has("VirtualAllocEx") + has("WriteProcessMemory") + has("CreateRemoteThread") + has("NtUnmapViewOfSection") +
                          has("QueueUserAPC") + has("SetThreadContext");
    if (injection >= 3) node.add(Severity::High, "behavior", "process injection APIs", "VirtualAllocEx / WriteProcessMemory / CreateRemoteThread family");
    else if (injection == 2) node.add(Severity::Medium, "behavior", "APIs used for code injection");
    if (has("SetWindowsHookEx") && has("GetAsyncKeyState")) node.add(Severity::Medium, "behavior", "keyboard hooking APIs (keylogger pattern)");
    if (has("URLDownloadToFile") && (has("WinExec") || has("ShellExecute"))) node.add(Severity::Medium, "behavior", "downloads a file and executes it (API strings)");
    if (has("vssadmin delete shadows") || has("wbadmin delete") || has("bcdedit /set"))
        node.add(Severity::High, "behavior", "deletes backups / shadow copies (ransomware pattern)");
    if (has("stratum+tcp://")) node.add(Severity::Medium, "behavior", "cryptocurrency mining pool address");
    if (has("/dev/tcp/")) node.add(Severity::High, "behavior", "bash /dev/tcp network redirection (reverse shell pattern)");
    if (has("MiniDumpWriteDump") && has("lsass")) node.add(Severity::High, "behavior", "dumps LSASS memory (credential theft)");
    if (has("IsDebuggerPresent") || has("CheckRemoteDebuggerPresent")) node.add(Severity::Info, "behavior", "debugger detection APIs");
}

void analyze_text(Analyzer& a, Node& node, std::string_view text, int depth, bool is_code) {
    extract_indicators(node, {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()}, a.limits().max_indicators);
    const std::string l = lower(text.substr(0, std::min<std::size_t>(text.size(), 8u << 20)));
    auto has = [&](std::string_view s) { return l.find(s) != std::string::npos; };

    // language guess
    std::string lang;
    if (has("invoke-expression") || has("iex ") || has("iex(") || has("new-object") || has("-encodedcommand") || has("$env:")) lang = "PowerShell";
    else if (has("wscript.shell") || (has("createobject(") && has("dim "))) lang = "VBScript";
    else if (has("activexobject") || has("wscript.createobject") || has("function(") || has("var ")) lang = "JavaScript";
    else if (has("@echo off") || has("%~dp0")) lang = "batch";
    else if (l.starts_with("#!") && (has("/sh") || has("bash"))) lang = "shell";
    else if (l.starts_with("#!") && has("python")) lang = "Python";
    if (!lang.empty() && node.type != "vba" && node.type != "javascript") {
        node.description = lang + (is_code ? " script" : " code");
        node.info.push_back({"language", lang});
    }

    const bool download = has("downloadstring") || has("downloadfile") || has("invoke-webrequest") || has("iwr ") || has("urldownloadtofile") ||
                          has("xmlhttp") || has("winhttp") || has("net.webclient") || has("curl ") || has("wget ") || has("bitsadmin /transfer");
    const bool exec = has("invoke-expression") || has("iex") || has("start-process") || has("shell(") || has(".run(") || has("| sh") ||
                      has("|sh") || has("| bash") || has("chmod +x") || has("shellexecute") || has("winexec") || has(".exec(");
    if (download && exec) node.add(Severity::High, "script", "downloads code from the network and executes it");
    else if (download) node.add(Severity::Medium, "script", "downloads data from the network");
    if (has("bash -i") && has("/dev/tcp/")) node.add(Severity::High, "script", "interactive shell over a TCP connection (reverse shell)");
    if (has("nc -e") || has("ncat -e") || (has("mkfifo") && has(" nc "))) node.add(Severity::High, "script", "netcat shell (reverse/bind shell)");
    if (has("certutil") && (has("-urlcache") || has("-decode"))) node.add(Severity::High, "script", "certutil used to download or decode a payload");
    if (has("set-mppreference") || has("add-mppreference -exclusion")) node.add(Severity::High, "script", "tampers with Microsoft Defender settings");
    if (has("vssadmin delete shadows") || has("wbadmin delete catalog")) node.add(Severity::High, "script", "deletes shadow copies / backups");
    if (has("schtasks /create") || has("currentversion\\run") || has("crontab") || has("systemctl enable")) node.add(Severity::Medium, "script", "creates persistence (scheduled task, autorun key, cron or service)");
    if (has("frombase64string") || has("atob(") || has("base64 -d")) node.add(Severity::Medium, "script", "decodes base64 at run time (obfuscation)");
    if (has("-windowstyle hidden") || has("-w hidden") || has("-nop ") || has("-noprofile")) node.add(Severity::Medium, "script", "hidden / non-interactive PowerShell invocation");

    std::size_t charcodes = 0;
    for (std::size_t p = l.find("chr("); p != std::string::npos; p = l.find("chr(", p + 1)) ++charcodes;
    for (std::size_t p = l.find("fromcharcode"); p != std::string::npos; p = l.find("fromcharcode", p + 1)) charcodes += 5;
    if (charcodes >= 25) node.add(Severity::Medium, "script", "builds strings from character codes (obfuscation)", std::to_string(charcodes) + " occurrences");

    // PowerShell -EncodedCommand: decode the UTF-16LE base64 payload and analyze it
    for (std::string_view flag : {"-encodedcommand ", "-enc ", "-ec ", "-e "}) {
        const auto p = l.find(flag);
        if (p == std::string::npos || !has("powershell")) continue;
        std::size_t b = p + flag.size(), e = b;
        while (e < text.size() && is_b64(text[e])) ++e;
        if (e - b < 16) continue;
        std::string ascii;
        if (utf16_to_ascii(base64_decode(text.substr(b, e - b)), ascii)) {
            node.add(Severity::High, "script", "PowerShell with an encoded command line", ascii.substr(0, 160));
            if (depth + 1 <= a.limits().max_depth && a.reserve_output(ascii.size())) {
                Node child = a.analyze_child({reinterpret_cast<const std::uint8_t*>(ascii.data()), ascii.size()}, "decoded -EncodedCommand", depth + 1);
                if (child.type == "text") child.description = "PowerShell code (decoded)";
                child.code = ascii.substr(0, 256 * 1024);
                node.children.push_back(std::move(child));
            }
        }
        break;
    }

    // long base64 blobs: decode and analyze when they decode to a known format
    std::size_t run = 0, blobs = 0;
    for (std::size_t i = 0; i <= text.size() && blobs < 8; ++i) {
        if (i < text.size() && is_b64(text[i])) { ++run; continue; }
        if (run >= 400) {
            const std::string bin = base64_decode(text.substr(i - run, run));
            Node probe;
            const auto span = std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(bin.data()), bin.size());
            const bool known = starts_with(span, "MZ") || starts_with(span, "\x7f" "ELF") || starts_with(span, "PK\x03\x04") ||
                               starts_with(span, "\xd0\xcf\x11\xe0") || starts_with(span, "%PDF") || starts_with(span, "\x1f\x8b");
            if (known && a.reserve_output(bin.size())) {
                node.add(Severity::Medium, "script", "embedded base64-encoded file", human_size(bin.size()));
                node.children.push_back(a.analyze_child(span, "base64 blob at offset " + std::to_string(i - run), depth + 1));
                ++blobs;
            }
        }
        run = 0;
    }
}

}  // namespace filescope
