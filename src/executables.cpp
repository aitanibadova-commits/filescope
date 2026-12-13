// PE (Windows) and ELF (Linux) executables: headers, sections, imports and packing signs.
#include <algorithm>
#include <cstdio>
#include <ctime>
#include <set>

#include "filescope/hash.hpp"
#include "reader.hpp"

namespace filescope {
namespace {

std::string hex(std::uint64_t v) {
    char b[24];
    std::snprintf(b, sizeof b, "0x%llx", static_cast<unsigned long long>(v));
    return b;
}

struct Section {
    std::string name;
    std::uint32_t vsize, va, rawsize, rawptr, flags;
};

}  // namespace

void parse_pe(Analyzer&, Node& node, std::span<const std::uint8_t> data, int) {
    Reader r(data);
    const std::uint32_t pe = r.u32(0x3c);
    const std::uint16_t machine = r.u16(pe + 4), nsec = r.u16(pe + 6), optsize = r.u16(pe + 20), ch = r.u16(pe + 22);
    const std::uint32_t timestamp = r.u32(pe + 8);
    const std::uint64_t opt = pe + 24;
    const std::uint16_t magic = r.u16(opt);
    const bool pe64 = magic == 0x20b;
    if (magic != 0x10b && magic != 0x20b) throw ParseError("unknown optional header magic");
    const std::uint32_t entry = r.u32(opt + 16);
    const std::uint64_t image_base = pe64 ? r.u64(opt + 24) : r.u32(opt + 28);
    const std::uint16_t subsystem = r.u16(opt + 68);
    const std::uint32_t ndirs = std::min<std::uint32_t>(r.u32(opt + (pe64 ? 108 : 92)), 16);
    const std::uint64_t dirs = opt + (pe64 ? 112 : 96);
    auto dir = [&](int i) -> std::pair<std::uint32_t, std::uint32_t> {
        if (static_cast<std::uint32_t>(i) >= ndirs) return {0, 0};
        return {r.u32(dirs + 8ull * i), r.u32(dirs + 8ull * i + 4)};
    };

    const char* mach = machine == 0x14c ? "x86" : machine == 0x8664 ? "x86-64" : machine == 0xaa64 ? "ARM64" : machine == 0x1c4 ? "ARMv7" : "other";
    node.description = std::string(ch & 0x2000 ? "PE DLL" : "PE executable") + " (" + mach + (pe64 ? ", PE32+" : ", PE32") + ")";
    node.info.push_back({"machine", mach});
    node.info.push_back({"subsystem", subsystem == 2 ? "Windows GUI" : subsystem == 3 ? "console" : subsystem == 1 ? "native (driver)" : std::to_string(subsystem)});
    node.info.push_back({"entry point", hex(entry)});
    node.info.push_back({"image base", hex(image_base)});
    if (timestamp) {
        const std::time_t t = timestamp;
        char b[32];
        std::strftime(b, sizeof b, "%Y-%m-%d %H:%M:%S UTC", std::gmtime(&t));
        node.info.push_back({"compile time", b});
    }

    std::vector<Section> secs;
    const std::uint64_t sh = opt + optsize;
    for (std::uint16_t i = 0; i < nsec && i < 96; ++i) {
        const std::uint64_t s = sh + 40ull * i;
        Section sec;
        sec.name = r.cstr(s, 8);
        sec.vsize = r.u32(s + 8);
        sec.va = r.u32(s + 12);
        sec.rawsize = r.u32(s + 16);
        sec.rawptr = r.u32(s + 20);
        sec.flags = r.u32(s + 36);
        secs.push_back(sec);
    }
    auto rva_to_off = [&](std::uint32_t rva) -> std::uint64_t {
        for (const auto& s : secs)
            if (rva >= s.va && rva < static_cast<std::uint64_t>(s.va) + std::max(s.vsize, s.rawsize)) return static_cast<std::uint64_t>(s.rawptr) + (rva - s.va);
        return rva;   // headers
    };

    static const std::set<std::string> packers = {"UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".MPRESS1", ".MPRESS2", ".petite", ".nsp0", ".nsp1",
                                                  ".themida", ".vmp0", ".vmp1", ".enigma1", ".enigma2", "PEC2", ".packed", ".perplex", "kkrunchy"};
    std::string sect_info;
    std::uint64_t end_of_sections = 0;
    const Section* entry_sec = nullptr;
    for (const auto& s : secs) {
        double e = 0;
        if (r.has(s.rawptr, s.rawsize)) e = entropy(r.bytes(s.rawptr, s.rawsize));
        char b[96];
        std::snprintf(b, sizeof b, "%s%s %s%s%s %.2f", sect_info.empty() ? "" : ", ", s.name.c_str(), (s.flags & 0x40000000) ? "r" : "-",
                      (s.flags & 0x80000000) ? "w" : "-", (s.flags & 0x20000000) ? "x" : "-", e);
        sect_info += b;
        end_of_sections = std::max<std::uint64_t>(end_of_sections, static_cast<std::uint64_t>(s.rawptr) + s.rawsize);
        if (entry >= s.va && entry < static_cast<std::uint64_t>(s.va) + std::max(s.vsize, s.rawsize)) entry_sec = &s;
        if ((s.flags & 0x80000000) && (s.flags & 0x20000000)) node.add(Severity::Medium, "pe", "section is both writable and executable", s.name);
        if (packers.count(s.name)) node.add(Severity::Medium, "pe", "packer section name", s.name);
        if ((s.flags & 0x20000000) && e > 7.2 && s.rawsize > 1024) node.add(Severity::Medium, "pe", "executable section with very high entropy (packed or encrypted)", s.name);
        if (s.rawsize == 0 && s.vsize > 0x10000 && (s.flags & 0x20000000)) node.add(Severity::Low, "pe", "executable section with no file data (filled at run time)", s.name);
    }
    node.info.push_back({"sections", sect_info});
    if (!entry_sec && entry) node.add(Severity::Medium, "pe", "entry point outside every section");
    else if (entry_sec && !(entry_sec->flags & 0x20000000)) node.add(Severity::Medium, "pe", "entry point in a non-executable section", entry_sec->name);

    // imports
    const auto imp_rva = dir(1).first;
    std::size_t dll_count = 0, func_count = 0;
    std::string dll_list;
    std::set<std::string> funcs;
    if (imp_rva) {
        std::uint64_t d = rva_to_off(imp_rva);
        for (int i = 0; i < 1024 && r.has(d, 20); ++i, d += 20) {
            const std::uint32_t oft = r.u32(d), name = r.u32(d + 12), ft = r.u32(d + 16);
            if (!oft && !name && !ft) break;
            const std::string dll = r.cstr(rva_to_off(name), 128);
            ++dll_count;
            if (dll_list.size() < 600) dll_list += (dll_list.empty() ? "" : ", ") + dll;
            std::uint64_t t = rva_to_off(oft ? oft : ft);
            for (int k = 0; k < 4096 && r.has(t, pe64 ? 8 : 4); ++k, t += pe64 ? 8 : 4) {
                const std::uint64_t thunk = pe64 ? r.u64(t) : r.u32(t);
                if (!thunk) break;
                ++func_count;
                const bool ordinal = pe64 ? (thunk >> 63) : (thunk >> 31);
                if (!ordinal) funcs.insert(r.cstr(rva_to_off(static_cast<std::uint32_t>(thunk)) + 2, 128));
            }
        }
    }
    node.info.push_back({"imports", std::to_string(dll_count) + " DLLs, " + std::to_string(func_count) + " functions"});
    if (!dll_list.empty()) node.info.push_back({"imported DLLs", dll_list});
    const bool dynload = funcs.count("LoadLibraryA") || funcs.count("LoadLibraryW") || funcs.count("LoadLibraryExA") || funcs.count("LoadLibraryExW");
    if (func_count > 0 && func_count < 12 && dynload && funcs.count("GetProcAddress"))
        node.add(Severity::Medium, "pe", "imports almost nothing but LoadLibrary/GetProcAddress (resolves APIs at run time)");
    if (func_count == 0 && !(ch & 0x2000) && dir(14).first == 0) node.add(Severity::Medium, "pe", "no import table (packed or manually resolved APIs)");

    if (dir(9).first) node.add(Severity::Low, "pe", "TLS callbacks (code that runs before the entry point)");
    if (dir(4).first) node.info.push_back({"signature", "Authenticode signature present (not verified)"});
    if (dir(14).first) node.info.push_back({".NET", "CLR header present (managed code)"});
    const std::uint64_t overlay_end = dir(4).first ? dir(4).first : data.size();
    if (end_of_sections && end_of_sections < overlay_end && overlay_end <= data.size()) {
        const auto overlay = data.subspan(end_of_sections, overlay_end - end_of_sections);
        if (overlay.size() >= 512) {
            const double e = entropy(overlay);
            char b[64];
            std::snprintf(b, sizeof b, "%s, entropy %.2f", human_size(overlay.size()).c_str(), e);
            node.info.push_back({"overlay", b});
            if (e > 7.5 && overlay.size() > 64 * 1024) node.add(Severity::Low, "pe", "large high-entropy overlay (appended encrypted or compressed data)");
        }
    }
}

void parse_elf(Analyzer&, Node& node, std::span<const std::uint8_t> data, int) {
    Reader r(data);
    const bool is64 = r.u8(4) == 2;
    if (r.u8(5) != 1) throw ParseError("big-endian ELF is not supported");
    const std::uint16_t type = r.u16(16), machine = r.u16(18);
    const std::uint64_t entry = is64 ? r.u64(24) : r.u32(24);
    const std::uint64_t phoff = is64 ? r.u64(32) : r.u32(28), shoff = is64 ? r.u64(40) : r.u32(32);
    const std::uint16_t phentsize = r.u16(is64 ? 54 : 42), phnum = r.u16(is64 ? 56 : 44), shnum = r.u16(is64 ? 60 : 48);
    const char* mach = machine == 62 ? "x86-64" : machine == 3 ? "x86" : machine == 183 ? "AArch64" : machine == 40 ? "ARM" : machine == 8 ? "MIPS" : "other";
    const char* kind = type == 2 ? "executable" : type == 3 ? "shared object / PIE" : type == 1 ? "relocatable object" : type == 4 ? "core dump" : "other";
    node.description = std::string("ELF ") + kind + " (" + mach + ", " + (is64 ? "64-bit" : "32-bit") + ")";
    node.info.push_back({"entry point", hex(entry)});
    bool dynamic = false;
    for (std::uint16_t i = 0; i < phnum && i < 256; ++i) {
        const std::uint64_t ph = phoff + static_cast<std::uint64_t>(i) * phentsize;
        const std::uint32_t pt = r.u32(ph);
        const std::uint32_t flags = is64 ? r.u32(ph + 4) : r.u32(ph + 24);
        if (pt == 3) {
            const std::uint64_t off = is64 ? r.u64(ph + 8) : r.u32(ph + 4);
            node.info.push_back({"interpreter", r.cstr(off, 256)});
            dynamic = true;
        }
        if (pt == 1 && (flags & 7) == 7) node.add(Severity::Medium, "elf", "loadable segment that is writable and executable");
        if (pt == 0x6474e551 && (flags & 1)) node.add(Severity::Low, "elf", "executable stack");
    }
    node.info.push_back({"linking", dynamic ? "dynamic" : type == 3 ? "shared library (no interpreter)" : "static"});
    if (shnum == 0 || shoff == 0) node.add(Severity::Medium, "elf", "no section headers (stripped hard or packed)");
    const std::string_view text = as_text(data);
    if (text.find("UPX!") != std::string_view::npos) node.add(Severity::Medium, "elf", "UPX-packed");
    if (node.entropy > 7.4 && data.size() > 16 * 1024) node.add(Severity::Medium, "elf", "very high entropy for an executable (packed or encrypted)");
}

}  // namespace filescope
