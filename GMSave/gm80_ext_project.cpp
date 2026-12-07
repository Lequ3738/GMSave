// Project-local extension packages layered over GM's global package table.
//
// GM 8.0 has exactly one extension table (0x1E9460 = array, 0x1E9464 = count,
// 0x2000BC = per-package loaded flags). sub_5A7910 rebuilds it from
// <exe>\extensions\*.ged and nothing else — no project path participates, so
// the binary simply has no concept of a project-scoped extension. The only way
// to give a project its own package versions without losing the globally
// installed ones is to layer the project's packages on top of the rebuilt
// table.
//
// Ordering inside the table IS precedence: sub_5A80A8 finds a package by
// scanning from index 0 and returns the first name match. So a project package
// must land in the SAME slot as a same-named global one (replace), never after
// it. Appending would leave the global entry unreachable-but-winning.
//
// Loading a package reuses native's own two-step recipe (sub_5A7910's loop
// body): sub_4F043C builds the extension object from the class reference in
// off_4EF7E4, then sub_4F07B0 parses the .ged file into it. Going through the
// same routines means the object layout and parser stay native's problem.
#include "pch.h"
#include "gm80_ext_project.h"
#include "gm_log.h"
#include "i18n.h"
#include "delphi.h" // patch_call
#include <algorithm>
#include <filesystem>
#include <set>
#include <vector>

namespace fs = std::filesystem;

namespace
{

// GM 8.0 globals and routines (verified in IDA; see the header comment).
// Absolute GM 8.0 addresses (the module is loaded at its preferred base
// 0x400000, so these are directly usable). Do NOT add the module base again —
// the two conventions differ by exactly 0x400000 and mixing them silently
// lands on garbage memory.
constexpr uint32_t ADDR_EXT_ARRAY = 0x5E9460; // dynamic array of extension objects
constexpr uint32_t ADDR_EXT_COUNT = 0x5E9464;
constexpr uint32_t ADDR_EXT_FLAGS = 0x6000BC; // dynamic array of bytes
constexpr uint32_t ADDR_EXT_CLASSREF = 0x4EF7E4; // holds the class ref for sub_4F043C
constexpr uint32_t ADDR_EXT_ARRAY_TI = 0x5A78C0; // type info for the object array
constexpr uint32_t ADDR_EXT_FLAGS_TI = 0x5A78E8; // type info for the flag array
constexpr uint32_t ADDR_CTOR_EXT = 0x4F043C; // extension-object constructor
constexpr uint32_t ADDR_GED_LOAD = 0x4F07B0; // parse a .ged file into an object
constexpr uint32_t ADDR_DYNARRAY_SETLEN = 0x406A38; // @DynArraySetLength
constexpr uint32_t ADDR_OBJECT_FREE = 0x404590; // TObject.Free
constexpr uint32_t ADDR_LSTR_FROM_PCHAR = 0x4055C4; // @LStrFromPCharLen
constexpr uint32_t ADDR_LSTR_CLR = 0x4054D4; // @LStrClr
constexpr uint32_t ADDR_EXTRACT_FILE_DIR = 0x40B13C; // ExtractFileDir(src,&dst)

// Save-side hook: the `call ExtractFileDir` inside sub_4F09CC. Replacing this
// single call leaves the rest of the routine (SEH frame, string management,
// .dat parsing) native.
constexpr uint32_t ADDR_SUB_4F09CC_EXTRACT_CALL = 0x4F0A5C;

// Action-library load: inside GM80_ReloadActionLibraries' per-file loop the
// path is already built (ExtractFileDir(exe) + "extensions\" + filename) when
// sub_4EBA64 is called with the library object in EAX and that path in EDX.
constexpr uint32_t ADDR_LIB_LOAD = 0x4EBA64;
constexpr uint32_t ADDR_SUB_5A94A3_LIB_CALL = 0x5A94A3;

std::vector<std::string> g_projectNames;
std::wstring g_projectDir; // extensions/ of the project currently open
bool g_save_hook_installed = false;
bool g_lib_hook_installed = false;
int g_save_redirect = 0; // decision carried out of the naked thunk

uint8_t* gm_base()
{
    return (uint8_t*)GetModuleHandleW(nullptr);
}

// ---- Delphi call shims ----------------------------------------------------
// Every one of these is naked + __cdecl so the compiler generates no prologue
// that would shift the stack the callee expects. Register conventions:
//   Delphi register (__fastcall): EAX, EDX, ECX, then stack right-to-left.
// Calling them through local variables and a plain `call` is not equivalent —
// the callee's own `ret`/stack fixups assume the native frame.

// sub_4F043C(classRef in EAX, allocFlag in DL): extension-object constructor.
__declspec(naked) static void* ext_ctor(uint32_t class_ref, uint32_t ctor_addr)
{
    __asm {
        mov eax, [esp+4]
        mov edx, 1
        mov ecx, [esp+8]
        call ecx
        ret
    }
}

// TObject.Free(obj in EAX).
__declspec(naked) static void obj_free(uint32_t obj, uint32_t free_addr)
{
    __asm {
        mov eax, [esp+4]
        mov ecx, [esp+8]
        call ecx
        ret
    }
}

// sub_4F07B0(obj in EAX, path AnsiString in EDX, scratch slot in ECX).
// ECX is forwarded into the GED parser sub_4F05E0 as its third __usercall
// argument and WRITTEN to, so it must be a real writable address — native
// passes a stack local there. Passing 0 or a code address faults.
__declspec(naked) static uint32_t ged_load(uint32_t obj, uint32_t path,
    uint32_t load_addr, uint32_t scratch)
{
    __asm {
        mov eax, dword ptr [esp+4] // obj
        mov edx, dword ptr [esp+8] // path
        mov ebx, dword ptr [esp+12] // load_addr — read before the call
        mov ecx, dword ptr [esp+16] // scratch slot the parser writes through
        call ebx
        movzx eax, al
        ret
    }
}

// @LStrFromPCharLen(EAX = &dest, EDX = source, ECX = length).
static char* make_ansi(const std::string& s)
{
    if (s.empty()) return nullptr;
    uint8_t* b = gm_base();
    uint32_t fn = (uint32_t)(uintptr_t)ADDR_LSTR_FROM_PCHAR;
    char* dest = nullptr;
    uint32_t src = (uint32_t)(uintptr_t)s.c_str();
    uint32_t len = (uint32_t)s.size();
    __asm {
        lea eax, dest
        mov edx, src
        mov ecx, len
        call fn
    }
    return dest;
}

// @LStrClr(EAX = &dest).
static void free_ansi(char** slot)
{
    if (!slot || !*slot) return;
    uint8_t* b = gm_base();
    uint32_t fn = (uint32_t)(uintptr_t)ADDR_LSTR_CLR;
    __asm {
        mov eax, slot
        call fn
    }
}

// @DynArraySetLength(EAX = array variable address, EDX = type info, ECX = 1,
// count on the stack).
static bool array_resize(uint32_t varAddr, uint32_t tiAddr, uint32_t count)
{
    uint32_t* cur = *(uint32_t**)varAddr;
    if (cur == (uint32_t*)-1) *(uint32_t**)varAddr = nullptr;
    // The type info slot HOLDS a pointer the RTL dereferences, so pass that
    // pointer value rather than the address of the slot.
    uint32_t typeInfo = *(uint32_t*)tiAddr;
    uint32_t fn = ADDR_DYNARRAY_SETLEN;
    __asm {
        mov eax, varAddr
        mov edx, typeInfo
        mov ecx, 1
        push count
        call fn
        add esp, 4
    }
    return *(uint32_t**)varAddr != nullptr;
}

// Package name of an extension object: +4 = AnsiString, length at ptr-4.
bool object_name(uint32_t obj, std::string& out)
{
    if (!obj) return false;
    char* p = *(char**)((uint8_t*)(uintptr_t)obj + 4);
    if (!p) return false;
    uint32_t len = *(uint32_t*)(p - 4);
    if (len == 0 || len > 500) return false;
    out.assign(p, len);
    return true;
}

void write_u32(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

// Build an extension object and parse `gedPath` into it. Returns 0 on failure.
uint32_t load_ged_package(const fs::path& gedPath)
{
    std::string ansi;
    {
        std::wstring w = gedPath.wstring();
        int n = WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), nullptr, 0,
            nullptr, nullptr);
        if (n <= 0) return 0;
        ansi.assign((size_t)n, '\0');
        WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), &ansi[0], n, nullptr,
            nullptr);
    }

    // off_4EF7E4 HOLDS the class reference (native: `mov eax, ds:off_4EF7E4`),
    // so read the global's value — dereferencing again lands on the VMT.
    uint32_t classRef = *(uint32_t*)(ADDR_EXT_CLASSREF);
    uint32_t obj = (uint32_t)(uintptr_t)ext_ctor(classRef,
        ADDR_CTOR_EXT);
    if (!obj) return 0;

    char* pathStr = make_ansi(ansi);
    if (!pathStr)
    {
        obj_free(obj, ADDR_OBJECT_FREE);
        return 0;
    }

    // Scratch slot for the parser's third register argument (native passes a
    // stack local of the same shape; the parser writes through it).
    uint32_t scratch[8] = {0};
    uint32_t ok = ged_load(obj, (uint32_t)(uintptr_t)pathStr, ADDR_GED_LOAD,
        (uint32_t)(uintptr_t)scratch);
    free_ansi(&pathStr);
    if (!ok)
    {
        obj_free(obj, ADDR_OBJECT_FREE);
        return 0;
    }
    return obj;
}

// Linear scan of the table. Native's own look-up (sub_5A80A8) is not used
// here: its "not found" return value is not a reliable -1, and a wrong index
// would overwrite an unrelated installed package.
int find_package(const std::string& name, uint32_t cnt)
{
    uint32_t* arr = *(uint32_t**)(ADDR_EXT_ARRAY);
    if (!arr || !cnt) return -1;
    for (uint32_t i = 0; i < cnt; i++)
    {
        std::string other;
        if (object_name(arr[i], other) && other == name) return (int)i;
    }
    return -1;
}

// ANSI (CP_ACP) bytes for a path — GM's Delphi strings are AnsiString.
std::string to_ansi(const fs::path& p)
{
    std::wstring w = p.wstring();
    int n = WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), nullptr, 0,
        nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string a((size_t)n, static_cast<char>(0));
    WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), &a[0], n, nullptr,
        nullptr);
    return a;
}

// settings\extensions.txt — the project's enabled package list, one name per
// line. Empty set means "nothing enabled", which is also what a project with
// no list at all means.
std::set<std::string> read_extension_list(const std::wstring& projDir)
{
    std::set<std::string> out;
    fs::path file = fs::path(projDir) / L"settings" / L"extensions.txt";
    FILE* f = nullptr;
    if (_wfopen_s(&f, file.c_str(), L"rb") != 0 || !f) return out;
    std::string s;
    char buf[4096];
    size_t got = 0;
    while ((got = fread(buf, 1, sizeof(buf), f)) > 0) s.append(buf, got);
    fclose(f);
    size_t start = 0;
    while (start <= s.size())
    {
        size_t nl = s.find('\n', start);
        size_t end = (nl == std::string::npos) ? s.size() : nl;
        std::string line = s.substr(start, end - start);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty()) out.insert(line);
        if (nl == std::string::npos) break;
        start = nl + 1;
    }
    return out;
}

// ---- save-side directory redirect ----------------------------------------
// GM80_SaveExtensions embeds each enabled package's .dat into the project via
// sub_4F09CC, which resolves it as
//     ExtractFileDir(ParamStr(0)) + "extensions\" + name + "dat"
// — the IDE's own folder. A project-local package has no file there, so the
// save aborts with "Failed to locate extension data file". Hooking that single
// ExtractFileDir call is enough: everything else in the routine (SEH frame,
// Delphi string handling, .dat parsing) stays native.

bool project_has_dat(const std::string& pkgName)
{
    if (g_projectDir.empty() || pkgName.empty()) return false;
    std::wstring wname(pkgName.begin(), pkgName.end());
    std::error_code ec;
    return fs::is_regular_file(
        fs::path(g_projectDir) / L"extensions" / (wname + L".dat"), ec);
}

// Decision helper for save_extract_dir_thunk: if the package being saved lives
// in the project, write the project's extensions directory into `destSlot` and
// report 1; otherwise report 0 so the caller runs the original call.
static int save_extract_dir_decide(uint32_t obj, char** destSlot)
{
    std::string name;
    if (!object_name(obj, name) || !project_has_dat(name)) return 0;
    // The caller appends "extensions\\" straight onto this string, and native's
    // ExtractFileDir yields a directory WITH a trailing separator; without it
    // the path becomes "...\<proj>extensions\<pkg>.dat".
    std::string dir = to_ansi(fs::path(g_projectDir));
    if (dir.empty()) return 0;
    if (dir.back() != static_cast<char>(92) && dir.back() != '/')
        dir += static_cast<char>(92);
    char* s = make_ansi(dir);
    if (!s) return 0;
    free_ansi(destSlot);
    *destSlot = s;
    gm_log("ext: .dat for '%s' resolved from the project", name.c_str());
    return 1;
}

// Called in place of the ExtractFileDir at 0x4F0A5C. On entry the caller
// (sub_4F09CC) has EAX = exe path, EDX = &destination, and its frame at EBP
// with [EBP-8] = the extension object and [EBP-0x10] = the output slot.
__declspec(naked) static void save_extract_dir_thunk()
{
    __asm {
        // Capture the caller's frame first: everything below runs Delphi code,
        // which owns its own SEH frames and is free to move EBP.
        push ebp
        mov ebp, esp
        push ebx
        push esi
        push edi
        mov esi, dword ptr [ebp] // sub_4F09CC's EBP (ours is [ebp+0] after push)

        // 1. Native behaviour first: builds the IDE's extensions path into the
        //    destination slot with native reference counting. EAX/EDX arrive
        //    from the caller exactly as the original call expects.
        push eax
        push edx
        push ecx
        mov ecx, ADDR_EXTRACT_FILE_DIR
        call ecx
        pop ecx
        pop edx
        pop eax

        // 2. Override when the package lives in the project.
        //    Offsets verified from the instruction bytes, not the var_N names:
        //      `mov [ebp+var_8], eax`  = 89 45 f8  -> [ebp-0x08]  extension object
        //      `lea edx, [ebp+var_10]` = 8d 55 f0  -> [ebp-0x10]  string slot
        mov eax, dword ptr [esi-8] // extension object
        lea edx, [esi-10h] // destination string slot
        push edx
        push eax
        call save_extract_dir_decide
        add esp, 8

        pop edi
        pop esi
        pop ebx
        pop ebp
        ret
    }
}

// ---- action-library redirect ---------------------------------------------
// GM80_ReloadActionLibraries walks every enabled package, collects the file
// entries whose kind is 3 (.lib) and loads each as
//     ExtractFileDir(ParamStr(0)) + "extensions\" + <filename from the GED>
// — again the IDE's own folder. A project package keeps its .lib beside the
// .ged, so that one load call is redirected. The filename is bare (the GED
// stores it flat), which is what makes a simple existence test enough.

bool project_has_lib()
{
    if (g_projectDir.empty()) return false;
    std::error_code ec;
    fs::path dir = fs::path(g_projectDir) / L"extensions";
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec))
    {
        if (!it->is_regular_file(ec)) continue;
        std::wstring ext = it->path().extension().wstring();
        for (auto& c : ext)
            if (c >= L'A' && c <= L'Z') c = (wchar_t)(c + 32);
        if (ext == L".lib") return true;
    }
    return false;
}

// Rewrite *pathSlot to the project's copy when that file exists there. The slot
// is the routine's own local AnsiString (var_8), so its finalizer frees whatever
// is left in it — replacing the contents is the whole job, no separate free.
static void lib_path_decide(char** pathSlot)
{
    if (!pathSlot || !*pathSlot || g_projectDir.empty()) return;
    std::string path(*pathSlot);
    size_t sep = path.find_last_of("\\/");
    std::string file = (sep == std::string::npos) ? path : path.substr(sep + 1);
    if (file.empty()) return;

    fs::path cand = fs::path(g_projectDir) / L"extensions" / ansi_to_wide(file);
    std::error_code ec;
    if (!fs::is_regular_file(cand, ec)) return;

    char* s = make_ansi(to_ansi(cand));
    if (!s) return;
    free_ansi(pathSlot);
    *pathSlot = s;
    gm_log("ext: action library '%s' resolved from the project", file.c_str());
}

// Called in place of the `call sub_4EBA64` at 0x5A94A3. On entry EAX = the
// library object, EDX = the .lib path; the caller's frame holds that path in
// [EBP-8] (`mov edx, [ebp+var_8]` = 8b 55 f8).
__declspec(naked) static void lib_load_thunk()
{
    __asm {
        push ebp
        mov ebp, esp
        push ebx
        push esi
        push edi
        mov esi, dword ptr [ebp] // GM80_ReloadActionLibraries' EBP

        push eax
        lea ebx, [esi-8] // &var_8, the path the caller built
        push ebx
        call lib_path_decide
        add esp, 4
        pop eax

        mov edx, dword ptr [esi-8] // re-read: the decide step may replace it
        mov ecx, ADDR_LIB_LOAD
        call ecx
        movzx eax, al

        pop edi
        pop esi
        pop ebx
        pop ebp
        ret
    }
}

} // namespace

const std::vector<std::string>& gm80_ext_project_names()
{
    return g_projectNames;
}

int gm80_ext_project_overlay(const std::wstring& projDir, bool quiet)
{
    g_projectNames.clear();
    g_projectDir = projDir;
    uint8_t* b = gm_base();
    if (!b || projDir.empty()) return 0;

    fs::path dir = fs::path(projDir) / L"extensions";
    std::error_code ec;
    if (!fs::is_directory(dir, ec))
    {
        return 0;
    }

    // Deterministic order: later files win ties within the project itself.
    std::vector<fs::path> geds;
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec))
    {
        if (!it->is_regular_file(ec)) continue;
        std::wstring ext = it->path().extension().wstring();
        for (auto& c : ext)
            if (c >= L'A' && c <= L'Z') c = (wchar_t)(c + 32);
        if (ext == L".ged") geds.push_back(it->path());
    }
    std::sort(geds.begin(), geds.end(),
        [](const fs::path& a, const fs::path& c)
        {
            return a.wstring() < c.wstring();
        });
    if (geds.empty()) return 0;

    // settings\extensions.txt is the project's package list — the same file
    // the IDE's own dialog edits and the save rewrites from the enabled set.
    // A .ged sitting in extensions\ without being listed is therefore not
    // enabled; loading it anyway would make the IDE's "uninstall" a no-op.
    // (gm80_ext_sync keeps the directory in step with this list, so the normal
    // case has the two agreeing exactly.)
    std::set<std::string> listed = read_extension_list(projDir);

    std::vector<std::string> failed;
    int layered = 0;
    int skipped = 0;

    // Current table state (native's rebuild just ran).
    uint32_t cnt = *(uint32_t*)(ADDR_EXT_COUNT);
    if (cnt > 100000) return 0; // corrupt — leave native's table alone

    for (const fs::path& ged : geds)
    {
        uint32_t obj = load_ged_package(ged);
        if (!obj)
        {
            failed.push_back(ged.filename().string());
            continue;
        }

        std::string name;
        if (!object_name(obj, name))
        {
            obj_free(obj, ADDR_OBJECT_FREE);
            failed.push_back(ged.filename().string());
            continue;
        }

        if (!listed.count(name))
        {
            // Present on disk but not enabled for this project.
            obj_free(obj, ADDR_OBJECT_FREE);
            skipped++;
            continue;
        }

        int slot = find_package(name, cnt);
        if (slot >= 0 && (uint32_t)slot < cnt)
        {
            // Same name already in the table (installed globally): replace the
            // object in place so the project's version wins the name scan, and
            // free the one it displaces.
            uint32_t* arr = *(uint32_t**)(ADDR_EXT_ARRAY);
            uint8_t* flags = *(uint8_t**)(ADDR_EXT_FLAGS);
            if (!arr || !flags)
            {
                obj_free(obj, ADDR_OBJECT_FREE);
                failed.push_back(ged.filename().string());
                continue;
            }
            uint32_t old = arr[slot];
            arr[slot] = obj;
            // The flag was decided from extensions.txt (a global name list); a
            // project package is by definition wanted, so force it on.
            flags[slot] = 1;
            if (old) obj_free(old, ADDR_OBJECT_FREE);
            gm_log("ext: project package '%s' replaces the installed one",
                name.c_str());
        }
        else
        {
            // New package: append. The flag array grows in lockstep so the two
            // stay index-aligned (load_extensions walks them together).
            uint32_t newCnt = cnt + 1;
            if (!array_resize(ADDR_EXT_ARRAY, ADDR_EXT_ARRAY_TI, newCnt) ||
                !array_resize(ADDR_EXT_FLAGS, ADDR_EXT_FLAGS_TI, newCnt))
            {
                obj_free(obj, ADDR_OBJECT_FREE);
                failed.push_back(ged.filename().string());
                continue;
            }
            uint32_t* arr = *(uint32_t**)(ADDR_EXT_ARRAY);
            uint8_t* flags = *(uint8_t**)(ADDR_EXT_FLAGS);
            if (!arr || !flags)
            {
                obj_free(obj, ADDR_OBJECT_FREE);
                failed.push_back(ged.filename().string());
                continue;
            }
            arr[cnt] = obj;
            flags[cnt] = 1; // enabled
            write_u32((uint8_t*)ADDR_EXT_COUNT, newCnt);
            cnt = newCnt;
            gm_log("ext: project package '%s' appended at %u", name.c_str(), cnt - 1);
        }

        g_projectNames.push_back(name);
        layered++;
    }

    if (!failed.empty())
    {
        std::string listed;
        for (size_t i = 0; i < failed.size(); i++)
            listed += (i ? ", " : "") + failed[i];
        gm_log("ext: %u project package(s) failed to load: %s",
            (unsigned)failed.size(), listed.c_str());
        if (!quiet)
        {
            std::wstring msg = tr(
                L"The following extension packages in this project could not be loaded:\n\n",
                L"无法载入此项目中的以下扩展包：\n\n");
            for (const std::string& f : failed) msg += ansi_to_wide(f) + L"\n";
            msg += tr(L"\nCheck that the package's .ged/.dat pair is intact.",
                L"\n请检查该扩展包的 .ged/.dat 文件是否完整。");
            MessageBoxW(nullptr, msg.c_str(), L"Game Maker 8.0",
                MB_OK | MB_ICONWARNING | MB_TOPMOST);
        }
    }

    // The save path only needs redirecting once the project actually has
    // packages — installing it unconditionally would add a patch to projects
    // that never use one.
    if (!g_projectNames.empty() && !g_save_hook_installed)
    {
        patch_call((void*)ADDR_SUB_4F09CC_EXTRACT_CALL, (void*)save_extract_dir_thunk);
        g_save_hook_installed = true;
        gm_log("ext: save-side .dat lookup redirected for project packages");
    }

    // Same reasoning for the action-library load: only packages that ship a
    // .lib need it, and the test is cheap enough to redo on every overlay so a
    // .lib dropped in later is picked up on the reload it triggers.
    if (project_has_lib() && !g_lib_hook_installed)
    {
        patch_call((void*)ADDR_SUB_5A94A3_LIB_CALL, (void*)lib_load_thunk);
        g_lib_hook_installed = true;
        gm_log("ext: action-library lookup redirected for project packages");
    }

    gm_log("ext: %d project package(s) layered over the global table", layered);
    if (skipped)
        gm_log("ext: %d package file(s) present but not listed — ignored", skipped);
    return layered;
}

void gm80_ext_project_clear()
{
    g_projectDir.clear();
    g_projectNames.clear();
}
