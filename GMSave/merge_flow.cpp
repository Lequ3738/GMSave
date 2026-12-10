// Three-way merge flow for external .gm80 changes. See merge_flow.h.
//
// Layout conventions:
//   snapshot : <projDir>\cache\gmsave-base\root\<rel>   (text file copies)
//              <projDir>\cache\gmsave-base\manifest.json (all files hashed)
//   session  : %TEMP%\gmsave-merge-<pid>\{local,base,remote,decisions,backup}
//              + manifest.json (written by us) / decisions.json + decisions\
//              (written by GMSaveMerge)
#include "pch.h"
#include "merge_flow.h"
#include "gm80_addresses.h"
#include "gm80_save.h"
#include "diff3.h"
#include "project_watcher.h"
#include "gm80_ext_sync.h"
#include "gm_log.h"
#include "i18n.h"
#include <windows.h>
#include <shlobj.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>
#include "../Librarys/json.hpp" // nlohmann::json — manifest + decisions protocol
namespace fs = std::filesystem;

// ==== Small utilities ====

// FILE* instead of ifstream+ostringstream — no double copy (see read_file in
// gm80_load.cpp, including the mandatory fseek(SEEK_SET) after the size
// probe: reading from EOF yields 0 bytes).
static std::string read_bytes(const fs::path& p)
{
    FILE* f = _wfopen(p.c_str(), L"rb");
    if (!f) return "";
    std::string r;
    if (fseek(f, 0, SEEK_END) == 0)
    {
        long sz = ftell(f);
        if (fseek(f, 0, SEEK_SET) == 0 && sz > 0 && sz < 64 * 1024 * 1024)
        {
            r.resize((size_t)sz);
            size_t rd = fread(&r[0], 1, (size_t)sz, f);
            r.resize(rd);
        }
    }
    fclose(f);
    return r;
}

static bool write_bytes(const fs::path& p, const std::string& data)
{
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    FILE* f = _wfopen(p.c_str(), L"wb");
    if (!f) return false;
    size_t w = fwrite(data.data(), 1, data.size(), f);
    fclose(f);
    return w == data.size();
}

static uint64_t fnv1a(const std::string& d)
{
    return gm80_fnv1a64(d.data(), d.size());
}

static std::string hex64(uint64_t v)
{
    char b[17];
    snprintf(b, sizeof(b), "%016llx", (unsigned long long)v);
    return b;
}

// Wide ↔ UTF-8 (JSON carries UTF-8; paths on disk are wide).
static std::string wide_to_utf8(const std::wstring& w)
{
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0,
        nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr,
        nullptr);
    return s;
}

static std::wstring utf8_to_wide(const std::string& s)
{
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

// base/remote are raw disk bytes while local is the IDE-memory export; the
// load path's CP_ACP leg best-fits characters GBK cannot hold (µ U+00B5
// encodes to A6 CC — μ U+03BC's code), so identical content compares unequal
// and a pure external change can surface as change-vs-delete. Classify on
// base/remote pushed through the same lens; apply still writes what it
// already holds (FS_REMOTE skips, FS_LOCAL copies staging, the session copy
// carries these fields). Not-valid-UTF-8 input returns unchanged — the load
// path keeps raw bytes for those files too.
static std::string through_ide_lens(const std::string& s)
{
    if (s.empty()) return s;
    int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.c_str(),
        (int)s.size(), nullptr, 0);
    if (wlen <= 0) return s;
    std::wstring w(wlen, 0);
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.c_str(), (int)s.size(),
        &w[0], wlen);
    int alen = WideCharToMultiByte(CP_ACP, 0, w.c_str(), wlen, nullptr, 0,
        nullptr, nullptr);
    if (alen <= 0) return s;
    std::string a(alen, 0);
    WideCharToMultiByte(CP_ACP, 0, w.c_str(), wlen, &a[0], alen, nullptr,
        nullptr);
    int w2len = MultiByteToWideChar(CP_ACP, 0, a.c_str(), alen, nullptr, 0);
    if (w2len <= 0) return s;
    std::wstring w2(w2len, 0);
    MultiByteToWideChar(CP_ACP, 0, a.c_str(), alen, &w2[0], w2len);
    int ulen = WideCharToMultiByte(CP_UTF8, 0, w2.c_str(), w2len, nullptr, 0,
        nullptr, nullptr);
    if (ulen <= 0) return s;
    std::string u(ulen, 0);
    WideCharToMultiByte(CP_UTF8, 0, w2.c_str(), w2len, &u[0], ulen, nullptr,
        nullptr);
    return u;
}

// ==== File-kind classification ====

static bool is_binary_rel(const std::wstring& rel)
{
    // .ged/.gex/.dat are the extension-package trio: binary by construction
    // (encrypted metadata, zlib blocks). Treating either as text would hand
    // diff3 a byte soup and corrupt the package on any merge.
    static const wchar_t* kBinExt[] = {L".png", L".gif", L".jpg", L".jpeg",
        L".bmp", L".ico", L".cur", L".wav", L".mp3", L".mid", L".midi", L".ogg",
        L".bin", L".dat", L".rtf", L".ged", L".gex", nullptr};
    // Included-file payloads are arbitrary user data.
    if (rel.rfind(L"datafiles\\include\\", 0) == 0) return true;
    size_t dot = rel.find_last_of(L'.');
    if (dot == std::wstring::npos) return false;
    std::wstring ext = rel.substr(dot);
    for (int i = 0; kBinExt[i]; i++)
        if (_wcsicmp(ext.c_str(), kBinExt[i]) == 0) return true;
    return false;
}

enum TextMode { TM_LINES, TM_KEYED_CSV4, TM_KEYED_LINE };

// Encoding detection for the tool: strict-UTF-8 → "utf-8", high bytes →
// "gbk", else plain ASCII ("utf-8" is fine).
static std::string detect_encoding(const std::string& d)
{
    bool high = false;
    for (unsigned char c : d)
        if (c >= 0x80) { high = true; break; }
    if (!high) return "utf-8";
    int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, d.c_str(),
        (int)d.size(), nullptr, 0);
    return wlen > 0 ? "utf-8" : "gbk";
}

static TextMode text_mode_for(const std::wstring& rel)
{
    size_t slash = rel.find_last_of(L'\\');
    std::wstring name = (slash == std::wstring::npos) ? rel : rel.substr(slash + 1);
    if (name == L"index.yyd" || name == L"tree.yyd") return TM_KEYED_LINE;
    if (name == L"instances.txt") return TM_KEYED_CSV4;
    if (name == L"layers.txt") return TM_KEYED_LINE;
    // rooms/<name>/<depth>.txt tile layer files: numeric stem under rooms/
    if (rel.rfind(L"rooms\\", 0) == 0 && name.size() > 4 &&
        _wcsicmp(name.c_str() + name.size() - 4, L".txt") == 0)
    {
        bool allDigit = true;
        for (size_t i = 0; i + 4 < name.size(); i++)
            if (!iswdigit(name[i])) { allDigit = false; break; }
        if (allDigit) return TM_KEYED_LINE;
    }
    return TM_LINES;
}

// ==== Snapshot ====

struct SnapEntry
{
    std::wstring rel;
    uint64_t hash = 0;
    unsigned long long size = 0;
    long long mtime = 0;
    bool text = false;
};

static fs::path snapshot_dir_of(const std::wstring& projDir)
{
    return fs::path(projDir) / L"cache" / L"gmsave-base";
}

// One file seen on disk, with the metadata its directory entry already
// carries — no per-file stat probe anywhere downstream.
struct DiskEntry
{
    std::wstring rel;
    unsigned long long size = 0;
    long long mtime = 0;
};

// Top-level trees the merge flow must never reconcile.
//
// `cache` is GMSave's own bookkeeping. `extensions` is plain user content:
// GM 8.0's save never writes it — extension packages are installed files the
// IDE only reads — so a package absent from the staging tree means "the save
// does not cover this directory", NOT "the IDE dropped it". Reconciling it
// would read every project package as a stale orphan and delete it.
static bool tree_skip(const std::wstring& rel, const std::wstring& skipTop)
{
    if (!skipTop.empty() &&
        (rel == skipTop || rel.rfind(skipTop + L"\\", 0) == 0))
        return true;
    return rel == L"extensions" || rel.rfind(L"extensions\\", 0) == 0;
}

// Single-pass tree enumeration via FindFirstFileExW: every entry arrives with
// its size and mtime attached, replacing the previous std::filesystem iterator
// plus one GetFileAttributesExW probe per file — the save path's constant
// conflict-check and snapshot overhead on file-count-heavy projects.
// Dot entries skipped, hidden files kept; reparse points (symlinks/junctions)
// are neither followed nor listed — the iterator this replaces followed file
// symlinks, a divergence taken deliberately: a merge/snapshot tool must not
// read content from outside the project tree.
static void enumerate_tree_meta(const std::wstring& root,
    const std::wstring& skipTop, std::vector<DiskEntry>& out)
{
    struct Dir
    {
        std::wstring abs, rel;
    };
    std::vector<Dir> dirs;
    dirs.push_back({root, L""});
    while (!dirs.empty())
    {
        Dir d = std::move(dirs.back());
        dirs.pop_back();
        std::wstring relPrefix = d.rel.empty() ? L"" : d.rel + L"\\";
        std::wstring query = d.abs + L"\\*";
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileExW(query.c_str(), FindExInfoBasic, &fd,
            FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
        if (h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER)
            h = FindFirstFileW(query.c_str(), &fd); // same data, no large fetch
        if (h == INVALID_HANDLE_VALUE) continue;
        do
        {
            const wchar_t* n = fd.cFileName;
            if (n[0] == L'.' && (n[1] == 0 || (n[1] == L'.' && n[2] == 0)))
                continue;
            std::wstring rel = relPrefix + n;
            if (tree_skip(rel, skipTop)) continue;
            DWORD attr = fd.dwFileAttributes;
            if (attr & FILE_ATTRIBUTE_DIRECTORY)
            {
                if (!(attr & FILE_ATTRIBUTE_REPARSE_POINT))
                    dirs.push_back({d.abs + L"\\" + n, std::move(rel)});
                continue;
            }
            if (attr & FILE_ATTRIBUTE_REPARSE_POINT) continue;
            DiskEntry e;
            e.rel = std::move(rel);
            e.size = ((unsigned long long)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            e.mtime = (long long)(((unsigned long long)
                                          fd.ftLastWriteTime.dwHighDateTime
                                      << 32) |
                fd.ftLastWriteTime.dwLowDateTime);
            out.push_back(std::move(e));
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
}

static void write_snapshot_manifest(const fs::path& manifest,
    const std::vector<SnapEntry>& entries)
{
    // Explicit object()/array() construction throughout — nested brace
    // init-lists are an nlohmann deduction trap (crashed once in tests).
    nlohmann::json j = nlohmann::json::object();
    j["version"] = 1;
    j["files"] = nlohmann::json::array();
    for (auto& e : entries)
    {
        nlohmann::json f = nlohmann::json::object();
        f["path"] = wide_to_utf8(e.rel);
        f["hash"] = hex64(e.hash);
        f["size"] = e.size;
        f["mtime"] = e.mtime;
        f["text"] = e.text;
        j["files"].push_back(std::move(f));
    }
    // The manifest is the registry that tells the incremental refresh and
    // disk_differs what the base holds — a half-written one would poison
    // both. Write to a temp file and swap atomically.
    fs::path tmp = manifest;
    tmp += L".tmp";
    if (!write_bytes(tmp, j.dump())) return;
    if (!MoveFileExW(tmp.c_str(), manifest.c_str(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        DeleteFileW(tmp.c_str());
}

static bool read_snapshot_manifest(const fs::path& manifest,
    std::vector<SnapEntry>& out)
{
    out.clear(); // reused across analysis passes
    std::string j = read_bytes(manifest);
    if (j.empty()) return false;
    try
    {
        nlohmann::json v = nlohmann::json::parse(j);
        auto files = v.find("files");
        if (files == v.end() || !files->is_array()) return false;
        for (auto& f : *files)
        {
            SnapEntry e;
            auto p = f.find("path");
            if (p == f.end() || !p->is_string()) continue;
            // rel came in as UTF-8 from our own manifest; decoding it per-byte
            // would corrupt every non-ASCII (Chinese) path.
            e.rel = utf8_to_wide(p->get<std::string>());
            if (auto h = f.find("hash"); h != f.end() && h->is_string())
                e.hash = (uint64_t)_strtoui64(h->get<std::string>().c_str(),
                    nullptr, 16);
            if (auto s = f.find("size"); s != f.end() && s->is_number())
                e.size = s->get<unsigned long long>();
            if (auto m = f.find("mtime"); m != f.end() && m->is_number())
                e.mtime = m->get<long long>();
            if (auto t = f.find("text"); t != f.end() && t->is_boolean())
                e.text = t->get<bool>();
            if (!e.rel.empty()) out.push_back(std::move(e));
        }
    }
    catch (const std::exception&)
    {
        return false; // malformed manifest = missing snapshot
    }
    return !out.empty();
}

// Disk (size, mtime) probe. mtime is the raw 100-ns FILETIME tick: the
// previous seconds-scaled value let two saves inside the same wall-clock
// second with identical file size look "unchanged" to both the incremental
// snapshot refresh and disk_differs' fast path. Every consumer of this
// function compares two file_meta results (never a manifest value against a
// hand-computed one), so switching resolution is internally consistent.
// Manifests written by older builds hold seconds-scale values, which never
// match ticks → the first refresh after an upgrade re-reads everything once
// and rewrites the manifest in ticks.
static bool file_meta(const fs::path& p, unsigned long long& size, long long& mtime)
{
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &d)) return false;
    size = ((unsigned long long)d.nFileSizeHigh << 32) | d.nFileSizeLow;
    mtime = (long long)(((unsigned long long)d.ftLastWriteTime.dwHighDateTime << 32) |
        d.ftLastWriteTime.dwLowDateTime);
    return true;
}

// Rebuild the base snapshot. INCREMENTAL: the previous manifest acts as the
// reuse pool — a file whose (size, mtime) is unchanged since the last refresh
// keeps its recorded hash and its base copy without being read or rewritten.
// `written` (the save's write journal) takes priority: a file the save just
// wrote has its hash recorded at write time, so neither a read nor a stat
// probe is needed; only its text base copy may still have to be refreshed
// (from a read-back — the file is in the NTFS cache we just filled).
// Consumers that must keep holding: the base copy under root\<rel> is the
// content diff3 diffs against and the session copy shows as the base side,
// so any reused entry's copy is verified to still exist before reuse
// (missing → fall through to a fresh read+copy). Unchanged files never read
// it — the manifest hash stands in — so a missing copy would only surface
// once that file changes.
void merge_flow_snapshot_refresh(const std::wstring& projDir,
    const std::vector<Gm80WrittenFile>* written)
{
    GmPerfSpan _pf("merge.snapshot");
    gm80_save_progress_report(2);
    fs::path snap = snapshot_dir_of(projDir);
    std::error_code ec;
    fs::path root = snap / L"root";
    fs::create_directories(root, ec);

    std::map<std::wstring, SnapEntry> old;
    {
        std::vector<SnapEntry> prev;
        if (read_snapshot_manifest(snap / L"manifest.json", prev))
            for (auto& e : prev) old.emplace(e.rel, std::move(e));
    }

    std::map<std::wstring, const Gm80WrittenFile*> journal;
    if (written)
        for (auto& w : *written) journal[w.rel] = &w;

    std::vector<DiskEntry> disk;
    enumerate_tree_meta(projDir, L"cache", disk);
    gm80_save_progress_report(12);
    std::vector<SnapEntry> entries;
    entries.reserve(disk.size());
    std::set<std::wstring> seen;
    size_t reused = 0;
    size_t progDone = 0;
    for (auto& d : disk)
    {
        gm80_save_progress_stage(20, 90, (int)(++progDone), (int)disk.size());
        seen.insert(d.rel);
        fs::path src = fs::path(projDir) / d.rel;
        SnapEntry e;
        e.rel = d.rel;
        e.text = !is_binary_rel(d.rel);
        e.size = d.size;
        e.mtime = d.mtime;

        auto o = old.find(d.rel);
        auto j = journal.find(d.rel);
        std::string data;
        bool haveData = false;
        if (j != journal.end() && j->second->size == d.size)
        {
            // Written by this save — the hash was computed over the bytes.
            e.hash = j->second->hash;
            reused++;
        }
        else if (o != old.end() && o->second.size == d.size &&
                 o->second.mtime == d.mtime && o->second.text == e.text)
        {
            // Untouched since the last refresh — reuse the recorded hash.
            e.hash = o->second.hash;
            reused++;
        }
        else
        {
            // New or changed → read + hash (+ copy for text).
            data = read_bytes(src);
            e.hash = fnv1a(data);
            e.size = data.size();
            haveData = true;
        }

        // Text entries must hold a base copy with exactly this content.
        if (e.text)
        {
            bool copyFresh = o != old.end() && o->second.text &&
                o->second.hash == e.hash;
            if (copyFresh)
            {
                DWORD a = GetFileAttributesW((root / d.rel).c_str());
                copyFresh = a != INVALID_FILE_ATTRIBUTES &&
                    !(a & FILE_ATTRIBUTE_DIRECTORY);
            }
            if (!copyFresh)
            {
                if (!haveData)
                {
                    data = read_bytes(src);
                    e.hash = fnv1a(data); // recompute: the copy must match
                    e.size = data.size();
                }
                write_bytes(root / d.rel, data);
            }
        }
        entries.push_back(std::move(e));
    }

    // Files gone from the project: drop their base copies (the manifest is
    // the only registry of what belongs under root\).
    for (auto& kv : old)
        if (!seen.count(kv.first))
        {
            std::error_code ec2;
            fs::remove(root / kv.first, ec2);
        }

    write_snapshot_manifest(snap / L"manifest.json", entries);
    gm80_save_progress_report(100);
    gm_log("MergeFlow: snapshot refreshed (%zu files, %zu reused)",
        entries.size(), reused);
}

bool merge_flow_disk_differs(const std::wstring& projDir)
{
    std::vector<SnapEntry> snap;
    if (!read_snapshot_manifest(snapshot_dir_of(projDir) / L"manifest.json", snap))
        return false; // no snapshot (e.g. pre-upgrade project): no foreign state known
    std::map<std::wstring, SnapEntry> byRel;
    for (auto& e : snap) byRel[e.rel] = e;

    std::vector<DiskEntry> disk;
    enumerate_tree_meta(projDir, L"cache", disk);
    for (auto& d : disk)
    {
        auto it = byRel.find(d.rel);
        if (it == byRel.end()) return true; // new foreign file
        if (d.size != it->second.size) return true;
        if (d.mtime == it->second.mtime) continue; // fast path
        std::string data = read_bytes(fs::path(projDir) / d.rel);
        if (fnv1a(data) != it->second.hash) return true;
    }
    // Every disk file matched above, so the disk side is a subset of the
    // snapshot; a count mismatch means snapshot-only files were deleted.
    return disk.size() != byRel.size();
}

bool merge_flow_snapshot_exists(const std::wstring& projDir)
{
    std::vector<SnapEntry> snap;
    return read_snapshot_manifest(snapshot_dir_of(projDir) / L"manifest.json",
        snap);
}

void merge_flow_collect_disk_changes(const std::wstring& projDir,
    std::vector<std::wstring>& out)
{
    std::vector<SnapEntry> snap;
    if (!read_snapshot_manifest(snapshot_dir_of(projDir) / L"manifest.json", snap))
        return; // no baseline: nothing to compare against
    std::map<std::wstring, SnapEntry> byRel;
    for (auto& e : snap) byRel[e.rel] = e;

    std::vector<DiskEntry> disk;
    enumerate_tree_meta(projDir, L"cache", disk);
    for (auto& d : disk)
    {
        auto it = byRel.find(d.rel);
        if (it == byRel.end())
        {
            out.push_back(d.rel); // new foreign file
            continue;
        }
        if (d.size != it->second.size)
        {
            out.push_back(d.rel);
            continue;
        }
        if (d.mtime == it->second.mtime) continue; // fast path: untouched
        // mtime-only touch (or a same-size rewrite): confirm with content.
        std::string data = read_bytes(fs::path(projDir) / d.rel);
        if (fnv1a(data) != it->second.hash) out.push_back(d.rel);
    }
}

// ==== Editor-window helpers ====

static const struct
{
    uint32_t arr, cnt;
} kFormsArrays[] = {
    {0x1E910C, 0x1E911C}, // sprites
    {0x1E927C, 0x1E9288}, // sounds
    {0x1E9098, 0x1E90A8}, // backgrounds
    {0x1E92B0, 0x1E92BC}, // paths
    {0x1E92D8, 0x1E92E4}, // scripts
    {0x1E92C4, 0x1E92D0}, // fonts
    {0x1E9304, 0x1E9310}, // timelines
    {0x1E9358, 0x1E9364}, // objects
    {0x1E9298, 0x1E92A4}, // rooms
};

static bool valid_form_slot(uint32_t* arr, uint32_t cnt, uint32_t i)
{
    uint32_t form = arr[i];
    if (!form || form < 0x10000 || form == 0xFFFFFFFF) return false;
    return !IsBadReadPtr((void*)form, 0x360);
}

int merge_flow_count_editor_windows()
{
    uint8_t* b = (uint8_t*)GetModuleHandle(NULL);
    if (!b) return 0;
    int n = 0;
    for (auto& f : kFormsArrays)
    {
        uint32_t cnt = *(uint32_t*)(b + f.cnt);
        uint32_t* arr = *(uint32_t**)(b + f.arr);
        if (!arr || (uintptr_t)arr == 0xFFFFFFFF || cnt == 0 || cnt > 50000) continue;
        for (uint32_t i = 0; i < cnt; i++)
            if (valid_form_slot(arr, cnt, i)) n++;
    }
    return n;
}

// GM's own "unsaved changes" state: 16 one-byte per-category flags — the
// source of the title-bar '*' (ide_hooks::clear_updated_flags zeroes the
// same array after a save, replicating GM's post-save clear). Modeless
// editors set their flag the moment content is edited (typing → immediate
// star, verified on-device 2026-09-20); modal property forms only set theirs
// when the dialog applies. Loads and saves clear all of them.
bool merge_flow_global_dirty()
{
    uint8_t* b = (uint8_t*)GetModuleHandle(NULL);
    if (!b) return true; // unreadable → assume dirty, take the slow path
    static const uint32_t flags[] = ADDR_DIRTY_FLAGS;
    for (int i = 0; i < 16; i++)
        if (*(uint8_t*)(b + flags[i])) return true;
    return false;
}

// Any open editor stuck inside ShowModal. Their edits don't reach the dirty
// flags until the dialog applies, so a zero flag proves nothing while one is
// open — the fast path must refuse and take the prompt flow.
bool merge_flow_any_modal_editor_open()
{
    uint8_t* b = (uint8_t*)GetModuleHandle(NULL);
    if (!b) return true;
    for (auto& f : kFormsArrays)
    {
        uint32_t cnt = *(uint32_t*)(b + f.cnt);
        uint32_t* arr = *(uint32_t**)(b + f.arr);
        if (!arr || (uintptr_t)arr == 0xFFFFFFFF || cnt == 0 || cnt > 50000)
            continue;
        for (uint32_t i = 0; i < cnt; i++)
        {
            if (!valid_form_slot(arr, cnt, i)) continue;
            if (*(uint8_t*)((uint8_t*)arr[i] + OFF_FORM_FORMSTATE) &
                FS_MODAL_FLAG)
                return true;
        }
    }
    return false;
}

bool merge_flow_non_editor_modal_open()
{
    uint8_t* b = (uint8_t*)GetModuleHandle(NULL);
    if (!b) return false;
    void* screen = *(void**)(b + ADDR_SCREEN);
    if (!screen || IsBadReadPtr(screen, 0x90)) return false;
    // Decide by the MODAL STACK (FSaveFocusedList, TList — ShowModal inserts
    // itself at index 0), NOT by FFocusedForm: the main form itself occupies
    // FFocusedForm whenever no editor is open, which made every tick defer and
    // silently killed the no-editor reload path (2026-09-15). The modal stack
    // only ever contains forms that are actually inside ShowModal.
    uint32_t list = *(uint32_t*)((uint8_t*)screen + OFF_SCREEN_FSAVEFOCUSEDLIST);
    if (!list || list < 0x10000 || IsBadReadPtr((void*)list, 0x10)) return false;
    uint32_t count = *(uint32_t*)((uint8_t*)list + OFF_TLIST_FCOUNT);
    if (count == 0 || count > 256) return false;
    uint32_t items = *(uint32_t*)(list + 4); // TList.FItems (pointer array)
    if (!items || items < 0x10000 ||
        IsBadReadPtr((void*)items, count * sizeof(uint32_t)))
        return false;
    // Proceed only when EVERY open modal is a resource editor (present in the
    // forms arrays — those get closed via the prompt flow). Anything else
    // (Global Game Settings, a message box, a file dialog) defers the tick.
    for (uint32_t k = 0; k < count; k++)
    {
        uint32_t form = ((uint32_t*)items)[k];
        if (!form || form < 0x10000 || form == 0xFFFFFFFF) return true;
        bool isEditor = false;
        for (auto& f : kFormsArrays)
        {
            uint32_t cnt = *(uint32_t*)(b + f.cnt);
            uint32_t* arr = *(uint32_t**)(b + f.arr);
            if (!arr || (uintptr_t)arr == 0xFFFFFFFF || cnt == 0 || cnt > 50000)
                continue;
            for (uint32_t i = 0; i < cnt; i++)
                if (arr[i] == form) { isEditor = true; break; }
            if (isEditor) break;
        }
        if (!isEditor) return true;
    }
    return false;
}

// Standalone code editors (object action "执行代码" and friends) are neither
// modal (ShowModal — they block the main window through raw Win32 disabling,
// so they never enter Screen.FSaveFocusedList) nor listed in any resource
// forms array. Both watcher gates therefore miss them, and reloading with
// one open wrecks its singleton state: the next open attempt dies with
// VCL's "Cannot make a visible window modal" (2026-09-15 field report).
// Identify them by window title while one is open and refuse to reload.
// Content is live-synced, so waiting for the user to close it loses nothing.
static BOOL CALLBACK code_editor_enum_proc(HWND hwnd, LPARAM lp)
{
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != GetCurrentProcessId()) return TRUE;
    if (!IsWindowVisible(hwnd)) return TRUE;
    // TCodeForm is the window class of the standalone code editor (live-
    // verified via EnumWindows + IDA: distinct from the script editor's
    // TScriptForm @ sub_55A3EC, form name "Action_Code"); the title check
    // stays as a fallback for reskinned builds.
    wchar_t cls[64];
    if (GetClassNameW(hwnd, cls, 64) > 0 && !wcscmp(cls, L"TCodeForm"))
    {
        *(BOOL*)lp = TRUE;
        return FALSE;
    }
    wchar_t title[96];
    int n = GetWindowTextW(hwnd, title, 96);
    if (n <= 0) return TRUE;
    if (wcsstr(title, L"执行代码"))
    {
        *(BOOL*)lp = TRUE;
        return FALSE;
    }
    return TRUE;
}

bool merge_flow_code_editor_open()
{
    BOOL found = FALSE;
    EnumWindows(code_editor_enum_proc, (LPARAM)&found);
    return found != FALSE;
}

// Free a Delphi object through GM's TObject.Free (sub_404590: virtual
// vmt[-4] Destroy — same call ide_hooks uses).
static void free_delphi_obj(void* obj)
{
    if (!obj) return;
    uint8_t* base = (uint8_t*)GetModuleHandle(NULL);
    if (!base) return;
    uint32_t fn = (uint32_t)base + 0x4590;
    __asm {
        mov eax, obj
        mov ecx, fn
        call ecx
    }
}

int merge_flow_close_editors(int modalResult)
{
    uint8_t* b = (uint8_t*)GetModuleHandle(NULL);
    if (!b) return 0;
    int freed = 0;
    for (auto& f : kFormsArrays)
    {
        uint32_t cnt = *(uint32_t*)(b + f.cnt);
        uint32_t* arr = *(uint32_t**)(b + f.arr);
        if (!arr || (uintptr_t)arr == 0xFFFFFFFF || cnt == 0 || cnt > 50000) continue;
        for (uint32_t i = 0; i < cnt; i++)
        {
            if (!valid_form_slot(arr, cnt, i)) continue;
            uint8_t* form = (uint8_t*)arr[i];
            uint8_t fstate = *(uint8_t*)(form + OFF_FORM_FORMSTATE);
            if (fstate & FS_MODAL_FLAG)
            {
                // Inside ShowModal: end the loop like a button click would.
                // The dialog's own epilogue (apply/discard, slot cleanup, Free)
                // runs when its message loop unwinds.
                *(uint32_t*)(form + OFF_FORM_MODALRESULT) = modalResult;
            }
            else
            {
                // Modeless (script/room editors): the treatment InitializeProject
                // itself applies — free the form. Script editors apply their
                // content on destroy (verified sub_55A750).
                free_delphi_obj(form);
                arr[i] = 0;
                freed++;
            }
        }
    }
    return freed;
}

// ==== Staging save ====

// Progress sink for the staging save (defined next to the native progress
// primitives below): the save pass reports its own 0..100 and the sink drives
// the merge form's bar at the mapped position.
static void staging_progress_sink(int pct);

// SEH guard around the Delphi interop save (same policy as ide_hooks).
static bool stage_save_seh(void* base, const std::wstring& path)
{
    __try
    {
        return gm80_save_to_path(base, path);
    }
    __except (GetExceptionCode() == 0xE06D7363 ? EXCEPTION_CONTINUE_SEARCH
                                               : EXCEPTION_EXECUTE_HANDLER)
    {
        gm_log("MergeFlow: staging save SEH exception 0x%X", GetExceptionCode());
        return false;
    }
}

static bool stage_save(const std::wstring& stagingDir)
{
    void* base = GetModuleHandle(NULL);
    // Force-full: write every type regardless of the smart-skip baseline and
    // freeze that baseline. (Zeroing LAST_SAVE — the previous trick — stopped
    // working after a reload: per-resource timestamps come back as 0 while
    // the name-hash baseline survives, so every type was skipped and the
    // staging tree shipped as a stub whose missing files then read as
    // IDE-side deletions — 2026-09-15, nearly deleted 7 real files.)
    gm80_save_set_force_full(true);
    // The staging save is the long pole of the merge analysis: let its pass
    // drive the form's bar (4..44) instead of leaving it parked.
    gm80_save_progress_install(&staging_progress_sink, 4, 44);
    bool ok = stage_save_seh(base, stagingDir);
    gm80_save_progress_uninstall();
    gm80_save_set_force_full(false);
    // A write error leaves the staging tree with gaps that the analysis would
    // read as IDE-side deletions (apply then removes the real disk files), and
    // gm80_save_to_path still reports success for it.
    if (ok && gm80_save_had_io_error())
    {
        gm_log("MergeFlow: staging save had I/O errors — aborting instead of "
               "classifying write gaps as deletions");
        ok = false;
    }
    if (!ok) gm_log("MergeFlow: staging save FAILED (%s)", gm80_save_last_error().c_str());
    return ok;
}

// ==== Classification + merge ====

enum FileStatus
{
    FS_UNCHANGED,   // all three equal → skip
    FS_REMOTE,      // only remote changed / remote-only → keep disk (auto)
    FS_LOCAL,       // only local changed / local-only → write local (auto)
    FS_AUTO,        // text three-way clean merge → write result (auto)
    FS_CONFLICT,    // needs the merge tool
    FS_DELETED,     // gone on BOTH the disk side we track and staging — the
                    // file is already absent where it matters, nothing to do
    FS_DELETE_LOCAL // staging (IDE memory) dropped it and disk is untouched →
                    // the disk copy must be removed on apply
};

struct MergeFile
{
    std::wstring rel;
    bool binary = false;
    bool hasBase = false, hasLocal = false, hasRemote = false;
    // Disk (size, mtime) matched the manifest entry, so the disk file still
    // holds the base content — remoteB can alias baseB instead of re-reading.
    bool remoteIsBase = false;
    uint64_t hashBase = 0, hashLocal = 0, hashRemote = 0;
    std::string baseB, localB, remoteB; // text only, loaded on demand
    std::string enc = "utf-8";
    FileStatus status = FS_UNCHANGED;
    diff3::Result dres; // text three-way details
    std::string resultB;
    // Disk state at session-build time. apply_decisions re-stats every file
    // it is about to touch and aborts the whole apply when either side moved:
    // writes are computed from THIS remote snapshot, so clobbering a newer
    // disk version would silently lose those edits (and SAVE_END would then
    // mask them forever).
    bool diskMeta = false; // file existed on disk when the session was built
    unsigned long long diskSize = 0;
    long long diskMtime = 0;
};

// The three sides plus the metadata lookups every per-file decision
// consults: enumeration result maps (existence and (size, mtime) without a
// per-file stat) and the staging save's write journal (content hash without
// a per-file read).
struct CompareCtx
{
    fs::path base, local, remote;
    const std::unordered_map<std::wstring, const DiskEntry*>* localByRel = nullptr;
    const std::unordered_map<std::wstring, const DiskEntry*>* remoteByRel = nullptr;
    const std::unordered_map<std::wstring, Gm80WrittenFile>* stagedByRel = nullptr;
};

// Per-file hashes for the three sides. Text contents are deliberately NOT
// read here: the identical-bytes shortcut in classify_and_merge settles the
// unchanged majority of a file-count-heavy project with zero reads, and only
// files that actually differ pay for content (ensure_text_contents).
//   local  — existence from the staging enumeration; hash from the write
//            journal when its size matches the enumerated size, else read.
//   remote — existence from the project enumeration; a (size, mtime) match
//            against the manifest entry proves the base content still sits
//            on disk (skip the read), any mismatch falls back to a read.
//   base   — hash from the manifest entry; content read on demand.
static void load_hashes(MergeFile& mf, const CompareCtx& cx,
    const SnapEntry* snapE)
{
    auto lit = cx.localByRel->find(mf.rel);
    if (lit != cx.localByRel->end())
    {
        mf.hasLocal = true;
        auto jit = cx.stagedByRel->find(mf.rel);
        if (jit != cx.stagedByRel->end() &&
            jit->second.size == lit->second->size)
            mf.hashLocal = jit->second.hash;
        else
            mf.hashLocal = fnv1a(read_bytes(cx.local / mf.rel));
    }
    auto rit = cx.remoteByRel->find(mf.rel);
    if (rit != cx.remoteByRel->end())
    {
        mf.hasRemote = true;
        if (snapE && rit->second->size == snapE->size &&
            rit->second->mtime == snapE->mtime)
        {
            mf.hashRemote = snapE->hash;
            mf.remoteIsBase = true;
        }
        else
            mf.hashRemote = fnv1a(read_bytes(cx.remote / mf.rel));
    }
    if (snapE)
    {
        mf.hasBase = true;
        mf.hashBase = snapE->hash;
    }
}

// CRLF and lone CR → LF. The IDE export always writes CRLF while external
// tools write LF; byte compares must swallow that difference or identical
// content classifies as a local modification — phantom conflicts on the
// deleted-side, and silent LF→CRLF rewrites of files the IDE never touched.
static void normalize_eol(std::string& s)
{
    if (s.find('\r') == std::string::npos) return;
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++)
    {
        if (s[i] != '\r')
            out += s[i];
        else if (i + 1 < s.size() && s[i + 1] == '\n')
            ; // CR of a CRLF pair: the LF passes through on the next round
        else
            out += '\n';
    }
    s = std::move(out);
}

// Event blocks carry no ordering semantics: the object layout stores one
// array per event type and the loader routes blocks by their "#define " name,
// so the same content in any block order loads identically. The IDE-lens
// export still emits blocks in a fixed type order (gm80_save loops evType
// 0..11) while external writers append blocks in edit-history order — the
// order-only difference used to surface as a local modification and pop the
// three-way merge window on every external change to such a file. Sorting the
// blocks canonically on all sides swallows the difference.
//
// The split rule is the loader's own: any line starting with "#define " is a
// boundary, so the canonicalizer can never partition a file differently than
// the load path does. Lines are kept verbatim (terminators included), making
// the transform byte-preserving and idempotent. Keys: object events sort by
// event type (the same 12-name table the load/save sides use), then numeric
// suffix, with Collision/Trigger name suffixes sorted as strings; timeline
// moments ("#define <step>") sort numerically; unrecognized defines keep
// stable order ahead of everything.
static bool is_event_block_file(const std::wstring& rel)
{
    if (rel.size() <= 4 ||
        _wcsicmp(rel.c_str() + rel.size() - 4, L".gml") != 0)
        return false;
    return rel.rfind(L"objects\\", 0) == 0 || rel.rfind(L"timelines\\", 0) == 0;
}

static void canonicalize_event_blocks(std::string& s)
{
    static const char* evNames[] = {"Create", "Destroy", "Alarm", "Step",
        "Collision", "Keyboard", "Mouse", "Other", "Draw", "KeyPress",
        "KeyRelease", "Trigger"};
    if (s.find("#define ") == std::string::npos) return;

    struct Blk
    {
        int type; // -1 unrecognized, 0..11 event types, 12 timeline moment
        bool suffixIsNum;
        long long num;
        std::string suffix;
        std::string bytes;
    };
    std::vector<Blk> blocks;
    // Line starts only — the loader treats a line as a boundary when it
    // BEGINS with "#define "; a match mid-line (string/comment content) is
    // just code and must stay inside its block.
    std::vector<std::pair<size_t, size_t>> lines; // [start, end) w/ terminator
    for (size_t p = 0; p < s.size();)
    {
        size_t eol = s.find('\n', p);
        size_t next = (eol == std::string::npos) ? s.size() : eol + 1;
        lines.emplace_back(p, next);
        p = next;
    }
    size_t firstDef = lines.size();
    for (size_t i = 0; i < lines.size(); i++)
    {
        if (s.compare(lines[i].first, 8, "#define ") == 0)
        {
            firstDef = i;
            break;
        }
    }
    if (firstDef == lines.size()) return;
    std::string head = s.substr(0, lines[firstDef].first);

    auto key_for = [&](const std::string& defLine)
    {
        Blk k = {-1, false, 0, std::string(), std::string()};
        std::string tok = defLine.substr(8); // after "#define "
        while (!tok.empty() &&
               (tok.back() == '\r' || tok.back() == '\n' || tok.back() == ' '))
            tok.pop_back();
        if (tok.empty()) return k;
        // Bare number = timeline moment step.
        if (tok.find_first_not_of("0123456789") == std::string::npos)
        {
            k.type = 12;
            k.suffixIsNum = true;
            k.num = atoll(tok.c_str());
            return k;
        }
        size_t us = tok.find_last_of('_');
        std::string base = (us == std::string::npos) ? tok : tok.substr(0, us);
        std::string sfx = (us == std::string::npos) ? "" : tok.substr(us + 1);
        for (int i = 0; i < 12; i++)
        {
            if (base != evNames[i]) continue;
            k.type = i;
            if (!sfx.empty() &&
                sfx.find_first_not_of("0123456789") == std::string::npos &&
                sfx.size() <= 9)
            {
                k.suffixIsNum = true;
                k.num = atoll(sfx.c_str());
            }
            else
            {
                k.suffix = sfx;
            }
            return k;
        }
        return k;
    };

    for (size_t i = firstDef; i < lines.size();)
    {
        Blk b = key_for(s.substr(lines[i].first, lines[i].second - lines[i].first));
        size_t j = i + 1;
        for (; j < lines.size(); j++)
            if (s.compare(lines[j].first, 8, "#define ") == 0) break;
        b.bytes = s.substr(lines[i].first, lines[j - 1].second - lines[i].first);
        blocks.push_back(std::move(b));
        i = j;
    }

    std::stable_sort(blocks.begin(), blocks.end(),
        [](const Blk& a, const Blk& b)
    {
        if (a.type != b.type) return a.type < b.type;
        if (a.suffixIsNum != b.suffixIsNum) return a.suffixIsNum;
        if (a.suffixIsNum) return a.num < b.num;
        return a.suffix < b.suffix;
    });

    std::string out = std::move(head);
    out.reserve(s.size());
    for (auto& b : blocks) out += b.bytes;
    s = std::move(out);
}

// Reads the content that classify, diff3 and the session copy still need
// once the identical-bytes shortcut failed. Absent sides stay empty; a
// stat-matched remote aliases the base copy — the same bytes by the match,
// no second read. Sole point where the encoding verdict and the IDE-lens /
// EOL / event-block-order normalizations are computed, so unchanged files
// never pay for either. Apply never consumes these fields: writes come from
// the staging tree, diff results, or session decisions, so normalization
// stays display- and comparison-only.
static void ensure_text_contents(MergeFile& mf, const CompareCtx& cx)
{
    if (mf.binary) return;
    if (mf.hasBase) mf.baseB = read_bytes(cx.base / mf.rel);
    if (mf.hasRemote)
        mf.remoteB = mf.remoteIsBase ? mf.baseB
                                     : read_bytes(cx.remote / mf.rel);
    if (mf.hasLocal) mf.localB = read_bytes(cx.local / mf.rel);

    // One encoding verdict per file, used by the tool for every side it
    // shows. Must NOT live in the clean-merge branch only: early-returning
    // classifications otherwise keep the "utf-8" default and the tool then
    // renders our GBK-on-disk text as mojibake.
    mf.enc = detect_encoding(!mf.remoteB.empty() ? mf.remoteB : mf.localB);
    std::string nb = through_ide_lens(mf.baseB);
    std::string nr = through_ide_lens(mf.remoteB);
    if (nb != mf.baseB || nr != mf.remoteB)
    {
        gm_log("MergeFlow: IDE-lens normalized '%s'",
            wide_to_utf8(mf.rel).c_str());
        mf.baseB = std::move(nb);
        mf.remoteB = std::move(nr);
    }
    normalize_eol(mf.baseB);
    normalize_eol(mf.remoteB);
    normalize_eol(mf.localB);
    if (is_event_block_file(mf.rel))
    {
        canonicalize_event_blocks(mf.baseB);
        canonicalize_event_blocks(mf.remoteB);
        canonicalize_event_blocks(mf.localB);
    }
}

static void classify_and_merge(MergeFile& mf, const CompareCtx& cx)
{
    if (mf.binary)
    {
        if (!mf.hasLocal && !mf.hasRemote) { mf.status = FS_DELETED; return; }
        if (!mf.hasBase)
        {
            // New file on one or both sides.
            if (!mf.hasLocal) { mf.status = FS_REMOTE; return; }
            if (!mf.hasRemote) { mf.status = FS_LOCAL; return; }
            mf.status = (mf.hashLocal != mf.hashRemote) ? FS_CONFLICT : FS_UNCHANGED;
            return;
        }
        bool lCh = mf.hasLocal && mf.hashLocal != mf.hashBase;
        bool rCh = mf.hasRemote && mf.hashRemote != mf.hashBase;
        if (!mf.hasRemote && lCh) { mf.status = FS_CONFLICT; return; } // del-vs-change
        if (!mf.hasRemote) { mf.status = FS_DELETED; return; } // remote-gone, local==base
        if (!mf.hasLocal && rCh) { mf.status = FS_CONFLICT; return; } // change-vs-del
        // IDE memory dropped the file while disk is untouched — the disk copy
        // is a stale orphan (e.g. Trigger0.* left behind by an older save) and
        // must be removed, not kept. 2026-09-15: this used to be FS_REMOTE.
        if (!mf.hasLocal) { mf.status = FS_DELETE_LOCAL; return; }
        if (lCh && rCh && mf.hashLocal != mf.hashRemote)
            mf.status = FS_CONFLICT;
        else if (lCh)
            mf.status = FS_LOCAL;
        else if (rCh)
            mf.status = FS_REMOTE;
        else
            mf.status = FS_UNCHANGED;
        return;
    }

    // ---- text ----
    // Identical bytes on all three sides settle UNCHANGED with no reads:
    // equal bytes normalize equally, so the content comparisons below cannot
    // find a difference either. Everything else pays for content — the
    // string checks stay authoritative for it because normalization (and
    // with it the µ/μ phantom-difference silencing) only applies to raw
    // bytes that differ.
    if (mf.hasLocal && mf.hasRemote && mf.hasBase &&
        mf.hashLocal == mf.hashBase && mf.hashRemote == mf.hashBase)
    {
        mf.status = FS_UNCHANGED;
        return;
    }
    ensure_text_contents(mf, cx);
    if (mf.hasLocal && mf.hasRemote && mf.hasBase &&
        mf.localB == mf.baseB && mf.remoteB == mf.baseB)
    {
        mf.status = FS_UNCHANGED;
        return;
    }
    if (!mf.hasRemote && mf.hasLocal)
    {
        if (!mf.hasBase) { mf.status = FS_LOCAL; return; } // brand-new in IDE
        mf.status = (mf.localB != mf.baseB) ? FS_CONFLICT : FS_DELETED;
        return;
    }
    if (!mf.hasLocal && mf.hasRemote)
    {
        if (!mf.hasBase) { mf.status = FS_REMOTE; return; } // brand-new on disk
        if (mf.remoteB != mf.baseB) { mf.status = FS_CONFLICT; return; }
        mf.status = FS_DELETE_LOCAL; // IDE dropped it, disk untouched → orphan
        return;
    }
    if (!mf.hasLocal && !mf.hasRemote)
    {
        mf.status = FS_DELETED;
        return;
    }
    // all present (base may be absent = both new)
    if (mf.localB == mf.remoteB) { mf.status = FS_UNCHANGED; return; }
    if (mf.hasBase && mf.localB == mf.baseB) { mf.status = FS_REMOTE; return; }
    if (mf.hasBase && mf.remoteB == mf.baseB) { mf.status = FS_LOCAL; return; }

    TextMode tm = text_mode_for(mf.rel);
    std::vector<std::string> b = diff3::split_lines(mf.baseB);
    std::vector<std::string> l = diff3::split_lines(mf.localB);
    std::vector<std::string> r = diff3::split_lines(mf.remoteB);
    switch (tm)
    {
    case TM_KEYED_CSV4:
        mf.dres = diff3::merge_keyed(b, l, r, diff3::key_instances_csv4);
        break;
    case TM_KEYED_LINE:
        mf.dres = diff3::merge_keyed(b, l, r, diff3::key_whole_line);
        break;
    default:
        mf.dres = diff3::merge_lines(b, l, r);
        break;
    }
    if (mf.dres.clean())
    {
        mf.status = FS_AUTO;
        mf.resultB = diff3::join_lines(mf.dres.lines, "\r\n");
    }
    else
    {
        mf.status = FS_CONFLICT;
        mf.resultB = diff3::join_lines(mf.dres.lines, "\r\n"); // preview with markers
    }
}

// ==== Session + tool ====

static std::wstring session_dir()
{
    wchar_t tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    std::wstring s(tmp);
    if (!s.empty() && s.back() == L'\\') s.pop_back();
    return s + L"\\gmsave-merge-" + std::to_wstring(GetCurrentProcessId());
}

static bool find_merge_tool(std::wstring& out)
{
    // GMSaveMerge.exe is the deployed name (deploy-gm8.ps1 copies the Cargo
    // artifact gmsave-merge.exe under this name). The lowercase artifact name
    // stays as a fallback so a tree laid out by hand still works.
    const wchar_t* names[] = {L"GMSaveMerge.exe", L"gmsave-merge.exe", nullptr};
    wchar_t exeDir[MAX_PATH], dllDir[MAX_PATH];
    GetModuleFileNameW(NULL, exeDir, MAX_PATH);
    wchar_t* s = wcsrchr(exeDir, L'\\');
    if (s) *(s + 1) = 0;
    HMODULE self;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        (LPCWSTR)&find_merge_tool, &self);
    GetModuleFileNameW(self, dllDir, MAX_PATH);
    s = wcsrchr(dllDir, L'\\');
    if (s) *(s + 1) = 0;
    for (int i = 0; names[i]; i++)
    {
        std::wstring c1 = std::wstring(exeDir) + names[i];
        std::wstring c2 = std::wstring(dllDir) + names[i];
        if (GetFileAttributesW(c1.c_str()) != INVALID_FILE_ATTRIBUTES)
        {
            out = c1;
            return true;
        }
        if (GetFileAttributesW(c2.c_str()) != INVALID_FILE_ATTRIBUTES)
        {
            out = c2;
            return true;
        }
    }
    return false;
}

// Wait for the tool while keeping GM painted (it is disabled meanwhile).
static DWORD wait_tool_with_pump(HANDLE proc)
{
    for (;;)
    {
        DWORD w = WaitForSingleObject(proc, 120);
        if (w == WAIT_OBJECT_0) break;
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE))
        {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    DWORD code = (DWORD)-1;
    GetExitCodeProcess(proc, &code);
    return code;
}

// ==== Apply ====

// What apply would do to one file — resolved with NO side effects so the
// disk-verification pass can run before anything is written or stopped.
struct PlannedAction
{
    fs::path src;
    bool useResult = false, wantDelete = false, skip = false;
};

static PlannedAction plan_action(const MergeFile& mf,
    const std::map<std::wstring, std::string>& decisions,
    const fs::path& session, const fs::path& staging,
    const std::set<std::wstring>& edited, bool& contentError)
{
    PlannedAction a;
    auto dit = decisions.find(mf.rel);
    std::string action = (dit != decisions.end()) ? dit->second : "auto";
    // A conflict REQUIRES an explicit decision; missing one (tool bug)
    // degrades to keeping the local side rather than aborting mid-apply.
    if (mf.status == FS_CONFLICT && dit == decisions.end()) action = "local";

    // Resolve the effect: {srcFile | resultBytes | delete | nothing}.
    if (action == "remote")
    {
        if (!mf.hasRemote) a.wantDelete = true; // remote side deleted it
        else a.skip = true;                     // disk already holds remote
    }
    else if (action == "edited")
    {
        a.src = session / L"decisions" / mf.rel;
        std::error_code ec;
        if (!fs::is_regular_file(a.src, ec) || !edited.count(mf.rel))
        {
            gm_log("MergeFlow: missing edited content for '%S'",
                mf.rel.c_str());
            contentError = true;
            a.skip = true;
        }
    }
    else if (action == "local")
    {
        if (!mf.hasLocal) a.wantDelete = true; // local side deleted it
        else a.src = staging / mf.rel;
    }
    else // auto
    {
        switch (mf.status)
        {
        case FS_UNCHANGED:
        case FS_REMOTE:
        case FS_DELETED: a.skip = true; break;
        case FS_LOCAL: a.src = staging / mf.rel; break;
        case FS_AUTO: a.useResult = true; break;
        case FS_DELETE_LOCAL: a.wantDelete = true; break;
        case FS_CONFLICT:
            if (mf.hasLocal) a.src = staging / mf.rel;
            else a.wantDelete = true;
            break;
        }
    }
    return a;
}

// Returns 0 = applied (per-file errors are logged, ok stays true for them),
// 2 = the disk moved under the tool session — NOTHING was written and the
// caller must NOT reload (the flow re-runs instead). movedList (when rc==2)
// holds a preview list of the files that changed, for the user prompt.
static int apply_decisions(const std::wstring& projDir, const fs::path& session,
    const fs::path& staging, std::vector<MergeFile>& files,
    const std::map<std::wstring, std::string>& decisions,
    const std::set<std::wstring>& edited, std::wstring& movedList)
{
    // Pass 1: plan every effect and verify each file we are about to touch
    // still matches the disk state the session snapshot was built from.
    // Writes/deletes are computed from THAT snapshot, so touching a newer
    // disk version would silently lose the edits made while the tool was
    // open — and SAVE_END afterwards would mask the loss forever. Abort
    // instead, before stopping the watcher or writing anything.
    bool contentError = false;
    std::vector<PlannedAction> plan;
    plan.reserve(files.size());
    for (auto& mf : files)
    {
        PlannedAction a = plan_action(mf, decisions, session, staging, edited,
            contentError);
        if (!a.skip)
        {
            unsigned long long sz = 0;
            long long mt = 0;
            bool exists = file_meta(fs::path(projDir) / mf.rel, sz, mt);
            bool same = mf.diskMeta ? (exists && sz == mf.diskSize &&
                                       mt == mf.diskMtime)
                                    : !exists;
            if (!same)
            {
                if (movedList.size() < 800) movedList += L"\n  " + mf.rel;
                gm_log("MergeFlow: '%S' changed since the session was built",
                    mf.rel.c_str());
            }
        }
        plan.push_back(std::move(a));
    }
    if (!movedList.empty()) return 2;

    // Stop the watcher BEFORE touching disk so our own writes never read as
    // foreign changes; the reload re-arms it after the load.
    project_watcher_stop();

    // Pass 2: execute (backup first, then write/delete).
    fs::path backup = session / L"backup";
    bool ok = !contentError;
    for (size_t i = 0; i < files.size(); i++)
    {
        const MergeFile& mf = files[i];
        const PlannedAction& a = plan[i];
        fs::path disk = fs::path(projDir) / mf.rel;

        std::error_code ec;
        auto backupDisk = [&]()
        {
            if (fs::is_regular_file(disk, ec))
                fs::copy_file(disk, backup / mf.rel,
                    fs::copy_options::overwrite_existing, ec);
        };

        if (a.skip)
        {
            // Pure external change: the disk already holds the content, but
            // an external writer may have laid its event blocks out in its
            // own order. Rewriting the canonicalized RAW disk bytes (not the
            // lens/EOL-normalized remoteB — those normalizations are
            // comparison-only and must not bake into files) converges the
            // block order without touching content; the reload right after
            // parses the same file either way, and the refreshed snapshot
            // picks the canonical bytes up as the new base.
            if (mf.status == FS_REMOTE && !mf.binary &&
                is_event_block_file(mf.rel))
            {
                std::string raw = read_bytes(disk);
                if (!raw.empty())
                {
                    std::string canon = raw;
                    canonicalize_event_blocks(canon);
                    if (canon != raw)
                    {
                        backupDisk();
                        if (!write_bytes(disk, canon)) ok = false;
                    }
                }
            }
            continue;
        }
        if (a.wantDelete)
        {
            backupDisk();
            if (fs::is_regular_file(disk, ec) && !fs::remove(disk, ec)) ok = false;
        }
        else if (!a.src.empty())
        {
            backupDisk();
            fs::create_directories(disk.parent_path(), ec);
            fs::copy_file(a.src, disk, fs::copy_options::overwrite_existing, ec);
            if (ec) ok = false;
        }
        else if (a.useResult)
        {
            backupDisk();
            if (!write_bytes(disk, mf.resultB)) ok = false;
        }
    }
    return ok ? 0 : 1;
}

// ==== Native progress form (see gm80_addresses.h "Native progress form") ====
// Driven with our own title so the merge analysis (staging save + three-way
// comparison, ~1s on large projects) shows feedback instead of looking like a
// hang. On success the form is left OPEN: project_watcher_reload_project →
// GM80_LoadRecentProject retitles and rezeros it in place (FShowing already
// set → no second Show), giving one continuous native bar into the reload.
// Every early return must close it first — Show disabled the main form.
static void native_progress_show(const wchar_t* text)
{
    // Fake Delphi constant AnsiString: char data at +8, refcount at [data-8]
    // = -1 (LStrAddRef/LStrClr no-op it, same as GM's own .rdata literals),
    // length at [data-4].
    static struct
    {
        uint32_t refcnt;
        uint32_t len;
        char data[512];
    } title = {0xFFFFFFFFu, 0, {0}};
    title.refcnt = 0xFFFFFFFFu;
    int n = WideCharToMultiByte(CP_ACP, 0, text, -1, title.data,
        sizeof(title.data) - 1, nullptr, nullptr);
    title.len = (n > 0) ? (uint32_t)(n - 1) : 0;
    if (n <= 0) title.data[0] = 0;
    uint8_t* b = (uint8_t*)GetModuleHandle(NULL);
    if (!b) return;
    uint32_t fn = (uint32_t)b + ADDR_PROGRESS_SHOW;
    uint32_t t = (uint32_t)title.data;
    __asm {
        mov eax, t
        call fn
    }
}
static void native_progress_step(int pos)
{
    if (pos < 0) pos = 0;
    if (pos > 100) pos = 100;
    uint8_t* b = (uint8_t*)GetModuleHandle(NULL);
    if (!b) return;
    uint32_t fn = (uint32_t)b + ADDR_PROGRESS_STEP;
    __asm {
        mov eax, pos
        call fn
    }
}
static void native_progress_close()
{
    uint8_t* b = (uint8_t*)GetModuleHandle(NULL);
    if (!b) return;
    uint32_t fn = (uint32_t)b + ADDR_PROGRESS_CLOSE;
    __asm { call fn }
}

static void staging_progress_sink(int pct)
{
    native_progress_step(pct);
}

// ==== The flow ====

// One full analysis: staging save (IDE memory → %TEMP% tree) + three-way
// classification of every project file. Runs at most twice: pass 1 is the
// GATE ("is there anything to do at all?"), taken with editor windows still
// untouched. Pass 2 runs only when the user chose to APPLY editor content —
// those freshly-applied bytes enter the merge exclusively through a re-stage,
// making pass 2 the authoritative one. Disk and base cannot change between
// the passes, so the stat shortcut skips their re-reads in pass 2 for free.
struct FlowState
{
    std::vector<SnapEntry> snap;
    std::map<std::wstring, const SnapEntry*> snapBy;
    std::vector<MergeFile> files;
    bool anyLocal = false, anyRemote = false, anyConflict = false;
    bool nothing_to_do() const { return files.empty() && !anyRemote; }
};

enum class AnalyzeRc { OK, STAGE_FAIL, TREE_SMALL };

// Length of the leading '///' doc-comment line, 0 when absent. Resource
// files restate their name in that line, so a rename rewrites it while the
// body stays identical.
static size_t doc_header_len(const std::string& s)
{
    if (s.rfind("///", 0) != 0) return 0;
    size_t nl = s.find('\n');
    return (nl == std::string::npos) ? s.size() : nl + 1;
}

// Rename equivalence for the pairing pass: equal after skipping a leading
// /// line — and only when BOTH sides carry one; otherwise strict equality.
static bool rename_content_equal(const std::string& a, const std::string& b)
{
    size_t ha = doc_header_len(a), hb = doc_header_len(b);
    if (ha && hb) return a.compare(ha, std::string::npos, b, hb) == 0;
    return a == b;
}

static AnalyzeRc merge_analyze(const std::wstring& projDir,
    const fs::path& staging, FlowState& fs,
    const std::vector<SnapEntry>* baseManifest)
{
    GmPerfSpan _pf("merge.analyze");
    if (!stage_save(staging.wstring()))
        return AnalyzeRc::STAGE_FAIL;
    native_progress_step(45); // staging save is the long pole — mark it done

    // The caller parsed the manifest once for its own existence guard; both
    // analysis passes reuse it — nothing writes the manifest while the flow
    // runs, the post-save refresh only runs after the reload.
    if (baseManifest) fs.snap = *baseManifest;
    else read_snapshot_manifest(snapshot_dir_of(projDir) / L"manifest.json", fs.snap);
    fs.snapBy.clear();
    for (auto& e : fs.snap) fs.snapBy[e.rel] = &e;

    GmPerfSpan _pf_cmp("merge.compare");
    std::vector<DiskEntry> localTree, remoteTree;
    enumerate_tree_meta(staging.wstring(), L"cache", localTree);
    enumerate_tree_meta(projDir, L"cache", remoteTree);

    // Lookup views over the enumerations and the staging save's write
    // journal: existence and hashes for the unchanged majority without any
    // per-file stat or read.
    std::unordered_map<std::wstring, const DiskEntry*> localByRel, remoteByRel;
    localByRel.reserve(localTree.size());
    remoteByRel.reserve(remoteTree.size());
    for (auto& d : localTree) localByRel[d.rel] = &d;
    for (auto& d : remoteTree) remoteByRel[d.rel] = &d;
    std::unordered_map<std::wstring, Gm80WrittenFile> stagedByRel;
    for (auto& w : gm80_save_written_files()) stagedByRel[w.rel] = w;

    CompareCtx cx;
    cx.base = snapshot_dir_of(projDir) / L"root";
    cx.local = staging;
    cx.remote = projDir;
    cx.localByRel = &localByRel;
    cx.remoteByRel = &remoteByRel;
    cx.stagedByRel = &stagedByRel;

    // Guard: a staging tree far smaller than the snapshot means the staging
    // save skipped types anyway (a future smart-skip regression) — applying
    // that would read every missing file as an IDE-side deletion. Abort
    // instead; nothing has been written to the project yet.
    if (fs.snap.size() > 8 && localTree.size() * 2 < fs.snap.size())
    {
        gm_log("MergeFlow: staging tree suspiciously small (%zu files vs %zu "
               "snapshotted)",
            localTree.size(), fs.snap.size());
        return AnalyzeRc::TREE_SMALL;
    }

    std::set<std::wstring> all;
    for (auto& d : localTree) all.insert(d.rel);
    for (auto& d : remoteTree) all.insert(d.rel);
    for (auto& e : fs.snap) all.insert(e.rel);

    fs.files.clear();
    fs.anyLocal = fs.anyRemote = fs.anyConflict = false;
    // Pure disk deletions (IDE untouched), kept aside for rename pairing —
    // they classify as nothing-to-write but still witness a disk-side rename
    // when a matching brand-new file shows up.
    std::vector<MergeFile> goneLocal;
    size_t deletedCount = 0; // FS_DELETED entries — they never enter files
    const size_t cmpTotal = all.size();
    size_t cmpDone = 0;
    for (auto& rel : all)
    {
        MergeFile mf;
        mf.rel = rel;
        mf.binary = is_binary_rel(rel);
        load_hashes(mf, cx, fs.snapBy.count(rel) ? fs.snapBy[rel] : nullptr);
        classify_and_merge(mf, cx);
        if (++cmpDone % 256 == 0)
            native_progress_step(45 + (int)((35 * cmpDone) / cmpTotal));
        if (mf.status == FS_UNCHANGED) continue;
        if (mf.status == FS_DELETED)
        {
            // Disk deletion with local untouched — nothing to write, but the
            // IDE memory still holds the resource, so a reload IS required.
            // 2026-09-15: skipping these entirely left a pure external delete
            // with nothing to do (flag-wise), and the flow silently returned.
            fs.anyRemote = true;
            deletedCount++;
            if (mf.hasLocal) goneLocal.push_back(std::move(mf));
            continue;
        }
        if (mf.status == FS_DELETE_LOCAL)
        {
            // IDE memory dropped the file (stale disk orphan) — keep it in
            // the list so apply removes the disk copy.
            fs.anyRemote = true;
        }
        if (mf.status == FS_LOCAL || mf.status == FS_AUTO) fs.anyLocal = true;
        if (mf.status == FS_REMOTE) fs.anyRemote = true;
        if (mf.status == FS_CONFLICT) fs.anyConflict = true;
        mf.diskMeta = file_meta(fs::path(projDir) / rel, mf.diskSize,
            mf.diskMtime);
        fs.files.push_back(std::move(mf));
    }

    // ==== Disk-side rename pairing ====
    // A rename on disk reads as "X gone from the project tree + Y brand-new".
    // Unpaired, an IDE edit to X turns into a delete-vs-change conflict while
    // Y applies as an unrelated file. Pair X/Y on content (the /// header
    // line exempt) and re-point the analysis of X onto Y, so the IDE side
    // travels across the rename: clean three-way → Y holds the merged text;
    // overlaps → the conflict card moves onto Y with X's sides rebased in.
    std::vector<size_t> conflictX, newOnDiskY;
    for (size_t i = 0; i < fs.files.size(); i++)
    {
        const MergeFile& m = fs.files[i];
        if (m.binary) continue;
        if (m.status == FS_CONFLICT && m.hasBase && m.hasLocal && !m.hasRemote)
            conflictX.push_back(i);
        else if (m.status == FS_REMOTE && !m.hasBase && !m.hasLocal)
            newOnDiskY.push_back(i);
    }
    std::set<size_t> pairedY;
    std::vector<size_t> consumedX;
    for (size_t xi : conflictX)
    {
        MergeFile& x = fs.files[xi];
        for (size_t yi : newOnDiskY)
        {
            if (pairedY.count(yi)) continue;
            MergeFile& y = fs.files[yi];
            if (!rename_content_equal(x.baseB, y.remoteB)) continue;
            pairedY.insert(yi);
            consumedX.push_back(xi);
            // "Keep local" on Y must resolve to X's IDE content — stage the
            // raw staging bytes (canonical CRLF) under Y's path.
            std::error_code copyEc;
            fs::copy_file(staging / x.rel, staging / y.rel,
                fs::copy_options::overwrite_existing, copyEc);
            TextMode tm = text_mode_for(y.rel);
            std::vector<std::string> b = diff3::split_lines(x.baseB);
            std::vector<std::string> l = diff3::split_lines(x.localB);
            std::vector<std::string> r = diff3::split_lines(y.remoteB);
            switch (tm)
            {
            case TM_KEYED_CSV4:
                y.dres = diff3::merge_keyed(b, l, r, diff3::key_instances_csv4);
                break;
            case TM_KEYED_LINE:
                y.dres = diff3::merge_keyed(b, l, r, diff3::key_whole_line);
                break;
            default:
                y.dres = diff3::merge_lines(b, l, r);
                break;
            }
            y.hasBase = true;
            y.baseB = x.baseB;
            y.hasLocal = true;
            y.localB = x.localB;
            y.resultB = diff3::join_lines(y.dres.lines, "\r\n");
            y.status = y.dres.clean() ? FS_AUTO : FS_CONFLICT;
            gm_log("MergeFlow: rename on disk '%s' -> '%s' (%s)",
                wide_to_utf8(x.rel).c_str(), wide_to_utf8(y.rel).c_str(),
                y.dres.clean() ? "IDE edits carried, clean merge"
                               : "IDE edits overlap — conflict on the new path");
            break;
        }
    }
    for (const auto& g : goneLocal)
    {
        if (g.binary) continue;
        for (size_t yi : newOnDiskY)
        {
            if (pairedY.count(yi)) continue;
            if (!rename_content_equal(g.baseB, fs.files[yi].remoteB)) continue;
            pairedY.insert(yi);
            gm_log("MergeFlow: rename on disk '%s' -> '%s' (accepted)",
                wide_to_utf8(g.rel).c_str(),
                wide_to_utf8(fs.files[yi].rel).c_str());
            break;
        }
    }
    std::sort(consumedX.begin(), consumedX.end(), std::greater<size_t>());
    for (size_t xi : consumedX) fs.files.erase(fs.files.begin() + xi);
    // Pairing can dissolve conflicts (X consumed) or create them on Y —
    // recompute the flags the flow gates on.
    fs.anyLocal = fs.anyRemote = fs.anyConflict = false;
    for (const auto& m : fs.files)
    {
        switch (m.status)
        {
        case FS_LOCAL:
        case FS_AUTO: fs.anyLocal = true; break;
        case FS_REMOTE:
        case FS_DELETE_LOCAL: fs.anyRemote = true; break;
        case FS_CONFLICT: fs.anyConflict = true; break;
        default: break;
        }
    }
    if (deletedCount > 0) fs.anyRemote = true;

    gm_log("MergeFlow: %zu changed files (conflicts=%d local=%d remote=%d)",
        fs.files.size(), (int)fs.anyConflict, (int)fs.anyLocal,
        (int)fs.anyRemote);
    native_progress_step(82);
    return AnalyzeRc::OK;
}

// Close every editor window and pump until the MODAL ones have unwound —
// their ModalResult epilogues (apply/discard into the resources, slot
// cleanup, Free) run as their message loops exit through our pump. Modeless
// editors are freed synchronously inside merge_flow_close_editors. Fails
// after ~6s of stacked modals refusing to close.
static bool close_editors_and_wait(int modalResult)
{
    merge_flow_close_editors(modalResult);
    for (int i = 0; i < 60; i++)
    {
        if (merge_flow_count_editor_windows() == 0) return true;
        MSG msg;
        DWORD until = GetTickCount() + 100;
        do
        {
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE))
            {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            Sleep(10);
        } while (GetTickCount() < until);
        merge_flow_close_editors(modalResult); // stacked modals: one per cycle
    }
    return merge_flow_count_editor_windows() == 0;
}

MergeFlowResult merge_flow_run(const std::wstring& projDir, bool review,
    bool unattended)
{
    GmPerfSpan _pf_total("merge.run");
    // Single prompt sink for the whole flow: the unattended entry pops no
    // dialogs (a modal box nobody answers would stall its polling loop
    // forever); every refusal reaches the caller as a result status instead.
    // An active quiet lease silences the alert the same way: the flow can also
    // be entered from the interactive entry points (watcher tick, Ctrl+S) while
    // an external agent drives the session, and none of those may block.
    auto alert = [unattended](const wchar_t* text, UINT flags)
    {
        if (unattended) return;
        if (gm80_ui_quiet()) { gm80_ui_suppressed(5); return; }
        MessageBoxW(gm80_prompt_owner(), text, L"Game Maker 8.0", flags);
    };
    // Save-side guard: the watcher tick defers on standalone code editors,
    // but Ctrl+S reaches the save hook even while one blocks the main window
    // (MDI). Refuse politely — reloading now would corrupt the editor.
    if (merge_flow_code_editor_open())
    {
        gm_log("MergeFlow: standalone code editor open — refusing to run");
        alert(tr(L"A standalone code editor window is open.\r\n"
               L"The merge cannot run while it is open: reloading the project "
               L"now would corrupt that window.\r\n\r\n"
               L"Close the code editor window, then save again.",
               L"检测到独立的代码编辑窗口处于打开状态。\r\n"
               L"合并无法在它打开时运行：此时重载工程会损坏该窗口。\r\n\r\n"
               L"请先关闭代码编辑窗口，再重新保存。"),
            MB_OK | MB_ICONWARNING | MB_SETFOREGROUND);
        return MergeFlowResult::NO_RELOAD;
    }
    // Cheap stat-level pre-check first: external tools that only touched
    // mtimes — or changed files and then reverted them — used to cost a full
    // staging save + prompt cycle only to reach a "nothing to do" verdict.
    // "No difference" is only a verified verdict when a baseline exists at
    // all: disk_differs reports false for a missing snapshot too (nothing
    // known), and reporting that as nothing-to-do would silently swallow the
    // external change — let the no-baseline branch below re-baseline instead.
    {
        GmPerfSpan _pf("merge.precheck");
        // extensions\ has its own baseline (gm80_ext_changed) because the
        // manifest comparison skips that tree entirely. A package change there
        // needs nothing merged, but DOES need a reload for the overlay to pick
        // the new set up — so it must not be folded into "nothing to do".
        if (gm80_ext_changed(projDir) && !merge_flow_disk_differs(projDir))
        {
            gm_log("MergeFlow: extensions\\ changed externally — reloading");
            gm80_ext_ack(projDir);
            switch (project_watcher_reload_project())
            {
            case ProjectReloadResult::RELOADED: return MergeFlowResult::RELOADED;
            case ProjectReloadResult::BLOCKED:  return MergeFlowResult::RELOAD_BLOCKED;
            default:                            return MergeFlowResult::RELOAD_FAILED;
            }
        }
        if (!merge_flow_disk_differs(projDir) &&
            merge_flow_snapshot_exists(projDir))
        {
            gm_log("MergeFlow: disk matches the base snapshot — nothing to do");
            return MergeFlowResult::NOTHING_TO_DO;
        }
    }

    bool progressUp = false;
    auto showProgress = [&](const wchar_t* text, int pos)
    {
        native_progress_show(text);
        native_progress_step(pos);
        progressUp = true;
    };
    auto closeProgress = [&]()
    {
        if (progressUp)
        {
            native_progress_close();
            progressUp = false;
        }
    };
    showProgress(tr(L"Checking for external changes",
        L"检查工程文件的外部更改"), 4);

    fs::path session(session_dir());
    std::error_code ec;
    fs::remove_all(session, ec);
    // The .gm80 convention names the metadata file after the project FOLDER
    // (gm80_save writes <target>\<leaf(target)>). A staging dir called
    // "local" made the save emit its metadata as a file named "local", which
    // then looked like a phantom conflict. Stage under the project's own leaf
    // name so the layout matches the real tree byte for byte.
    fs::path projLeaf = fs::path(projDir).filename();
    if (projLeaf.empty()) projLeaf = L"local";
    fs::path staging = session / projLeaf;
    fs::create_directories(staging, ec);

    gm_log("MergeFlow: run (session '%S')", session.c_str());

    // 0. The base snapshot must exist — without it the three-way comparison is
    //    meaningless (every file would look like an all-sides rewrite with an
    //    empty base). Missing snapshot = first run after an upgrade or a failed
    //    snapshot write: re-baseline from the current disk and skip this round;
    //    the next external change merges correctly. Parsed once here and handed
    //    to both analysis passes (the manifest is our own cache; nothing
    //    rewrites it while the flow runs).
    std::vector<SnapEntry> baseManifest;
    if (!read_snapshot_manifest(snapshot_dir_of(projDir) / L"manifest.json",
            baseManifest))
    {
        gm_log("MergeFlow: no base snapshot — re-baselining from disk, "
               "skipping this round");
        merge_flow_snapshot_refresh(projDir);
        closeProgress();
        alert(tr(L"No merge baseline was found for this project (first run "
               L"after an upgrade), so this external change was not applied.\r\n"
               L"The baseline has been created. Make the external change "
               L"again to merge it.",
               L"未找到本工程的合并基线（升级后首次运行），本次外部更改未应用。\r\n"
               L"基线已创建，请重新进行一次外部更改即可完成合并。"),
            MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
        return MergeFlowResult::REBASED;
    }

    // Runs an analysis pass; on failure closes the progress form, shows the
    // matching error and leaves the flow (caller reports NO_RELOAD).
    auto analyzeOrFail = [&](FlowState& s) -> bool
    {
        switch (merge_analyze(projDir, staging, s, &baseManifest))
        {
        case AnalyzeRc::STAGE_FAIL:
            closeProgress();
            alert(tr(L"Cannot stage the current project state for merging.\r\n"
                   L"The project was NOT reloaded.",
                   L"无法为合并暂存当前工程状态。\r\n工程未重载。"),
                MB_OK | MB_ICONERROR);
            return false;
        case AnalyzeRc::TREE_SMALL:
            closeProgress();
            alert(tr(L"The plugin's internal snapshot of the project state came out "
                   L"incomplete (plugin bug).\r\n"
                   L"The merge was cancelled and NOTHING was changed.\r\n"
                   L"Saving the project once and retrying the external change "
                   L"usually clears this.",
                   L"插件的工程状态内部快照不完整（插件 bug）。\r\n"
                   L"合并已取消，未更改任何内容。\r\n"
                   L"先保存一次工程，再重试外部更改，通常即可消除此问题。"),
                MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
            return false;
        case AnalyzeRc::OK: break;
        }
        return true;
    };

    // Pass 1 — the gate: analyze with editor windows untouched. Decides
    // whether a reload is imminent at all, and whether conflicts exist.
    int editorsAtStart = merge_flow_count_editor_windows();
    FlowState s1;
    if (!analyzeOrFail(s1)) return MergeFlowResult::NO_RELOAD;
    if (s1.nothing_to_do())
    {
        // Nothing foreign after all (e.g. only mtimes moved): nothing to apply
        // and no reason to reload — the user's editor state stays put.
        // NOTE: FS_AUTO (clean three-way merge) lands IN files, so a
        // non-touching local+external edit pair applies and reloads here —
        // gating on anyRemote alone used to skip it entirely (2026-09-15).
        gm_log("MergeFlow: no external difference found — nothing to do");
        closeProgress();
        return MergeFlowResult::NOTHING_TO_DO;
    }

    // Editor gate — reached only when a reload is genuinely imminent, so the
    // prompt can no longer fire "for nothing". Editors stay untouched through
    // every cancellable step above; their disposition is the last question,
    // and the tool's confirm (if the tool opens) is the FINAL action.
    int editorsNow = merge_flow_count_editor_windows();
    if (editorsNow == 0 && editorsAtStart > 0)
    {
        // Every editor closed (manually) while pass 1 ran. Closing APPLIES
        // content into the resources; anything closed after the staging save
        // is missing from it — re-analyze so it cannot be lost by the reload.
        // Idempotent when nothing actually changed.
        showProgress(tr(L"Re-analyzing after editor changes",
            L"编辑器内容已应用，正在重新分析"), 4);
        if (!analyzeOrFail(s1)) return MergeFlowResult::NO_RELOAD;
        if (s1.nothing_to_do())
        {
            closeProgress();
            return MergeFlowResult::NOTHING_TO_DO;
        }
    }
    // FAST PATH — editors open, every one modeless, GM's dirty flags all
    // zero. Modeless editors set those flags the moment content is edited,
    // so zero flags prove nothing is left unapplied: the pass-1 staging is
    // already the authoritative analysis — exactly the no-editors case (one
    // analysis, no questions, nothing closed here; the reload's
    // InitializeProject frees these modeless forms itself). The check
    // deliberately sits AFTER the staging save: the progress pump inside the
    // analysis delivers a keystroke still queued when the tick fired, and
    // that typing flips a flag before this read.
    bool editorsClean =
        editorsNow > 0 && !merge_flow_any_modal_editor_open() &&
        !merge_flow_global_dirty();
    if (editorsClean)
        gm_log("MergeFlow: fast path — modeless editors clean (dirty flags "
               "zero), staging is authoritative");

    if (editorsNow > 0 && !editorsClean)
    {
        closeProgress();
        // Last-resort gate: the unattended entry and an active quiet lease
        // must never reach the question below. Editors with unapplied
        // content make the outcome ambiguous, so refuse and report instead.
        if (unattended || gm80_ui_quiet())
        {
            gm_log("MergeFlow: editor gate blocked — %u editor(s) with "
                   "unapplied content, UI suppressed", (unsigned)editorsNow);
            gm80_ui_suppressed(5);
            return MergeFlowResult::NO_RELOAD;
        }
        int r;
        if (s1.anyConflict)
        {
            // The tool opens anyway and doubles as the review — the question
            // is only the disposition of unapplied editor content.
            r = MessageBoxW(gm80_prompt_owner(),
                tr(L"External changes to the project conflict with your edits; "
                   L"the merge window will open to resolve them.\r\n"
                   L"Resource editor windows are open.\r\n\r\n"
                   L"Yes = keep their unapplied content and continue\r\n"
                   L"No = drop their unapplied content and continue\r\n"
                   L"Cancel = keep editing for now",
                   L"检测到工程文件的外部更改，其中部分与你的修改冲突，"
                   L"将打开合并窗口解决冲突。\r\n"
                   L"当前有资源编辑器窗口打开。\r\n\r\n"
                   L"是 = 保留编辑器未应用内容并继续\r\n"
                   L"否 = 丢弃编辑器未应用内容并继续\r\n"
                   L"取消 = 暂不处理"),
                L"Game Maker 8.0",
                MB_YESNOCANCEL | MB_ICONWARNING | MB_SETFOREGROUND);
        }
        else
        {
            // Review is folded into 否 — no second question anywhere. Both
            // 是 and 否 keep the editor content: it must reach the staging
            // save for the merge (or the tool) to see it.
            r = MessageBoxW(gm80_prompt_owner(),
                tr(L"External changes to the project were detected and can "
                   L"be merged cleanly; the project will be reloaded.\r\n"
                   L"Resource editor windows are open — their unapplied "
                   L"content is kept and takes part in the merge.\r\n\r\n"
                   L"Yes = merge and reload directly\r\n"
                   L"No = review the changes in the merge window first, "
                   L"then reload\r\n"
                   L"Cancel = keep editing for now",
                   L"检测到工程文件的外部更改，可以干净合并，随后将重载工程。\r\n"
                   L"当前有资源编辑器窗口打开，其中的未应用内容将被保留并参与合并。\r\n\r\n"
                   L"是 = 直接合并并重载\r\n"
                   L"否 = 先在合并窗口查看改动，确认后重载\r\n"
                   L"取消 = 暂不处理"),
                L"Game Maker 8.0",
                MB_YESNOCANCEL | MB_ICONINFORMATION | MB_SETFOREGROUND);
            if (r == IDNO) review = true;
        }
        if (r == IDCANCEL)
        {
            gm_log("MergeFlow: user cancelled at the editor gate");
            return MergeFlowResult::NO_RELOAD;
        }
        // "Discard" exists only in the conflict variant (where the tool still
        // runs and can take the remote side per file); the clean variant's
        // 否 is "review", which keeps the content.
        int modalResult = (s1.anyConflict && r == IDNO) ? 2 : 1;
        if (!close_editors_and_wait(modalResult))
        {
            gm_log("MergeFlow: editor windows refused to close — reload cancelled");
            alert(tr(L"Some resource editor windows could not be closed "
                   L"automatically, so the reload was cancelled.\r\n"
                   L"Close them and make an external change again to retry.",
                   L"部分资源编辑器窗口无法自动关闭，重载已取消。\r\n"
                   L"请手动关闭它们，然后再次进行外部更改即可重试。"),
                MB_OK | MB_ICONWARNING | MB_SETFOREGROUND);
            return MergeFlowResult::NO_RELOAD;
        }
        // Freeing the modeless editors applies their content into the
        // resources (TScriptForm applies on destroy) and the modal epilogues
        // run through the pump — whichever disposition was chosen, the
        // staging from pass 1 may now be stale. Pass 2 is therefore ALWAYS
        // taken after the gate; the stat shortcut keeps it cheap when the
        // trees still match. (Skipping it on "discard" would let the reload
        // throw away just-applied script content.)
        showProgress(tr(L"Editors closed, re-analyzing",
                        L"编辑器已关闭，正在重新分析"), 4);
        if (!analyzeOrFail(s1)) return MergeFlowResult::NO_RELOAD;
        if (s1.nothing_to_do())
        {
            // The applied content matched the disk exactly — nothing to
            // merge and no reload needed (memory already holds it).
            closeProgress();
            return MergeFlowResult::NOTHING_TO_DO;
        }
    }

    // 3. the merge tool: conflicts always, clean changes when the user asked
    // to review. Its confirm is the FINAL action — no questions after it.
    std::map<std::wstring, std::string> decisions;
    std::set<std::wstring> edited;
    if (s1.anyConflict || review)
    {
        // The merge tool takes over the UI from here — hand the progress form
        // back (close re-enables the main form).
        closeProgress();
        // Materialize the three sides for every listed file.
        for (auto& mf : s1.files)
        {
            auto cp = [&](const wchar_t* side, const std::string* bytes,
                          const fs::path* srcFile)
            {
                if (bytes && !bytes->empty())
                    write_bytes(session / side / mf.rel, *bytes);
                else if (srcFile)
                {
                    fs::create_directories((session / side / mf.rel).parent_path(), ec);
                    fs::copy_file(*srcFile, session / side / mf.rel,
                        fs::copy_options::overwrite_existing, ec);
                }
            };
            if (mf.hasBase)
                cp(L"base", mf.binary ? nullptr : &mf.baseB,
                    mf.binary ? nullptr : nullptr);
            if (mf.hasLocal)
            {
                fs::path lp = staging / mf.rel;
                if (mf.binary) cp(L"local", nullptr, &lp);
                else cp(L"local", &mf.localB, nullptr);
            }
            if (mf.hasRemote)
            {
                fs::path rp = fs::path(projDir) / mf.rel;
                if (mf.binary) cp(L"remote", nullptr, &rp);
                else cp(L"remote", &mf.remoteB, nullptr);
            }
        }

        // manifest.json for the tool
        {
            nlohmann::json j = nlohmann::json::object();
            j["version"] = 2;
            j["files"] = nlohmann::json::array();
            for (auto& mf : s1.files)
            {
                nlohmann::json e = nlohmann::json::object();
                e["path"] = wide_to_utf8(mf.rel);
                e["kind"] = mf.binary ? "binary" : "text";
                // FS_DELETE_LOCAL advertises as "local": following the IDE
                // side means the file is gone, so apply removes it from disk.
                e["status"] = mf.status == FS_CONFLICT ? "conflict"
                    : mf.status == FS_AUTO             ? "auto"
                    : mf.status == FS_LOCAL            ? "local"
                    : mf.status == FS_DELETE_LOCAL     ? "local"
                                                       : "remote";
                e["encoding"] = mf.enc;
                if (!mf.binary && !mf.dres.conflicts.empty())
                {
                    // Premerged document: the auto-merged text with every
                    // conflict region holding its LOCAL block. The tool
                    // splices the remote block over a region's m-span for
                    // "use remote" choices, so clean hunks from BOTH sides
                    // reach the final content — only true overlaps wait for
                    // a decision. m coords count the premerged doc; each is
                    // emitStart minus everything the earlier regions shrank.
                    std::vector<std::string> l = diff3::split_lines(mf.localB);
                    std::vector<std::string> pre;
                    pre.reserve(mf.dres.lines.size());
                    nlohmann::json cs = nlohmann::json::array();
                    size_t pos = 0, shrink = 0;
                    for (auto& c : mf.dres.conflicts)
                    {
                        for (size_t k = pos; k < c.emitStart; k++)
                            pre.push_back(mf.dres.lines[k]);
                        pos = c.emitStart + c.emitLen;
                        for (size_t k = 0; k < c.localLen; k++)
                            pre.push_back(l[c.localStart + k]);
                        nlohmann::json cc = nlohmann::json::object();
                        cc["b"] = nlohmann::json::array({c.baseStart, c.baseLen});
                        cc["l"] = nlohmann::json::array({c.localStart, c.localLen});
                        cc["r"] = nlohmann::json::array({c.remoteStart, c.remoteLen});
                        cc["m"] = nlohmann::json::array(
                            {c.emitStart - shrink, c.localLen});
                        shrink += c.emitLen - c.localLen;
                        cs.push_back(std::move(cc));
                    }
                    for (size_t k = pos; k < mf.dres.lines.size(); k++)
                        pre.push_back(mf.dres.lines[k]);
                    nlohmann::json arr = nlohmann::json::array();
                    for (auto& s : pre) arr.push_back(s);
                    e["auto"] = std::move(arr);
                    e["conflicts"] = std::move(cs);
                }
                j["files"].push_back(std::move(e));
            }
            write_bytes(session / L"manifest.json", j.dump());
        }

        std::wstring tool;
        if (!find_merge_tool(tool))
        {
            // Fallback: list conflicts, keep local or cancel. Unattended has
            // nobody to answer — keep editing (no reload) rather than guess
            // the discard decision on the user's behalf. A quiet lease means
            // the same thing: the deciding human is not at the keyboard.
            std::wstring list;
            int n = 0;
            for (auto& mf : s1.files)
                if (mf.status == FS_CONFLICT && n++ < 12)
                    list += L"\n  " + mf.rel;
            bool ask = !unattended && !gm80_ui_quiet();
            if (!ask) gm80_ui_suppressed(5);
            gm_log("MergeFlow: GMSaveMerge.exe not found — %s",
                ask ? "asking the user" : "unattended/quiet, keeping IDE state");
            int r = IDNO;
            if (ask)
                r = MessageBoxW(gm80_prompt_owner(),
                    ((ui_lang_chinese()
                          ? L"未找到 GMSaveMerge.exe。冲突文件："
                          : L"GMSaveMerge.exe was not found. Conflicting files:") +
                     list +
                     (ui_lang_chinese()
                          ? L"\n\n是 = 保留我的版本并重载（这些文件的外部更改将被丢弃）\n"
                            L"否 = 继续编辑（不重载）\n"
                            L"（此模式下不会为你的文件创建备份。）"
                          : L"\n\nYes = keep MY version and reload (external changes to "
                            L"these files are discarded)\n"
                            L"No = keep editing (no reload)\n"
                            L"(Backup of your files is NOT made in this mode.)"))
                        .c_str(),
                    L"Game Maker 8.0", MB_YESNO | MB_ICONWARNING | MB_SETFOREGROUND);
            if (r != IDYES) return MergeFlowResult::NO_RELOAD;
            for (auto& mf : s1.files)
                if (mf.status == FS_CONFLICT) decisions[mf.rel] = "local";
        }
        else
        {
            HWND main = FindWindowW(L"TMainForm", NULL);
            STARTUPINFOW si = {sizeof(si)};
            PROCESS_INFORMATION pi = {};
            std::wstring cmd = L"\"" + tool + L"\" --manifest \"" +
                               (session / L"manifest.json").wstring() + L"\"";
            if (main) EnableWindow(main, FALSE);
            BOOL launched = CreateProcessW(NULL, &cmd[0], NULL, NULL, FALSE, 0, NULL,
                NULL, &si, &pi);
            if (!launched)
            {
                if (main) EnableWindow(main, TRUE);
                gm_log("MergeFlow: CreateProcess failed err=%u", GetLastError());
                alert(tr(L"Could not start the merge tool.",
                       L"无法启动合并工具。"), MB_OK | MB_ICONERROR);
                return MergeFlowResult::NO_RELOAD;
            }
            DWORD code = wait_tool_with_pump(pi.hProcess);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            if (main) EnableWindow(main, TRUE);

            std::string dj = read_bytes(session / L"decisions.json");
            bool applied = false;
            if (!dj.empty())
            {
                try
                {
                    nlohmann::json v = nlohmann::json::parse(dj);
                    if (auto res = v.find("result");
                        res != v.end() && res->is_string() &&
                        res->get<std::string>() == "apply")
                        applied = true;
                    if (applied)
                        if (auto fl = v.find("files");
                            fl != v.end() && fl->is_array())
                            for (auto& f : *fl)
                            {
                                auto p = f.find("path");
                                auto a = f.find("action");
                                if (p == f.end() || !p->is_string()) continue;
                                std::wstring w = utf8_to_wide(
                                    p->get<std::string>());
                                if (a != f.end() && a->is_string())
                                {
                                    decisions[w] = a->get<std::string>();
                                    if (decisions[w] == "edited") edited.insert(w);
                                }
                            }
                }
                catch (const std::exception&)
                {
                    gm_log("MergeFlow: decisions.json parse failed");
                    applied = false;
                }
            }
            gm_log("MergeFlow: tool exit=%u applied=%d decisions=%zu (code %u)",
                code, (int)applied, decisions.size(), code);
            if (!applied)
            {
                gm_log("MergeFlow: user cancelled the merge — keeping IDE state");
                return MergeFlowResult::NO_RELOAD;
            }
        }
    }

    // 4. apply + reload. The progress form rides along when it is still up
    // (the silent path never closed it); re-show it when prompts or the tool
    // did — the reload then retitles it in place for one continuous bar.
    // Fast-path guard: typing is impossible while the flow runs (main form
    // disabled, the tool session disables it too) — but re-check anyway so
    // the reload can never wipe content typed in some freak enabled window.
    if (editorsClean && merge_flow_global_dirty())
    {
        gm_log("MergeFlow: editor content changed after the staging — "
               "aborting, will retry via the slow path");
        project_watcher_rearm_pending();
        closeProgress();
        alert(tr(L"Editor content changed while the merge was running, so the "
               L"reload was cancelled. It will retry automatically in a "
               L"moment.",
               L"合并期间编辑器内容发生了变化，本次重载已取消。稍后将自动重试。"),
            MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
        return MergeFlowResult::NO_RELOAD;
    }
    if (progressUp) native_progress_step(88);
    else showProgress(tr(L"Applying merge results",
        L"正在应用合并结果"), 85);
    std::wstring movedList;
    int rc = apply_decisions(projDir, session, staging, s1.files, decisions,
        edited, movedList);
    if (rc == 2)
    {
        // The disk moved while the tool was open. Applying would have
        // clobbered those newer edits, so nothing was written — re-arm the
        // flow and let it re-run against the current disk (the tool's
        // decisions for the moved files are redone there, this time with
        // them visible as the remote side).
        gm_log("MergeFlow: disk changed during the tool session — aborted, "
               "nothing written");
        project_watcher_rearm_pending();
        closeProgress();
        alert((std::wstring(tr(L"Project files were modified on disk while the "
                               L"merge tool was open:",
                               L"合并工具打开期间，以下工程文件又在磁盘上被修改了：")) +
               movedList +
               tr(L"\r\n\r\nThe merge was cancelled and NOTHING was written. "
                  L"It will restart automatically using the latest files.",
                  L"\r\n\r\n本次合并已取消，未写入任何内容；"
                  L"稍后将使用最新文件自动重新运行。"))
                  .c_str(),
            MB_OK | MB_ICONWARNING | MB_SETFOREGROUND);
        return MergeFlowResult::NO_RELOAD;
    }
    if (rc != 0)
        gm_log("MergeFlow: apply had errors — reloading anyway (backups in session\\backup)");
    else
        gm_log("MergeFlow: applied — reloading project");

    // Hand the externally-changed resources to the save pass: after this
    // reload their per-resource timestamps are 0, so smart save would skip
    // them forever and the agent's loose formatting would stay on disk. The
    // next real save re-serializes them in the canonical format. Text files
    // only — binary payloads have no canonical form.
    {
        std::vector<std::wstring> extChanged;
        for (auto& mf : s1.files)
        {
            if (mf.binary) continue;
            bool remoteChanged = mf.hasRemote &&
                (!mf.hasBase || mf.hashRemote != mf.hashBase);
            if (remoteChanged) extChanged.push_back(mf.rel);
        }
        if (!extChanged.empty())
        {
            gm_log("MergeFlow: %zu externally changed text file(s) queued for "
                   "canonical rewrite on the next save",
                extChanged.size());
            gm80_save_mark_external(projDir, extChanged);
        }
    }

    switch (project_watcher_reload_project())
    {
    case ProjectReloadResult::RELOADED: return MergeFlowResult::RELOADED;
    case ProjectReloadResult::BLOCKED:  return MergeFlowResult::RELOAD_BLOCKED;
    default:                            return MergeFlowResult::RELOAD_FAILED;
    }
}
