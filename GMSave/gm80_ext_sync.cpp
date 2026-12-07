// Project-local extension packages: import/remove sync + change fingerprint.
//
// The overlay (gm80_ext_project.cpp) only reads <project>\extensions\*.ged at
// load time. This module owns the write-side concerns that go with it:
//
//   1. Keeping the directory in step with settings\extensions.txt. That file
//      IS the project's extension list — GM 8.0 rewrites it on every save from
//      the in-memory "enabled" set. So the enabled list drives the directory:
//      a package the list names but the directory lacks is imported from the
//      global install, and a package the directory holds without appearing in
//      the list is removed (files first, and the list is the caller's job).
//      Import and removal both therefore go through the IDE's own dialog.
//
//   2. A cheap fingerprint of the directory so the watcher's merge flow can
//      notice an external change here. The merge flow deliberately never
//      reconciles extensions\ (GM's save does not write it), so without a
//      fingerprint a drop-in package change would go unnoticed.
#include "pch.h"
#include "gm80_ext_sync.h"
#include "gm_log.h"
#include <algorithm>
#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace
{

std::string to_ansi_narrow(const std::wstring& w)
{
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), nullptr, 0,
        nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string a((size_t)n, static_cast<char>(0));
    WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), &a[0], n, nullptr,
        nullptr);
    return a;
}

bool is_ged(const fs::path& p)
{
    std::wstring ext = p.extension().wstring();
    for (auto& c : ext)
        if (c >= L'A' && c <= L'Z') c = (wchar_t)(c + 32);
    return ext == L".ged";
}

// GM's global package directory: <IDE dir>\extensions.
fs::path global_extensions_dir()
{
    wchar_t buf[MAX_PATH] = {};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return fs::path();
    return fs::path(buf).parent_path() / L"extensions";
}

std::vector<std::string> read_list(const fs::path& file)
{
    std::vector<std::string> out;
    FILE* f = nullptr;
    if (_wfopen_s(&f, file.c_str(), L"rb") != 0 || !f) return out;
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (len > 0 && len < 1000000)
    {
        std::string s((size_t)len, '\0');
        size_t got = fread(&s[0], 1, (size_t)len, f);
        s.resize(got);
        size_t start = 0;
        while (start <= s.size())
        {
            size_t nl = s.find('\n', start);
            size_t end = (nl == std::string::npos) ? s.size() : nl;
            std::string line = s.substr(start, end - start);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty()) out.push_back(line);
            if (nl == std::string::npos) break;
            start = nl + 1;
        }
    }
    fclose(f);
    return out;
}

struct GedMeta
{
    std::string name;               // package name (== extensions.txt line)
    std::vector<std::string> files; // file basenames the package ships
};

// GED v700, plaintext on disk (the encryption belongs to the .gex container):
//   u32 version | u32 editable | AnsiString name | 6 strings | AnsiString help
//   | u32 hidden | strings[] deps | file entries
// Each file entry: u32 version | filename | origname | u32 kind | init | final
//   | functions[] | constants[]
bool read_ged_meta(const fs::path& ged, GedMeta& out)
{
    FILE* f = nullptr;
    if (_wfopen_s(&f, ged.c_str(), L"rb") != 0 || !f) return false;
    auto u32 = [&](uint32_t& v) -> bool { return fread(&v, 4, 1, f) == 1; };
    auto str = [&](std::string& s) -> bool
    {
        uint32_t n = 0;
        if (!u32(n)) return false;
        if (n > 100000) return false;
        s.assign(n, '\0');
        return n == 0 || fread(&s[0], 1, n, f) == n;
    };
    auto skip_str = [&]() -> bool
    {
        std::string s;
        return str(s);
    };

    bool ok = false;
    do
    {
        uint32_t ver = 0, editable = 0;
        if (!u32(ver) || !u32(editable) || ver != 700) break;
        if (!str(out.name)) break;
        bool good = true;
        for (int i = 0; i < 6 && good; i++) good = skip_str(); // folder..description
        if (!good) break;
        if (!skip_str()) break;      // helpfile
        uint32_t hidden = 0;
        if (!u32(hidden)) break;
        uint32_t deps = 0;
        if (!u32(deps) || deps > 10000) break;
        for (uint32_t i = 0; i < deps && good; i++) good = skip_str();
        if (!good) break;
        uint32_t nfiles = 0;
        if (!u32(nfiles) || nfiles > 10000) break;
        for (uint32_t i = 0; i < nfiles && good; i++)
        {
            uint32_t fver = 0;
            std::string filename, origname, init, final;
            uint32_t kind = 0;
            good = u32(fver) && str(filename) && skip_str() && u32(kind) &&
                skip_str() && skip_str();
            if (!good) break;
            // functions[]
            uint32_t nfn = 0;
            if (!u32(nfn) || nfn > 100000) { good = false; break; }
            for (uint32_t k = 0; k < nfn && good; k++)
            {
                uint32_t a = 0, b = 0, c = 0, d = 0;
                good = u32(a) && skip_str() && skip_str() && u32(b) &&
                    skip_str() && u32(c) && u32(d);
                if (!good) break;
                for (int t = 0; t < 17 && good; t++) { uint32_t z; good = u32(z); }
                if (!good) break;
                uint32_t e = 0;
                good = u32(e);
            }
            if (!good) break;
            // constants[]
            uint32_t nc = 0;
            if (!u32(nc) || nc > 100000) { good = false; break; }
            for (uint32_t k = 0; k < nc && good; k++)
            {
                uint32_t a = 0, b = 0;
                good = u32(a) && skip_str() && skip_str() && u32(b);
            }
            if (!good) break;
            out.files.push_back(filename);
        }
        if (good) ok = true;
    } while (false);

    fclose(f);
    if (!ok) out.files.clear();
    return ok;
}

// Files in extensions\ that belong to `meta`, as basenames. The GED's own file
// list is authoritative — action libraries (.lib) carry arbitrary names that
// no naming convention would recover.
std::vector<std::string> package_files(const GedMeta& meta,
    const std::string& gedName)
{
    std::vector<std::string> out;
    out.push_back(gedName);
    for (const std::string& f : meta.files)
        if (!f.empty() && f != gedName) out.push_back(f);
    // GM writes the payload as "<Package>.dat" even though the GED lists the
    // original file name; keep it in the same removal/import set.
    out.push_back(meta.name + ".dat");
    return out;
}

fs::path fingerprint_file(const fs::path& projDir)
{
    return projDir / L"cache" / L"gmsave-base" / L"ext.fp";
}

std::string read_text_small(const fs::path& p)
{
    FILE* f = nullptr;
    if (_wfopen_s(&f, p.c_str(), L"rb") != 0 || !f) return std::string();
    char buf[128] = {};
    size_t got = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    while (got > 0 && (buf[got - 1] == '\n' || buf[got - 1] == '\r')) got--;
    return std::string(buf, got);
}

} // namespace

std::string gm80_ext_fingerprint(const std::wstring& projDir)
{
    fs::path dir = fs::path(projDir) / L"extensions";
    std::error_code ec;
    if (!fs::is_directory(dir, ec)) return std::string();

    struct Ent
    {
        std::string name;
        unsigned long long size;
        long long mtime;
    };
    std::vector<Ent> ents;
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec))
    {
        if (!it->is_regular_file(ec)) continue;
        WIN32_FILE_ATTRIBUTE_DATA fd;
        if (!GetFileAttributesExW(it->path().c_str(), GetFileExInfoStandard, &fd))
            continue;
        Ent e;
        e.name = to_ansi_narrow(it->path().filename().wstring());
        e.size = ((unsigned long long)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
        e.mtime = (long long)(((unsigned long long)fd.ftLastWriteTime.dwHighDateTime
                                  << 32) |
            fd.ftLastWriteTime.dwLowDateTime);
        ents.push_back(std::move(e));
    }
    if (ents.empty()) return std::string();
    std::sort(ents.begin(), ents.end(),
        [](const Ent& a, const Ent& b) { return a.name < b.name; });

    uint64_t h = 1469598103934665603ULL;
    auto mix = [&](const void* p, size_t n)
    {
        const uint8_t* b = (const uint8_t*)p;
        for (size_t i = 0; i < n; i++)
        {
            h ^= b[i];
            h *= 1099511628211ULL;
        }
    };
    for (auto& e : ents)
    {
        mix(e.name.data(), e.name.size());
        mix(&e.size, sizeof(e.size));
        mix(&e.mtime, sizeof(e.mtime));
    }
    char buf[32];
    snprintf(buf, sizeof(buf), "%016llx", (unsigned long long)h);
    return std::string(buf);
}

bool gm80_ext_changed(const std::wstring& projDir)
{
    std::string cur = gm80_ext_fingerprint(projDir);
    std::string prev = read_text_small(fingerprint_file(fs::path(projDir)));
    // No baseline yet (fresh project or first run after the upgrade): adopt the
    // current state instead of reporting a phantom change.
    if (prev.empty()) return false;
    return cur != prev;
}

void gm80_ext_ack(const std::wstring& projDir)
{
    fs::path p = fingerprint_file(fs::path(projDir));
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::string cur = gm80_ext_fingerprint(projDir);
    FILE* f = nullptr;
    if (_wfopen_s(&f, p.c_str(), L"wb") == 0 && f)
    {
        fwrite(cur.data(), 1, cur.size(), f);
        fclose(f);
    }
}

// Import half: every package the list names but the directory lacks is copied
// from the global install. Split out so the load path can call it without the
// removal half (deleting files on open would be a surprise side effect).
static int ext_import(const fs::path& extDir, const fs::path& globalDir,
    const std::vector<std::string>& wanted)
{
    int imported = 0;
    std::error_code ec;
    if (globalDir.empty() || !fs::is_directory(globalDir, ec)) return 0;

    std::set<std::string> present;
    std::map<std::string, fs::path> globalByName;
    auto index = [&](const fs::path& dir, std::map<std::string, fs::path>* into,
                     std::set<std::string>* names)
    {
        std::error_code e2;
        for (fs::directory_iterator it(dir, e2), end; !e2 && it != end;
             it.increment(e2))
        {
            if (!it->is_regular_file(e2) || !is_ged(it->path())) continue;
            GedMeta meta;
            if (!read_ged_meta(it->path(), meta)) continue;
            if (into) (*into)[meta.name] = it->path();
            if (names) names->insert(meta.name);
        }
    };
    if (fs::is_directory(extDir, ec))
        index(extDir, nullptr, &present);
    index(globalDir, &globalByName, nullptr);

    for (const std::string& pkg : wanted)
    {
        if (present.count(pkg)) continue;
        auto gi = globalByName.find(pkg);
        if (gi == globalByName.end())
        {
            gm_log("ext: '%s' is listed but neither in the project nor installed",
                pkg.c_str());
            continue;
        }
        fs::create_directories(extDir, ec);
        std::wstring gedName = gi->second.filename().wstring();
        fs::copy_file(gi->second, extDir / gedName,
            fs::copy_options::overwrite_existing, ec);
        if (ec)
        {
            gm_log("ext: could not import '%s': %s", pkg.c_str(),
                ec.message().c_str());
            ec.clear();
            continue;
        }
        gm_log("ext: imported '%s' from the global install", pkg.c_str());
        imported++;

        // Payload and action libraries. The GED's file list names the ORIGINAL
        // files (many .gml entries, all packed into one .dat), so only entries
        // that exist as real files next to the global .ged are companions —
        // everything else is package content already inside the .dat. Copying
        // per entry would instead re-copy the same payload once per listed file.
        GedMeta meta;
        if (read_ged_meta(gi->second, meta))
        {
            std::vector<std::string> copied;
            // The payload always shadows the package name.
            std::string datName = pkg + ".dat";
            fs::path dat = globalDir / datName;
            if (fs::is_regular_file(dat, ec))
            {
                fs::copy_file(dat, extDir / dat.filename(),
                    fs::copy_options::overwrite_existing, ec);
                if (!ec)
                {
                    copied.push_back(datName);
                    gm_log("ext: imported '%s'", datName.c_str());
                }
                ec.clear();
            }
            // Action libraries (.lib) and help files sit loose beside the
            // .ged under their own names.
            for (const std::string& fn : meta.files)
            {
                if (std::find(copied.begin(), copied.end(), fn) != copied.end())
                    continue;
                fs::path src = globalDir / fn;
                if (!fs::is_regular_file(src, ec)) { ec.clear(); continue; }
                fs::copy_file(src, extDir / src.filename(),
                    fs::copy_options::overwrite_existing, ec);
                if (!ec)
                {
                    copied.push_back(fn);
                    gm_log("ext: imported '%s'", fn.c_str());
                }
                ec.clear();
            }
        }
    }
    return imported;
}

int gm80_ext_import(const std::wstring& projDir, bool quiet)
{
    if (projDir.empty()) return 0;
    fs::path root(projDir);
    std::vector<std::string> wanted =
        read_list(root / L"settings" / L"extensions.txt");
    int n = ext_import(root / L"extensions", global_extensions_dir(), wanted);
    if (n) gm_log("ext: imported %d package(s) from the global install", n);
    (void)quiet;
    return n;
}

int gm80_ext_sync(const std::wstring& projDir, bool quiet)
{
    if (projDir.empty()) return 0;
    fs::path root(projDir);
    fs::path extDir = root / L"extensions";
    fs::path listFile = root / L"settings" / L"extensions.txt";

    std::error_code ec;
    std::vector<std::string> wanted = read_list(listFile);
    std::set<std::string> wantSet(wanted.begin(), wanted.end());

    // ---- Removal: present in the directory, absent from the list. ----
    int removed = 0;
    if (fs::is_directory(extDir, ec))
    {
        std::vector<fs::path> doomed;
        for (fs::directory_iterator it(extDir, ec), end; !ec && it != end;
             it.increment(ec))
        {
            if (!it->is_regular_file(ec) || !is_ged(it->path())) continue;
            GedMeta meta;
            if (!read_ged_meta(it->path(), meta)) continue;
            if (wantSet.count(meta.name)) continue;
            // Files first, the .ged last: a half-removed package then still
            // fails to parse rather than loading without its payload.
            std::string gedName = to_ansi_narrow(it->path().filename().wstring());
            std::vector<std::string> files = package_files(meta, gedName);
            for (const std::string& fn : files)
            {
                std::wstring wfn(fn.begin(), fn.end());
                fs::path target = extDir / wfn;
                if (!fs::is_regular_file(target, ec)) continue;
                if (DeleteFileW(target.c_str()))
                {
                    gm_log("ext: removed '%s' (not in extensions.txt)", fn.c_str());
                    removed++;
                }
            }
        }
    }

    // ---- Import: listed, but the directory has no .ged for it. ----
    int imported = ext_import(extDir, global_extensions_dir(), wanted);
    if (imported || removed)
        gm_log("ext: sync — %d imported, %d file(s) removed", imported, removed);
    (void)quiet;
    return imported * 1000 + removed;
}
