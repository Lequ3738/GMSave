// IDE hooks for GM 8.0 — verified injection points from IDA analysis
#include "pch.h"
#include "ide_hooks.h"
#include "gm80_addresses.h"
#include "delphi.h"
#include "gm80_save.h"
#include "gm80_load.h"
#include "gm80_ext_sync.h"
#include "gm80_ext_project.h"
#include "project_watcher.h"
#include "merge_flow.h"
#include "dead_asset_check.h"
#include "gm_log.h"
#include "gm80_diag.h"
#include "i18n.h"
#include <ctime>
#include <filesystem>
#include <exception>
#include <mutex>
#include <string>
#include <commdlg.h>

// Verified injection points from IDA:
//   Save: 0x5DAE36 in sub_5DAD60 — CALL sub_59BA38 (dialog save) → save_thunk
//   Save: 0x5DAD19 in sub_5DACB8 — CALL sub_59BA38 (direct save) → save_thunk
//   Load: 0x5D484A in sub_5D47BC — CALL sub_5D453C (load/open project) → load_thunk
//   Load: 0x5D496E in sub_5D489C — CALL sub_5D453C (import/build)
//   CmpTxt: 0x5DACEC in sub_5DACB8 — CALL CompareText(ext, ".gmk") → gmk_or_gm80_thunk

// Extension check strategy (mirrors gm82save's gm81_or_gm82):
//   1. Hook CompareText call at 0x5DACEC → test BOTH ".gmk" and ".gm80"
//   2. Hook BOTH save call sites (dialog + direct) → intercept .gm80 saves
//   This makes Ctrl+S directly save .gm80 without opening the dialog.

static void* g_gm_base = NULL;
static uint8_t g_orig_save_call[5] = {0}; // bytes at 0x5DAE36 (dialog save)
static uint8_t g_orig_direct_save[5] = {0}; // bytes at 0x5DAD19 (direct save)
static uint8_t g_orig_load_call[5] = {0}; // bytes at 0x5D484A
static uint8_t g_orig_cmptext_call[5] = {0}; // bytes at 0x5DACEC
static uint8_t g_orig_sub_5D453C[6] = {0}; // first 6 bytes of sub_5D453C
static void* g_trampoline_5D453C = nullptr; // trampoline: orig 6 bytes + JMP back

// CompareText hook: makes GM 8.0 recognize .gm80 as valid project extension
// Installed by patching the CALL CompareText at 0x5DACEC in sub_5DACB8.
// Strategy mirrors gm82save's gm81_or_gm82_inj: our hook tests BOTH ".gmk" AND ".gm80".

// Delphi AnsiStrings for compatibility — CompareText reads [ptr-4] for length
// Layout: [refcount=-1:4][length:4:4][data:N+padding]
#pragma pack(push, 1)
static const struct
{
    int32_t refcount;
    uint32_t length;
    char data[8];
} s_gm80_delphi_str = {-1, 5, ".gm80"};
static const struct
{
    int32_t refcount;
    uint32_t length;
    char data[8];
} s_gmk_delphi_str = {-1, 4, ".gmk"};
#pragma pack(pop)
static const char* const s_gm80_ext_ptr = s_gm80_delphi_str.data;
static const char* const s_gmk_ext_ptr = s_gmk_delphi_str.data;

// Variables referenced by naked asm — MUST be declared before the thunks that reference them
void* g_gm_base_ptr = NULL;
static uint32_t g_save_outer_addr = ADDR_SAVE_OUTER;
static uint32_t g_load_addr = ADDR_LOAD_PROJECT;

static int __stdcall check_and_do_gm80_load();

// CompareText hook — tests BOTH ".gm80" (our own constant; the binary string
// patch is disabled) and ".gmk" (backward compatibility with old .gmk
// projects). NOTE: this is what keeps Ctrl+S on a .gm80 project on the
// direct-save path (sub_5DACB8 compares the extension at 0x5DACEC and falls
// back to the save dialog when it doesn't match).
static int __stdcall gmk_or_gm80_hook(void* ext_data)
{
    int result;
    // Test ".gm80" first
    __asm {
        mov eax, ext_data
        mov edx, dword ptr [s_gm80_ext_ptr]
        mov ecx, dword ptr [g_gm_base_ptr]
        add ecx, ADDR_COMPARETEXT
        call ecx
        mov result, eax
    }
    if (result == 0) return 0;
    // Test ".gmk" for backward compatibility
    __asm {
        mov eax, ext_data
        mov edx, dword ptr [s_gmk_ext_ptr]
        mov ecx, dword ptr [g_gm_base_ptr]
        add ecx, ADDR_COMPARETEXT
        call ecx
        mov result, eax
    }
    return result;
}

// Naked thunk — replaces "call sub_40A0C8" at 0x5DACEC
// On entry: EAX = extension string data ptr, EDX = ".gmk" string data ptr
// On exit:  EAX = 0 if extension matches ".gmk" or ".gm80"
__declspec(naked) static void gmk_or_gm80_thunk()
{
    __asm {
        pushad // save ALL registers (EAX,ECX,EDX,EBX,ESP,EBP,ESI,EDI)
        push eax // push ext_data as __stdcall argument
        call gmk_or_gm80_hook // returns result in EAX, cleans up arg with ret 4
        mov [esp+28], eax // store result in saved EAX slot (offset 28 in pushad layout)
        popad // restore all registers, EAX now has our result
        ret
    }
}

// ==== Thunk for save interception ====
// Replaces the CALL to sub_59BA38 at 0x5DAE36.
// When GM's save dialog handler calls the save function, we intercept:
//   - If project path ends with .gm80: do multi-file save
//   - Otherwise: call original save function

// Read a Delphi AnsiString from a pointer-to-pointer
// Returns "" if invalid
static std::string read_delphi_str(void** ppStr)
{
    if (!ppStr || IsBadReadPtr(ppStr, 4)) return "(null ptr)";
    void* p = *ppStr;
    if (!p || IsBadReadPtr(p, 8)) return "(null str)";
    uint32_t* hdr = (uint32_t*)p;
    int32_t refcnt = (int32_t)hdr[0];
    uint32_t len = hdr[1];
    if (len > 4096 || refcnt < -10 || refcnt > 1000000) return "(invalid str header)";
    const char* data = (const char*)(hdr + 2);
    return std::string(data, len);
}

static std::wstring g_gm80_save_path;

static int __stdcall check_and_do_gm80_save()
{
    uint8_t* base = (uint8_t*)g_gm_base;

    char** ppProjPath = (char**)(base + 0x1EA27C);
    if (!ppProjPath || !*ppProjPath) return 0;
    char* projPath = *ppProjPath;
    size_t len = strlen(projPath);
    if (len < 6) return 0;

    // The save dialog now offers *.gm80 (IAT hook), so the path arrives as pure
    // "...\X.gm80" — the legacy "...\X.gm80.gmk" suffix handling was removed.
    bool is_gm80 = (_stricmp(projPath + len - 5, ".gm80") == 0);
    if (!is_gm80) return 0;

    int cch = MultiByteToWideChar(CP_ACP, 0, projPath, (int)len, NULL, 0);
    if (cch > 0)
    {
        g_gm80_save_path.resize(cch);
        MultiByteToWideChar(CP_ACP, 0, projPath, (int)len, &g_gm80_save_path[0], cch);
    }
    // GM80_ProjectPath carries the metadata FILE path (…\folder.gm80\name.gm80)
    // since that's GM's project-file semantics, but the save target is the
    // project FOLDER — normalize (…\X.gm80\Y.gm80 → …\X.gm80) so the save
    // doesn't silently write into the metadata file treated as a directory.
    {
        fs::path sp(g_gm80_save_path);
        std::wstring fn = sp.filename().wstring();
        std::wstring pn = sp.parent_path().filename().wstring();
        if (fn.size() > 5 && fn.compare(fn.size() - 5, 5, L".gm80") == 0 &&
            pn.size() > 5 && pn.compare(pn.size() - 5, 5, L".gm80") == 0)
        {
            g_gm80_save_path = sp.parent_path().wstring();
            gm_log("Save: normalized save path to folder '%S'", g_gm80_save_path.c_str());
        }
    }
    return 1; // handled .gm80 save
}

// Read a Delphi AnsiString from a global.
// Delphi AnsiString layout: [refcount:4][length:4][data:len][null]
// The global holds a pointer to the DATA (NOT the header).
// We verify by checking if p-4 contains a valid length.
static std::string read_global_str(uint32_t off)
{
    uint8_t* base = (uint8_t*)g_gm_base;
    char** pp = (char**)(base + off);
    if (!pp || IsBadReadPtr(pp, 4) || !*pp) return "";
    char* data = *pp;
    // data points to string chars; length is at data-4
    if (IsBadReadPtr(data - 4, 8)) return "";
    uint32_t len = *(uint32_t*)(data - 4);
    if (len > 2000) return ""; // invalid length, probably not a Delphi string
    if (IsBadReadPtr(data, len)) return "";
    return std::string(data, len);
}

// Read Delphi AnsiString from object field — direct memory access (no IsBadReadPtr)
static std::string obj_str(void* obj, int off)
{
    if (!obj || (uintptr_t)obj < 0x10000) return "";
    char** pp = (char**)((uint8_t*)obj + off);
    char* data = *pp;
    if (!data) return "";
    uint32_t len = (uint32_t)*(int32_t*)(data - 4);
    if (len == 0) return "";
    if (len > 200000) return std::string(data); // C string fallback
    return std::string(data, len);
}

// Read names from a separate parallel name array — direct memory access
static void read_name_array(
    uint8_t* base, uint32_t name_off, uint32_t cnt_off, std::vector<std::string>& out)
{
    uint32_t* names = *(uint32_t**)(base + name_off);
    uint32_t cnt = *(uint32_t*)(base + cnt_off);
    if (!names || !cnt || cnt > 50000) return;
    out.reserve(cnt);
    for (uint32_t i = 0; i < cnt; i++)
    {
        char* p = (char*)(uintptr_t)names[i];
        if (!p || (uintptr_t)p < 0x10000)
        {
            out.push_back("");
            continue;
        }
        uint32_t len = (uint32_t)*(int32_t*)(p - 4);
        if (len == 0 || len > 200000)
        {
            out.push_back(std::string(p));
            continue;
        }
        out.push_back(std::string(p, len));
    }
}

// Clear the 16 "updated/dirty" 1-byte bool flags that sub_59BA38 clears after save.
// Also strips ' *' from the GM IDE window title since the caption isn't auto-refreshed.
static void clear_updated_flags()
{
    uint8_t* base = (uint8_t*)g_gm_base;
    static const uint32_t flag_rvas[] = ADDR_DIRTY_FLAGS;
    for (int i = 0; i < 16; i++)
    {
        *(uint8_t*)(base + flag_rvas[i]) = 0;
    }

    // GM doesn't auto-refresh the title bar after flags are cleared.
    // Find the IDE window and strip ' *' from its caption.
    HWND hWnd = GetForegroundWindow();
    if (hWnd)
    {
        char caption[512];
        int len = GetWindowTextA(hWnd, caption, sizeof(caption));
        if (len > 2)
        {
            // Look for " * - Game Maker" pattern and remove " *"
            char* star = strstr(caption, " * - Game Maker");
            if (star)
            {
                memmove(star, star + 2, strlen(star + 2) + 1);
                SetWindowTextA(hWnd, caption);
            }
        }
    }
}

static void gm80_progress_show();
static void gm80_progress_step(int pos);
static void gm80_progress_close();
static void save_progress_sink(int pct);

// SEH guard for the save pass (2026-09-09): the project has no /EHa, so an
// access violation inside the Delphi interop (e.g. a corrupt AnsiString read
// via RS) would surface in the IDE process as a crash dialog. C++ exceptions
// (0xE06D7363) pass through so do_gm80_save_if_needed's catch(...) still
// performs proper unwinding. Must be its own function (C2712).
static bool gm80_save_seh(void* base, const std::wstring& path)
{
    __try
    {
        return gm80_save_to_path(base, path);
    }
    __except (GetExceptionCode() == 0xE06D7363 /* MS C++ EH */
                  ? EXCEPTION_CONTINUE_SEARCH
                  : EXCEPTION_EXECUTE_HANDLER)
    {
        gm_log("Save: SEH exception 0x%X", GetExceptionCode());
        return false;
    }
}

static void __stdcall do_gm80_save_if_needed()
{
    // Hard gate: the last .gm80 load failed, so the IDE's resource arrays are
    // half-initialized. Serializing them would write a stub project over the
    // real files, and the stale-resource cleanup at the end of a save would
    // delete files that "disappeared" only because the load aborted. Refuse
    // before touching anything — the agent's fix→sync loop is the only way out
    // (sync retries a plain reload against the disk).
    // Return 0 = "save handled, nothing written": save_thunk turns that into
    // success for GM, so the IDE does not fall back to the native .gmk path.
    if (gm80_load_last_failed())
    {
        gm_log("Save: REFUSED — last project load failed, IDE memory is "
               "half-initialized");
        if (gm80_ui_quiet())
        {
            gm80_ui_suppressed(2);
        }
        else
        {
            MessageBoxW(gm80_prompt_owner(),
                tr(L"The project did not finish loading, so Game Maker's memory "
                   L"holds only a partial project.\r\n\r\n"
                   L"Saving now would overwrite the real files with that "
                   L"partial state and delete resources that failed to load.\r\n\r\n"
                   L"Fix the project files on disk and reload the project "
                   L"(or run sync from the external agent) before saving.",
                   L"工程没有载入完成，Game Maker 内存里只有残缺的工程数据。\r\n\r\n"
                   L"现在保存会用这份残缺状态覆盖真实文件，并删除那些没能载入的资源。\r\n\r\n"
                   L"请先修好磁盘上的工程文件并重新载入工程（或从外部 agent 执行"
                   L"同步），然后再保存。"),
                L"Game Maker 8.0",
                MB_OK | MB_ICONERROR | MB_TOPMOST);
        }
        // The watcher was not stopped yet on this path; it keeps running so a
        // later external fix is still noticed.
        return;
    }
    // Stop the file watcher first so our own writes are never seen as foreign.
    project_watcher_stop();
    // Save-side conflict check: disk carries external changes our snapshot
    // doesn't know about (e.g. the user dismissed the reload prompt earlier).
    // Ask every time — a silent overwrite could discard unseen external edits.
    bool diskDiffers = false;
    { GmPerfSpan _pf("merge.disk_differs");
      diskDiffers = merge_flow_disk_differs(g_gm80_save_path); }
    if (diskDiffers)
    {
        gm_log("Save: external changes detected on disk");
        // Quiet lease (external agent driving the IDE): a box nobody answers
        // would stall the save hook forever. Refuse without writing and let
        // the agent poll the sync block instead.
        if (gm80_ui_quiet())
        {
            gm_log("Save: refused — external changes on disk while UI suppressed");
            gm80_ui_suppressed(1);
            // This hook stopped the watcher on entry — re-arm it, or external
            // changes stay undetected until the next save.
            if (!project_watcher_is_running())
                project_watcher_start(g_gm80_save_path);
            return;
        }
        // MessageBox caps this prompt at three choices — "review first" is a
        // watcher-gate feature. The tool still opens here whenever the merge
        // carries conflicts, which covers the cases worth inspecting.
        int r = MessageBoxW(gm80_prompt_owner(),
            tr(L"The project files on disk have been modified outside Game "
               L"Maker.\r\n\r\n"
               L"Yes = merge the external changes and reload first, then "
               L"save (recommended)\r\n"
               L"No = overwrite the external changes with this save\r\n"
               L"Cancel = do not save now",
               L"磁盘上的工程文件已在 Game Maker 之外被修改。\r\n\r\n"
               L"是 = 先合并外部更改并重载，然后保存（推荐）\r\n"
               L"否 = 用本次保存覆盖外部更改\r\n"
               L"取消 = 暂不保存"),
            L"Game Maker 8.0",
            MB_YESNOCANCEL | MB_ICONWARNING | MB_SETFOREGROUND);
        if (r == IDCANCEL)
        {
            gm_log("Save: cancelled at the conflict prompt");
            // This hook stopped the watcher on entry — re-arm it, or external
            // changes stay undetected until the next save.
            if (!project_watcher_is_running())
                project_watcher_start(g_gm80_save_path);
            return;
        }
        if (r == IDYES)
        {
            // Full merge flow (analysis → editor gate → tool → reload). The
            // flow's editor gate handles open editor windows uniformly for
            // both entry paths (this hook used to reload right under them).
            // After it returns the IDE holds the merged state — nothing left
            // to save for this Ctrl+S.
            MergeFlowResult mf = merge_flow_run(g_gm80_save_path, false);
            const bool reloaded = mf == MergeFlowResult::RELOADED;
            if (!reloaded)
            {
                // RELOADED is the only outcome where the IDE holds the merged
                // state. The two reload failures leave it stale or blanked, so
                // they must be named in the log — the save is silently skipped
                // either way, and nothing else will mention why.
                const char* why = "the flow did not reach a reload";
                if (mf == MergeFlowResult::RELOAD_FAILED)
                    why = "the merged project failed to load; IDE memory is now blank";
                else if (mf == MergeFlowResult::RELOAD_BLOCKED)
                    why = "the merged project was refused by the load preflight";
                else if (mf == MergeFlowResult::NOTHING_TO_DO)
                    why = "the disk matched the snapshot — nothing to merge";
                else if (mf == MergeFlowResult::NO_RELOAD)
                    why = "the flow returned without reloading";
                gm_log("Save: merge flow result=%d — %s", (int)mf, why);
            }
            // This hook stopped the watcher on entry and the flow only
            // restarts it through a successful reload. If we got here without
            // one (user cancelled, or the apply aborted because the disk
            // moved under the tool), re-arm so FUTURE external edits are
            // still detected. project_watcher_start re-baselines SAVE_END,
            // so changes already on disk stay masked here — the disk_differs
            // check at the top of this hook catches those on the next save.
            if (!reloaded && !project_watcher_is_running())
                project_watcher_start(g_gm80_save_path);
            return;
        }
        // IDNO falls through: this save overwrites; the snapshot refresh
        // below re-baselines so later external changes are detected cleanly.
    }
    // "Overwrite the external changes": the smart save would skip the very
    // resources whose files were edited outside (their timestamps are old), so
    // tell it to rewrite them. Only reached when the user chose to overwrite.
    if (diskDiffers)
    {
        std::vector<std::wstring> changed;
        merge_flow_collect_disk_changes(g_gm80_save_path, changed);
        if (!changed.empty())
        {
            gm_log("Save: overwriting %zu externally changed file(s)",
                changed.size());
            gm80_save_mark_external(g_gm80_save_path, changed);
        }
    }
    gm_log("Save: writing .gm80 to '%S'", g_gm80_save_path.c_str());
    gm80_progress_show();
    // One bar, two windows: the save pass fills 8..78, the snapshot refresh
    // that follows it re-installs and fills 78..98. Both report through the
    // same sink, so the bar tracks the work instead of sitting on one value.
    gm80_save_progress_install(&save_progress_sink, 8, 78);
    bool ok = false;
    {
        GmPerfSpan _pf("save.ctrl_s");
        try
        {
            if (!gm80_save_seh(g_gm_base, g_gm80_save_path)) gm_log("Save: ERROR");
            else
            {
                gm_log("Save: .gm80 complete");
                clear_updated_flags();
                // extensions.txt was just rewritten from the in-memory enabled
                // set, so it is now the authoritative package list: bring the
                // project's own extensions\ directory in step with it (import
                // what the list names, drop what it doesn't). Must run before
                // the watcher re-arms, or our own copies read as foreign.
                gm80_ext_sync(g_gm80_save_path, gm80_ui_quiet());
                // Re-arm the watcher + SAVE_END so subsequent foreign edits are seen.
                project_watcher_start(g_gm80_save_path);
                project_watcher_mark_saved();
                // Disk == IDE memory now → this is the new three-way merge base.
                // The save's write journal feeds the refresh: what was just
                // written skips the re-read + re-hash entirely.
                gm80_save_progress_install(&save_progress_sink, 78, 98);
                merge_flow_snapshot_refresh(g_gm80_save_path,
                    &gm80_save_written_files());
                // The sync above is part of the saved state — adopt it as the
                // extensions baseline so the watcher doesn't see our own work
                // as a foreign change and reload right after saving.
                gm80_ext_ack(g_gm80_save_path);
                ok = true;
            }
        }
        catch (const std::exception& e)
        {
            (void)e; // referenced only by the Debug log below; keep Release warning-free
            gm_log("Save: EXCEPTION: %s", e.what());
        }
        catch (...)
        {
            gm_log("Save: UNKNOWN EXCEPTION");
        }
    }
    gm80_save_progress_uninstall();
    gm80_progress_step(100);
    gm80_progress_close();
    // Show diagnostics (e.g. applies_to pointing at a deleted object) only AFTER
    // the progress form is closed so the dialog isn't buried under it.
    if (ok && gm80_diag_any()) gm80_diag_show();
    // A failed save is currently always a resource-name validation error. Show
    // it only AFTER the progress form is closed so the dialog isn't buried
    // under the "Saving…" window.
    if (!ok)
    {
        const std::string& err = gm80_save_last_error();
        if (gm80_ui_quiet())
        {
            gm_log("Save: failed — %s (UI suppressed)", err.c_str());
            gm80_ui_suppressed(2);
        }
        else if (!err.empty())
        {
            std::string msg = "Cannot save project:\r\n" + err +
                ".\r\n"
                "Rename it and try again.";
            MessageBoxA(
                gm80_prompt_owner(), msg.c_str(), "Game Maker 8.0", MB_OK | MB_ICONERROR);
        }
    }
}
// .gmk save prep: GM's save inner writes via RELATIVE paths (it relies on
// the open dialog having set the cwd to the project folder — verified: the
// save failure surfaces as a Delphi EFCreateError caught by Outer's SEH →
// "cannot create file"). Set the cwd to the project file's folder before
// handing control back to GM, and log the context.
static void __stdcall log_gmk_save_ctx()
{
    char cwd[MAX_PATH];
    GetCurrentDirectoryA(sizeof(cwd), cwd);
    uint8_t* base = (uint8_t*)GetModuleHandle(NULL);
    char** pp = (char**)(base + 0x1EA27C);
    gm_log("GMK save ctx: cwd='%s' projPath='%s'", cwd,
        (pp && *pp && !IsBadStringPtrA(*pp, 1024)) ? *pp : "(null/bad)");
    if (pp && *pp && !IsBadStringPtrA(*pp, 1024))
    {
        char dir[MAX_PATH];
        strcpy_s(dir, *pp);
        char* slash = strrchr(dir, '\\');
        if (slash)
        {
            *slash = '\0';
            if (SetCurrentDirectoryA(dir)) gm_log("GMK save ctx: cwd set to '%s'", dir);
        }
        DWORD attrs = GetFileAttributesA(*pp);
        if (attrs == INVALID_FILE_ATTRIBUTES)
        {
            gm_log("GMK save ctx: target file attrs FAIL err=%u", GetLastError());
        }
        else
        {
            gm_log("GMK save ctx: target attrs=0x%X readonly=%d", attrs,
                (attrs & FILE_ATTRIBUTE_READONLY) ? 1 : 0);
        }
    }
}

// Progress form helpers (GM 8.0): sub_599620 shows the form + sets title +
// resets the bar; sub_5996B8 steps it; sub_5996D8 closes it.
static void gm80_progress_show()
{
    uint8_t* base = (uint8_t*)GetModuleHandle(NULL);
    uint32_t fn = (uint32_t)base + 0x199620;
    uint32_t title = (uint32_t)base + 0x19BCD0; // GM's save title string var
    __asm {
        mov eax, title
        call fn
    }
}
static void gm80_progress_step(int pos)
{
    // Position is passed in EAX (PBM_SETPOS via sub_49C530); the GM function
    // ends with Application.ProcessMessages, so each step repaints the bar.
    if (pos < 0) pos = 0;
    if (pos > 100) pos = 100;
    uint8_t* base = (uint8_t*)GetModuleHandle(NULL);
    uint32_t fn = (uint32_t)base + 0x1996B8;
    __asm {
        mov eax, pos
        call fn
    }
}

// Sink adapter: the save pass (and the snapshot refresh after it) reports its
// own 0..100, gm80_progress_step maps it into the installed window position
// and shows it on the bar.
static void save_progress_sink(int pct) { gm80_progress_step(pct); }
static void gm80_progress_close()
{
    uint8_t* base = (uint8_t*)GetModuleHandle(NULL);
    uint32_t fn = (uint32_t)base + 0x1996D8;
    __asm { call fn }
}

// Free a Delphi OBJECT via GM's own TObject.Free (sub_404590: `if Self<>nil
// then call vmt[-4]` = virtual Destroy — verified in IDA 2026-09-09).
static void free_delphi_obj(void* obj)
{
    if (!obj) return;
    uint8_t* base = (uint8_t*)GetModuleHandle(NULL);
    if (!base) return;
    uint32_t fn = (uint32_t)base + 0x4590; // TObject.Free
    __asm {
        mov eax, obj
        mov ecx, fn
        call ecx
    }
}

// gm82save-style .gmk save: create the stream the same way Outer does
// (ClassCreate on off_4EA854), run GM's save Inner on it, then dump the
// stream memory to the project file. Bypasses Outer entirely — its SEH
// turns exceptions from the post-Inner backup-file handling (which gets a
// NULL path argument on our call path) into the "cannot create file" dialog.
// Verified: Inner alone returns 1 with a full 0xACC54-byte stream.
static void __stdcall do_gmk_save_direct()
{
    // A .gmk save changes the project type — stop watching the old .gm80 dir.
    project_watcher_stop();
    uint8_t* base = (uint8_t*)GetModuleHandle(NULL);
    if (!base) return;
    char** pp = (char**)(base + 0x1EA27C);
    if (!pp || !*pp || IsBadStringPtrA(*pp, 1024))
    {
        gm_log("GMK direct save: no project path");
        return;
    }
    const char* gmkPath = *pp;

    gm80_progress_show(); // "saving" progress form
    uint32_t cls = *(uint32_t*)(base + 0xEA854);
    if (cls < 0x400000) cls = *(uint32_t*)(base + 0xEA8A0);
    void* stream = nullptr;
    __asm {
        mov dl, 1
        mov eax, cls
        mov ecx, 0x404560 // @ClassCreate
        call ecx
        mov stream, eax
    }
    if (!stream)
    {
        gm_log("GMK direct save: stream create failed");
        gm80_progress_close();
        return;
    }
    gm80_progress_step(30);
    int ok = 0;
    __try
    {
        __asm {
            mov eax, stream
            mov ecx, 0x59B620 // GM80_SaveProject_Inner
            call ecx
            mov ok, eax
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        gm_log("GMK direct save: Inner exception code=0x%X", GetExceptionCode());
        gm80_progress_close();
        return;
    }
    if (!ok)
    {
        gm_log("GMK direct save: Inner returned 0");
        free_delphi_obj(stream); // leak fix
        gm80_progress_close();
        return;
    }
    // Stream layout (verified by probing for the .gmk magic 0x12D591):
    // +0 vtable, +4 FMemory (data pointer), +8 FSize.
    uint8_t* mem = *(uint8_t**)((uint8_t*)stream + 4); // FMemory
    uint32_t size = *(uint32_t*)((uint8_t*)stream + 8); // FSize
    gm_log("GMK direct save: stream mem=0x%X size=%u", (uint32_t)mem, size);
    if (!mem || size == 0 || size > 64 * 1024 * 1024)
    {
        gm_log("GMK direct save: bad stream content");
        free_delphi_obj(stream); // leak fix
        gm80_progress_close();
        return;
    }
    gm80_progress_step(60);
    FILE* f = fopen(gmkPath, "wb");
    if (!f)
    {
        gm_log("GMK direct save: fopen fail err=%u", GetLastError());
        free_delphi_obj(stream); // leak fix
        gm80_progress_close();
        return;
    }
    size_t w = fwrite(mem, 1, size, f);
    fclose(f);
    free_delphi_obj(stream); // scratch stream (leak fix)
    gm80_progress_step(90);
    gm80_progress_close();
    gm_log("GMK direct save: wrote %u bytes to '%s'", (uint32_t)w, gmkPath);
    if (w == size)
    {
        clear_updated_flags();
    }
}

__declspec(naked) static void save_thunk()
{
    __asm {
        pushad
        call check_and_do_gm80_save // returns 1 if .gm80, 0 if normal
        mov dword ptr [esp+28], eax // stash result in pushad's EAX slot
        popad
        test eax, eax
        jnz gm80_save

        // Normal .gmk: gm82save-style direct save (bypasses Outer's SEH trap)
        pushad
        call log_gmk_save_ctx
        call do_gmk_save_direct
        popad
        jmp done

gm80_save:
        pushad
        call do_gm80_save_if_needed // .gm80 multi-file save
        popad
        xor eax, eax // return 0 (success) to GM

done:
        ret
    }
}

// Static to pass file path from naked thunk to C function
static const char* g_load_file_path = nullptr;
static void* g_msg_trampoline = nullptr; // trampoline for ShowMessage hook
static const char* g_msg_text = nullptr; // EAX passed to ShowMessage

// One-shot suppression for GM's own load-failure box. When a .gm80 load fails,
// GM80_LoadRecentProject's failure branch (0x59B954) calls sub_4518B0 with
// "加载错误: 文件已损坏" and then InitializeProject. That box is modal and NOT
// under the quiet lease (sub_4518B0 is GM code we do not own), so it stays on
// screen and every later sync sees "a non-editor modal is open" → deferred/2.
// The agent's fix→sync loop could then never converge. The flag is raised by
// every caller that triggers a load it will report itself (initial open and the
// sync reload) and consumed here, so exactly one box per reported failure is
// swallowed — every other GM message still appears.
//
// Non-static: gm80_arm_failure_box_swallow() (project_watcher.cpp) sets it.
volatile LONG g_swallow_next_msg = 0;

// Log function for ShowMessage hook — callerAddr is the ORIGINAL return address.
// Returns 1 when the caller must skip the original sub_4518B0 call.
static int __stdcall msg_log(void* callerAddr)
{
    uint8_t* base = (uint8_t*)GetModuleHandle(NULL);
    uint32_t callerRva = base ? (uint32_t)((uint8_t*)callerAddr - base) : 0;

    // Read message string (Delphi AnsiString)
    const char* msg = g_msg_text;
    char buf[256] = {0};
    if (msg && !IsBadStringPtrA(msg, 512))
    {
        uint32_t len = *(uint32_t*)(msg - 4);
        if (len < 250)
        {
            memcpy(buf, msg, len);
            buf[len] = 0;
        }
    }
    // The failure box is raised by GM right after our own load report was
    // published, and 0x59B954 is the only site allowed to be swallowed.
    //
    // Order matters: the caller check comes FIRST and the flag is consumed
    // only on a match. Consuming first burned the one-shot on any unrelated
    // sub_4518B0 that happened in between (Release builds differ in timing
    // here), so the box we meant to swallow was the one that got through.
    if (callerRva == 0x19B954 && InterlockedExchange(&g_swallow_next_msg, 0) != 0)
    {
        gm_log("ShowMessage SUPPRESSED (load failure already reported): text='%s'",
            buf);
        return 1;
    }
    gm_log("ShowMessage called: text='%s' callerRVA=0x%X (callerAddr=0x%p)", buf,
        callerRva, callerAddr);
    return 0;
}

// Thunk for ShowMessage hook — logs message + original caller RVA, and skips the
// original call when msg_log says so.
//
// Stack discipline: on entry [esp] = the call's return address. After the three
// pushes, [esp+12] is that return address (what msg_log wants) and the saved EAX
// sits at [esp]. msg_log is __stdcall, so it pops its own argument and the two
// register pops leave [esp] = saved EAX, [esp+4] = return address.
//
// The swallow path must therefore `pop eax` and then `jmp` through the return
// address that is now at [esp] — NOT `ret`: `ret` would pop the saved EAX as the
// target and jump into the message string. That was the bug: the box was
// skipped but the caller returned into garbage.
__declspec(naked) static void msg_hook_thunk()
{
    __asm {
        push eax // Save message ptr
        mov g_msg_text, eax // Static for log function
        push ecx
        push edx
        push dword ptr [esp+12] // Original return addr (at esp+12: after eax,ecx,edx pushes)
        call msg_log // msg_log(original_caller_addr) -> EAX 1 = swallow
        pop edx // Restore original EDX
        pop ecx // Restore original ECX
        test eax, eax
        jnz swallow
        pop eax // Restore EAX (message string)
        jmp dword ptr [g_msg_trampoline] // Execute original ShowMessage
    swallow:
        pop eax // Discard the message pointer; [esp] is now the return address
        ret
    }
}

// Native (.gmk) load path succeeded → the dead-asset entry becomes active.
// Standalone helper so the naked thunk below can call it (symbols referenced
// from __asm must already be defined).
static void __stdcall enable_dead_asset_menu()
{
    dead_asset_check_set_project(true);
}

// Called at 0x59B91B (replaces call sub_59B28C).
// At this point: InitializeProject has run, Delphi MM is ready.
// EAX = TStream containing loaded file data.
// Must return AL=1 (success) or AL=0 (failure).
__declspec(naked) static void parse_gmk_or_gm80_thunk()
{
    __asm {
        push eax // Save stream
        // Read project path from GM80_ProjectPath global
        push ebx
        mov ebx, dword ptr [g_gm_base_ptr]
        mov eax, dword ptr [ebx + 0x1EA27C] // GM80_ProjectPath
        pop ebx
        mov g_load_file_path, eax
        // Check if it's .gm80
        pushad
        call check_and_do_gm80_load // Returns 1 if .gm80 & loaded OK
        mov [esp+28], eax // Store in pushad EAX slot
        popad
        pop ecx // Clean up saved stream
        cmp eax, 0
        je call_original
        cmp eax, 1
        je handled_ok
        // .gm80 handled but FAILED: return AL=0 without running the native
        // loader (it would try to parse the .gm80 metadata file as a binary
        // project and leave a worse, partially-loaded state).
        xor al, al
        ret

handled_ok:
        // .gm80 handled successfully: AL=1
        mov al, 1
        ret

call_original:
        // Not .gm80: call original sub_59B28C(EAX=stream).
        // EAX was clobbered by check_and_do_gm80_load; the saved stream is in
        // ECX (popped above) — restore it into EAX before the call.
        mov eax, ecx // EAX = saved stream (original call arg)
        mov ecx, dword ptr [g_gm_base_ptr]
        add ecx, 0x19B28C // sub_59B28C
        call ecx
        // Native project loaded OK → enable the dead-asset menu entry.
        cmp al, 0
        je done
        pushad
        call enable_dead_asset_menu
        popad
done:
        ret // AL = original result
    }
}

// Check if the file path (passed in EAX to sub_5D453C) is a .gm80 project.
// Returns 1 = .gm80 handled successfully, 0 = not ours (run the native
// loader), -1 = .gm80 detected but the load failed — the stubs must return
// failure WITHOUT falling back to the native .gmk loader (which would try to
// parse the .gm80 metadata file as a binary project and leave a worse state).
static int __stdcall check_and_do_gm80_load()
{
    const char* projPath = g_load_file_path;
    if (!projPath) return 0;
    // Validate pointer before using it (prevent crash on garbage ptr during startup)
    if (IsBadStringPtrA(projPath, 512)) return 0;
    size_t len = strlen(projPath);
    if (len < 6)
    {
        gm_log("check_gm80: len=%u path='%s' -> 0", (uint32_t)len, projPath);
        return 0;
    }
    bool is_gm80 = (_stricmp(projPath + len - 5, ".gm80") == 0);
    if (!is_gm80)
    {
        gm_log("check_gm80: not .gm80 path='%s' -> 0", projPath);
        // .gmk has no project-level packages; drop the previous project's
        // directory so the action-library redirect stops pointing into it.
        // The compile/run path also reaches this hook with the game's temp
        // .exe — that is not a project switch. Clearing there would blank
        // g_projectDir before GM80_SaveExtensions builds the game, and the
        // .dat redirect would silently fall back to the global package.
        size_t elen = strlen(projPath);
        bool is_exe = elen >= 4 && _stricmp(projPath + elen - 4, ".exe") == 0;
        if (!is_exe)
        {
            gm80_ext_project_clear();
            // A native project is now open; the previous .gm80 load report no
            // longer describes the IDE state.
            gm80_load_report_reset();
        }
        return 0;
    }

    gm_log("Load: .gm80 detected '%s'", projPath);

    // The ForceSync channel must exist before the first SUCCESSFUL load: if
    // this load fails, IDE memory is left empty and the only recovery is a
    // plain reload — which the agent triggers through that channel. Remember
    // the metadata path too (GM80_ProjectPath is written only on success).
    project_watcher_ensure_timer_window();
    project_watcher_note_gm80_path(projPath);

    int wlen = MultiByteToWideChar(CP_ACP, 0, projPath, (int)len, NULL, 0);
    if (wlen <= 0) return -1;
    std::wstring wpath(wlen, L'\0');
    MultiByteToWideChar(CP_ACP, 0, projPath, (int)len, &wpath[0], wlen);

    // The path points to the .gm80 metadata FILE. Use parent directory.
    fs::path loadPath(wpath);
    if (fs::is_regular_file(loadPath))
    {
        gm_log("Load: path is file, using parent dir");
        loadPath = loadPath.parent_path();
    }
    std::wstring dirPath = loadPath.wstring();

    // Direct Delphi object creation via gm80_load_project
    // (Delphi MM is ready — InitializeProject already ran at this point)
    bool loaded = false;
    { GmPerfSpan _pf("load.open"); loaded = gm80_load_project(g_gm_base, dirPath); }
    if (loaded)
    {
        gm_log("Load: .gm80 direct Delphi objects — SUCCESS");
        dead_asset_check_set_project(true); // enable the Scripts-menu entry
        // Start the file watcher so external edits are detected (merge flow:
        // silent auto-apply when clean, GMSaveMerge tool on conflicts).
        project_watcher_start(dirPath);
        // Disk == IDE memory → snapshot the three-way merge base.
        merge_flow_snapshot_refresh(dirPath);
        // Adopt the extensions\ state just loaded as the change baseline, so
        // an external package change after this point is what triggers a
        // reload (not the packages that were already there).
        gm80_ext_ack(dirPath);
        return 1;
    }

    gm_log("Load: gm80_load_project failed");
    // The project did not load: GM already ran InitializeProject before our
    // hook, so the resource arrays are half-initialized. Leaving them is itself
    // dangerous — the save hook would serialize that stub over the real files.
    // Clear the project (child forms + path; GM's failure branch does the
    // re-initialization right after this returns). The load report stays
    // published so the agent can read why it failed.
    //
    // Arm the one-shot box swallow: GM's failure branch will raise
    // "加载错误: 文件已损坏" for a load we have already reported in detail, and
    // that modal is not under the quiet lease — it would keep every later sync
    // deferred. The flag is consumed by that exact call site only.
    InterlockedExchange(&g_swallow_next_msg, 1);
    gm80_close_project_silent();
    return -1;
}

// ==== Function-level hook for sub_5D453C (load project) ====
// Hooks the FUNCTION ENTRY itself, catching ALL call paths to sub_5D453C
// (both open-project and compile). For .gm80 projects it routes to our
// loader; otherwise the trampoline runs the original function.
// Trampoline: executes original first 6 bytes, then JMPs back to sub_5D453C+6.
__declspec(naked) static void load_func_hook()
{
    __asm {
        // On entry: [esp]=ret_addr, EAX=path, EDX=arg1, ECX=arg2
        push eax // Save file path
        mov g_load_file_path, eax // Static for C function
        push ecx // Save arg2
        push edx // Save arg1
        pushad
        call check_and_do_gm80_load // Returns 1 if handled
        mov [esp+28], eax // Store in pushad EAX slot
        popad // EAX=result; EDX/ECX restored
        pop edx // EDX = original arg1
        pop ecx // ECX = original arg2
        // [esp] = original EAX (file path), [esp+4] = ret_addr
        test eax, eax // 0 = not ours
        jz not_handled
        cmp eax, 1
        je handled_ok
        // .gm80 handled but FAILED: report failure to sub_5D453C's caller and
        // do NOT run the native loader on the .gm80 metadata file.
        pop eax // Discard saved file path
        xor eax, eax
        ret

not_handled:
        // Not handled: jump to the trampoline with the original registers.
        pop eax // Discard original file path
        mov eax, dword ptr [g_load_file_path] // EAX = path (a1)
        // EAX=path, EDX=arg1, ECX=arg2, [esp]=ret_addr — perfect for trampoline
        jmp dword ptr [g_trampoline_5D453C]

handled_ok:
        // [esp] = original EAX, [esp+4] = ret_addr
        pop eax // Discard saved file path
        mov eax, 1 // sub_5D453C returns a bool (tail: movzx eax,[ebp+var_9]);
        // callers do `test al, al` (0x5D4973). Returning the popped path
        // pointer left AL = pointer's low byte — 0 about once in 64 calls,
        // making the compile flow sporadically treat the load as failed
        // (verified in IDA 2026-09-09).
        ret // Return directly to sub_5D453C's caller
    }
}

// Project path override for the three places that read GM80_ProjectPath on an
// exe-producing path. Each is patched from `mov eax, GM80_ProjectPath` (5
// bytes, A1+imm32) to `call compile_path_eax`, which returns the .gm80 FOLDER
// (…\X.gm80) instead of the metadata file (…\X.gm80\Y.gm80):
//
//   0x5DBF2B  run-game — becomes CreateProcessA's lpCurrentDirectory, i.e. the
//             running game's working_directory. The functional one.
//   0x5DBF14  run-game — only renames the temp exe; the value reaches
//             GM80_WriteStandaloneExe as EDX, which that function never reads.
//   0x5DAECD  export — only the default file name of the "save as .exe" dialog
//             (ChangeFileExt → SaveDialog.FileName).
//
// 0x1EA27C itself is never modified — IDE semantics (history, open, save) stay
// on the metadata-file path.
//
// The consumers read the result as a Delphi AnsiString (length at [ptr-4]), so
// the returned pointer MUST be a real Delphi string — a bare C buffer makes
// them read garbage. Hence the static refcount/-1 header below.
//
// One static buffer backs all three sites. Safe because each site reads the
// value and consumes it immediately (ChangeFileExt / ExtractFileDir copy it)
// before any other patched site can run — they belong to disjoint flows.
static const char* __stdcall get_compile_folder()
{
    uint8_t* base = (uint8_t*)GetModuleHandle(NULL);
    static struct
    {
        int32_t refcount;
        uint32_t length;
        char data[MAX_PATH + 8];
    } s_str = {-1, 0, ""};
    if (!base) return s_str.data;
    char** pp = (char**)(base + 0x1EA27C);
    if (!pp || !*pp || IsBadStringPtrA(*pp, 1024)) return s_str.data;
    strcpy_s(s_str.data, *pp);
    char* slash = strrchr(s_str.data, '\\');
    if (slash)
    {
        *slash = '\0';
        const char* leaf = strrchr(s_str.data, '\\');
        leaf = leaf ? leaf + 1 : s_str.data;
        if (!(strlen(leaf) > 5 && _stricmp(leaf + strlen(leaf) - 5, ".gm80") == 0))
        {
            // not a .gm80 folder — keep the original path (.gmk etc.)
            strcpy_s(s_str.data, *pp);
        }
    }
    s_str.length = (uint32_t)strlen(s_str.data);
    gm_log("compile eax: project path -> '%s'", s_str.data);
    return s_str.data;
}

__declspec(naked) static void compile_path_eax()
{
    __asm {
        pushad
        call get_compile_folder
        mov dword ptr [esp+28], eax
        popad
        ret
    }
}

// ==== Save/Open dialog filter hooks ====
// GM's project dialogs only offer "*.gmk". Patch the IAT entries for
// GetSaveFileNameA/GetOpenFileNameA so project dialogs also offer .gm80
// (mirrors gm82save's dialog adaptation; GM 8.1 offers .gm81/.gm82).
static BOOL(WINAPI* g_real_GetSaveFileNameA)(LPOPENFILENAMEA) = nullptr;
static BOOL(WINAPI* g_real_GetOpenFileNameA)(LPOPENFILENAMEA) = nullptr;

// OPENFILENAME.lpstrFilter is NUL-separated pairs, double-NUL terminated
// ("Name\0*.ext\0Name2\0*.ext2\0\0") — NOT Delphi's '|' format.
static const char k_gm80_filter[] = "GameMaker 8.0 files (*.gmk)\0*.gmk\0"
    "GameMaker 8.0 project (*.gm80)\0*.gm80\0"
    "All files (*.*)\0*.*\0\0";

// lpstrFilter 是 NUL 分隔的多段串（"名称\0*.ext\0名称2\0*.ext2\0\0"）。
// strstr() 在第一个 NUL 处停止，只搜首段——项目 filter 首段是 "Game Maker
// files"，搜 "*.gmk" 永远命中不了第二段。必须逐段遍历（2026-08-16）。
static bool filter_has_gmk(LPCSTR f)
{
    if (!f) return false;
    while (*f)
    {
        if (strstr(f, "*.gmk")) return true;
        f += strlen(f) + 1;
    }
    return false;
}

static BOOL WINAPI gm80_get_save_file_name(LPOPENFILENAMEA ofn)
{
    // 2026-08-16: 逐段匹配 "*.gmk"。旧版 strstr(filter, "Game Maker")
    // 误伤保存精灵/背景/输入输出资源（filter 首段都含 "Game Maker" 字样）；
    // 首次改 strstr(filter, "*.gmk") 也不行——strstr 在首段 "Game Maker files"
    // 内的 NUL 处截断，永远到不了第二段的 *.gmk。项目对话框 filter：
    //   SAVE [Game Maker files][*.gmk]
    //   OPEN [Game Maker files][*.gm6;*.gmk][Old Game Maker files][*.gmd]...
    if (ofn && filter_has_gmk(ofn->lpstrFilter))
    {
        ofn->lpstrFilter = k_gm80_filter;
        if (ofn->lpstrDefExt && ofn->lpstrDefExt[0]) ofn->lpstrDefExt = "gm80";
    }
    return g_real_GetSaveFileNameA(ofn);
}

static BOOL WINAPI gm80_get_open_file_name(LPOPENFILENAMEA ofn)
{
    // 2026-08-16: 逐段匹配 "*.gmk"，理由同上。
    if (ofn && filter_has_gmk(ofn->lpstrFilter))
    {
        ofn->lpstrFilter = k_gm80_filter;
    }
    return g_real_GetOpenFileNameA(ofn);
}

// Patch the comdlg32 IAT entries in the target image.
static void hook_comdlg32_iat(HMODULE gm_base)
{
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)gm_base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)((uint8_t*)gm_base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    DWORD impRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]
        .VirtualAddress;
    if (!impRva) return;
    IMAGE_IMPORT_DESCRIPTOR* imp = (IMAGE_IMPORT_DESCRIPTOR*)((uint8_t*)gm_base + impRva);
    for (; imp->Name; imp++)
    {
        const char* dll = (const char*)((uint8_t*)gm_base + imp->Name);
        if (_stricmp(dll, "comdlg32.dll") != 0) continue;
        IMAGE_THUNK_DATA* thunk = (IMAGE_THUNK_DATA*)((uint8_t*)gm_base +
            imp->FirstThunk);
        IMAGE_THUNK_DATA* orig = (IMAGE_THUNK_DATA*)((uint8_t*)gm_base +
            imp->OriginalFirstThunk);
        for (; thunk->u1.AddressOfData; thunk++, orig++)
        {
            if (IMAGE_SNAP_BY_ORDINAL(orig->u1.Ordinal)) continue;
            IMAGE_IMPORT_BY_NAME* ibn = (IMAGE_IMPORT_BY_NAME*)((uint8_t*)gm_base +
                orig->u1.AddressOfData);
            if (strcmp(ibn->Name, "GetSaveFileNameA") == 0 && !g_real_GetSaveFileNameA)
            {
                g_real_GetSaveFileNameA = (BOOL(WINAPI*)(
                    LPOPENFILENAMEA))thunk->u1.Function;
                DWORD oldp;
                if (VirtualProtect(&thunk->u1.Function, 4, PAGE_READWRITE, &oldp))
                {
                    thunk->u1.Function = (uintptr_t)gm80_get_save_file_name;
                    VirtualProtect(&thunk->u1.Function, 4, oldp, &oldp);
                    gm_log("IAT: GetSaveFileNameA hooked");
                }
            }
            else if (strcmp(ibn->Name, "GetOpenFileNameA") == 0 &&
                !g_real_GetOpenFileNameA)
            {
                g_real_GetOpenFileNameA = (BOOL(WINAPI*)(
                    LPOPENFILENAMEA))thunk->u1.Function;
                DWORD oldp;
                if (VirtualProtect(&thunk->u1.Function, 4, PAGE_READWRITE, &oldp))
                {
                    thunk->u1.Function = (uintptr_t)gm80_get_open_file_name;
                    VirtualProtect(&thunk->u1.Function, 4, oldp, &oldp);
                    gm_log("IAT: GetOpenFileNameA hooked");
                }
            }
        }
    }
}

// ==== Hook installation ====
bool ide_hooks_install(HMODULE gm_base)
{
    g_gm_base = gm_base;
    g_gm_base_ptr = gm_base;
    uint8_t* base = (uint8_t*)gm_base;
    hook_comdlg32_iat(gm_base);
    // "Check for dead assets" entry in the IDE's Scripts menu.
    dead_asset_check_install(base);
    // GMSAVE_QUIET_MS must land before the first project load, whose diagnostic
    // summary would otherwise pop a box in an agent-driven session. Only a
    // volatile write — the window and message channel stay lazy below.
    project_watcher_init_quiet_from_env();
    // NOTE: the file watcher's hidden timer window is created lazily on the
    // first project_watcher_start (project load / save), NOT here — creating a
    // window inside DllMain (loader lock held) is unsafe.

    // Save hook 1: patch CALL at 0x5DAE36 (dialog save path in sub_5DAD60)
    void* save_call_addr = base + 0x1DAE36;
    memcpy(g_orig_save_call, save_call_addr, 5);
    patch_call(save_call_addr, (void*)save_thunk);

    // Save hook 2: patch CALL at 0x5DAD19 (direct save path in sub_5DACB8)
    // This is the path taken when CompareText(ext, ".gmk") returns 0 (Ctrl+S)
    void* direct_save_addr = base + ADDR_DIRECT_SAVE_CALL;
    memcpy(g_orig_direct_save, direct_save_addr, 5);
    patch_call(direct_save_addr, (void*)save_thunk);

    // NOTE: Diagnostic test hooks removed — they were never triggered and some
    // caused startup crashes. See GMSave_load_analysis.md for findings.
    // The actual load function is GM80_LoadRecentProject (RVA 0x19B860).
    // Hook TBD via call-site patches at 0x5DAB0C, 0x5D9A19 etc.

    // NOTE: the 4 ".gmk"→".gm80" string patches are DISABLED — they broke
    // .gmk saving (GM's save path reads these strings and misbehaves with
    // ".gm80" content). Their functions are fully covered by other hooks:
    //   0x1DAD58 direct-save check  → CompareText hook (gmk_or_gm80_hook)
    //   0x1DAE90 save dialog filter → IAT hook (GetSaveFileNameA)
    //   0x1DA590 open dialog check  → IAT hook (GetOpenFileNameA)
    //   0x1DACB0 drag-drop check    → thunk (check_and_do_gm80_load)

    // CompareText hooks: patch ALL extension-check call sites
    // Each site now tests ".gm80" (patched) AND ".gmk" (our DLL) for backward compat
    static const uint32_t cmptext_sites[] = {
        ADDR_CMPTEXT_SAVE_HOOK, // 0x1DACEC — save check (sub_5DACB8)
        0x1DA2CC, // 0x5DA2CC — open dialog ".gm6" check
        0x1DA2DD, // 0x5DA2DD — open dialog ".gmk" check
        0x1DAB52, // 0x5DAB52 — drag-drop ".gmk" check
    };
    for (auto rva : cmptext_sites)
    {
        void* call_addr = base + rva;
        patch_call(call_addr, (void*)gmk_or_gm80_thunk);
    }
    gm_log("CompareText hooks installed at %u sites",
        (uint32_t)(sizeof(cmptext_sites) / sizeof(cmptext_sites[0])));

    // ==== Hook sub_5D453C entry (load project AND compile core) ====
    // sub_5D453C is both the open-project loader and the compile core
    // (sub_5D489C calls it with EAX=.exe output, EDX=project path which gets
    // embedded into the exe). load_func_hook fixes EDX to the .gm80 FOLDER
    // for .gm80 projects so the running game's working_directory
    // (ExtractFilePath of the embedded path) resolves to the project root.
    {
        void* fn453C = base + 0x1D453C;
        memcpy(g_orig_sub_5D453C, fn453C, 6);
        g_trampoline_5D453C = VirtualAlloc(
            NULL, 32, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (g_trampoline_5D453C)
        {
            uint8_t* t = (uint8_t*)g_trampoline_5D453C;
            memcpy(t, g_orig_sub_5D453C, 6);
            t[6] = 0xE9;
            int32_t rel = (int32_t)((uint8_t*)fn453C + 6 - (t + 11));
            memcpy(t + 7, &rel, 4);
        }
        patch_jmp(fn453C, (void*)load_func_hook);
        FlushInstructionCache(GetCurrentProcess(), fn453C, 6);
        gm_log("Hooked sub_5D453C entry (load + compile)");
    }

    // ==== Patch `mov eax, GM80_ProjectPath` in the two exe-producing flows ====
    // Replaced with `call compile_path_eax`, which yields the .gm80 FOLDER
    // (…\X.gm80) for .gm80 projects instead of the metadata file
    // (…\X.gm80\Y.gm80). 0x1EA27C itself is never modified — IDE semantics
    // (history, open, save) stay on the metadata-file path.
    //
    // 0x5DBF2B (run-game, sub_5DBEAC) is the one that matters functionally:
    // its value becomes CreateProcessA's lpCurrentDirectory, i.e. the running
    // game's working_directory. Verified by double-clicking an exe with no
    // argument: working_directory = the exe's folder.
    //
    // 0x5DBF14 only renames the temp exe: the value reaches
    // GM80_WriteStandaloneExe as EDX, which that function never reads (EDX is
    // overwritten at 0x5D41C1 before any use). Kept for the temp file name.
    //
    // 0x5DAECD (export, GM80_CreateStandalone1Click) only feeds the default
    // file name of the "save as .exe" dialog: ChangeFileExt(path, ".exe") →
    // SaveDialog.FileName. Patching it makes the default land next to the
    // project folder (…\X.exe) instead of inside it (…\X.gm80\Y.exe), which
    // matches .gmk behaviour and keeps the exe out of the watched tree. The
    // actual output path is whatever the user picks in the dialog.
    {
        void* dest = base + 0x1DBF14;
        patch_call(dest, (void*)compile_path_eax);
        gm_log("Patched 0x5DBF14 (run: temp exe name -> folder stem)");
    }
    {
        void* dest = base + 0x1DBF2B;
        patch_call(dest, (void*)compile_path_eax);
        gm_log("Patched 0x5DBF2B (run command-line project path -> folder)");
    }
    {
        void* dest = base + 0x1DAECD;
        patch_call(dest, (void*)compile_path_eax);
        gm_log("Patched 0x5DAECD (export default exe location -> beside folder)");
    }

    // NOTE: hooking sub_521D84 (game launch) crashed Softwrap.dll (GM 8.0's
    // DRM DLL watches process creation) — do NOT inline-hook that function.
    // The .gm80 game cwd is instead set during compile (see
    // fix_compile_project_path), which is on our existing hook path.

    // ==== Hook sub_59B28C call at 0x59B91B (INSIDE GM80_LoadRecentProject) ====
    // At this point: InitializeProject has run, MM is ready, stream loaded.
    // If .gm80: parse from directory files, create objects via Delphi ctor.
    // If not .gm80: call original sub_59B28C(stream).
    {
        void* callSite = base + 0x19B91B;
        patch_call(callSite, (void*)parse_gmk_or_gm80_thunk);
        gm_log("Hooked sub_59B28C call at 0x19B91B (post-InitializeProject, MM ready)");
    }

    // ==== Message hook on sub_4518B0 (ShowMessage/MessageDlg) ====
    {
        void* fnMsg = base + 0x518B0;
        static uint8_t msgOrig[6] = {0};
        memcpy(msgOrig, fnMsg, 6);
        g_msg_trampoline = VirtualAlloc(
            NULL, 16, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (g_msg_trampoline)
        {
            uint8_t* t = (uint8_t*)g_msg_trampoline;
            memcpy(t, msgOrig, 6);
            t[6] = 0xE9;
            int32_t rel = (int32_t)((uint8_t*)fnMsg + 6 - (t + 11));
            memcpy(t + 7, &rel, 4);
        }
        patch_jmp(fnMsg, (void*)msg_hook_thunk);
        FlushInstructionCache(GetCurrentProcess(), fnMsg, 6);
        gm_log("Hooked ShowMessage (sub_4518B0) to trace 'Not a GameMaker file' origin");
    }

    gm_log("Working hooks: save x2 + strings x4 + CompareText x4 — GM should start OK");

    return true;
}

void ide_hooks_uninstall()
{
    uint8_t* base = (uint8_t*)g_gm_base;
    if (base)
    {
        patch_bytes(base + 0x1DAE36, g_orig_save_call, 5);
        patch_bytes(base + ADDR_DIRECT_SAVE_CALL, g_orig_direct_save, 5);
        gm_log("Hooks uninstalled");
    }
}
