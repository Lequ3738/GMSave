// File watcher for .gm80 projects — IDE-style external-change handling.
// Modeled on gm82save's regular/project_watcher.rs, adapted to GM 8.0:
//   - A background thread watches the project directory recursively.
//   - Foreign changes (file mtime > SAVE_END) set a pending flag.
//   - A hidden-window timer (1s) on the main thread polls the flag and acts:
//       * user has NO unsaved changes  -> silent reload (GM80_LoadRecentProject)
//       * user HAS unsaved changes     -> Yes/No prompt (conflict)
//   - Safety gates: the flow only starts while the IDE is the foreground
//     process (an external editor keeps itself focused for the whole duration
//     of an edit session, so this waits out mid-edit batches), and merge_flow
//     further defers while non-editor modals or standalone code editors are
//     open, so the reload never runs while UI references resources that
//     InitializeProject is about to free.
#include "pch.h"
#include "project_watcher.h"
#include "gm80_addresses.h"
#include "gm80_load.h"
#include "gm80_save.h"
#include "merge_flow.h"
#include "dead_asset_check.h"
#include "gm_log.h"
#include "i18n.h"
#include "mm_audit.h"
#include <windows.h>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

// ==== Shared state ====
static HANDLE g_watch_thread = NULL;
static volatile bool g_watching = false;
static std::wstring g_watch_path; // only mutated while NO watcher thread is alive

// Opened by the watcher thread, cancelled AND closed by project_watcher_stop()
// (after joining the thread). Letting stop() own the close removes the
// handle-recycle race of an in-thread CloseHandle.
static volatile HANDLE g_watch_dir = NULL;

// Manual-reset event, created once and reused across start/stop cycles.
// Set by stop() to break the thread out of every wait, so shutdown is
// deterministic (no polling timeout that a slow loop can outlive — the old
// 2s-timeout join could leave a zombie thread reading g_watch_path while the
// next start() reassigned it: use-after-free read).
static HANDLE g_watch_wake = NULL;

// SAVE_END as FILETIME (64-bit): any file whose last-write time is <= this was
// written by us and is NOT a foreign change. Set at end of our saves/loads.
static volatile ULONGLONG g_save_end_ft = 0;

// Set by the watcher thread when a foreign change is seen; consumed (and reset)
// by the main-thread timer.
static volatile LONG g_pending_foreign = 0;

static ULONGLONG now_ft()
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    return ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

void project_watcher_mark_saved()
{
    g_save_end_ft = now_ft();
    gm_log("Watcher: SAVE_END updated");
}

// ==== Watcher thread ====
// ReadDirectoryChangesW (recursive). For each FILE_NOTIFY_INFORMATION:
//   ignore FILE_ACTION_ADDED (gm82save parity);
//   FILE_ACTION_MODIFIED -> foreign only if file mtime > SAVE_END;
//   FILE_ACTION_REMOVED / RENAMED -> foreign.
static DWORD WINAPI watch_thread(LPVOID)
{
    // Private copy of the path: the shared g_watch_path is only reassigned by
    // project_watcher_start after stop() has JOINED this thread, but the local
    // copy guarantees a cross-thread std::wstring race is impossible even if
    // that invariant ever slips.
    std::wstring watchPath = g_watch_path;
    HANDLE hDir = CreateFileW(watchPath.c_str(), FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    if (hDir == INVALID_HANDLE_VALUE)
    {
        gm_log("Watcher: cannot open dir err=%u", GetLastError());
        return 1;
    }
    g_watch_dir = hDir;
    uint8_t buf[64 * 1024];
    OVERLAPPED ov = {};
    ov.hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent)
    {
        // Without the event, WaitForMultipleObjects returns WAIT_FAILED and the
        // loop would re-issue ReadDirectoryChangesW while the previous one is
        // still pending. Bail — hDir is already owned by stop() via g_watch_dir.
        gm_log("Watcher: CreateEvent failed err=%u", GetLastError());
        return 1;
    }
    HANDLE wake = g_watch_wake;
    HANDLE hs[2] = {ov.hEvent, wake};
    gm_log("Watcher: started on '%S'", watchPath.c_str());

    while (g_watching)
    {
        DWORD bytes = 0;
        if (!ReadDirectoryChangesW(hDir, buf, sizeof(buf), TRUE,
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE |
            FILE_NOTIFY_CHANGE_SIZE,
            &bytes, &ov, NULL))
        {
            // e.g. ERROR_NOTIFY_ENUM_DIR (buffer overflow from a big batch of
            // changes) — the call FAILED, nothing is pending. Retry instead of
            // dying silently, but wait on the wake event (not Sleep) so stop()
            // stays responsive.
            gm_log("Watcher: ReadDirectoryChangesW failed err=%u — retrying",
                GetLastError());
            if (WaitForSingleObject(wake, 500) != WAIT_TIMEOUT) break;
            continue;
        }
        // Blocking wait, woken by either a change or the stop() event. No
        // polling timeout → the loop can never outlive stop() and re-issue
        // ReadDirectoryChangesW while a previous operation is still pending.
        DWORD wait = WaitForMultipleObjects(2, hs, FALSE, INFINITE);
        ResetEvent(ov.hEvent);
        if (!g_watching || wait == WAIT_OBJECT_0 + 1) break;
        if (wait != WAIT_OBJECT_0) continue;
        DWORD got = 0;
        if (!GetOverlappedResult(hDir, &ov, &got, FALSE)) continue;
        if (got == 0) continue;

        uint8_t* p = buf;
        while (p < buf + got)
        {
            FILE_NOTIFY_INFORMATION* fni = (FILE_NOTIFY_INFORMATION*)p;
            // Ignore the generated cache/ directory (IDE state, e.g.
            // tree_state.yyd) — foreign changes to it must not count as
            // project modifications.
            std::wstring name(fni->FileName, fni->FileNameLength / 2);
            if (name == L"cache" ||
                (name.size() > 6 && name.compare(0, 6, L"cache\\") == 0))
            {
                if (!fni->NextEntryOffset) break;
                p += fni->NextEntryOffset;
                continue;
            }
            bool foreign = false;
            switch (fni->Action)
            {
            case FILE_ACTION_ADDED:
                break;     // gm82save: ignore create (our own saves stop the watcher anyway)
            case FILE_ACTION_REMOVED:
                foreign = true;
                break;
            case FILE_ACTION_RENAMED_OLD_NAME:
            case FILE_ACTION_RENAMED_NEW_NAME:
                foreign = true;
                break;
            case FILE_ACTION_MODIFIED:
            {
                std::wstring full = watchPath + L"\\" + name;
                WIN32_FILE_ATTRIBUTE_DATA fd;
                if (GetFileAttributesExW(full.c_str(), GetFileExInfoStandard, &fd))
                {
                    ULONGLONG mtime = ((ULONGLONG)fd.ftLastWriteTime.dwHighDateTime
                        << 32) |
                        fd.ftLastWriteTime.dwLowDateTime;
                    if (mtime > g_save_end_ft) foreign = true;
                }
                else
                {
                    foreign = true;     // file gone mid-notify — treat as foreign
                }
                break;
            }
            default:
                break;
            }
            if (foreign)
            {
                if (InterlockedExchange(&g_pending_foreign, 1) == 0)
                    gm_log("Watcher: foreign change detected");
            }
            if (!fni->NextEntryOffset) break;
            p += fni->NextEntryOffset;
        }
    }
    CloseHandle(ov.hEvent);
    // hDir is NOT closed here — project_watcher_stop() owns it after the join.
    gm_log("Watcher: thread exited");
    return 0;
}

void project_watcher_stop()
{
    g_watching = false;
    if (g_watch_wake) SetEvent(g_watch_wake);
    // Cancel any pending directory read so the thread's wait completes now
    // (harmless no-op when nothing is pending).
    if (g_watch_dir) CancelIoEx((HANDLE)g_watch_dir, NULL);
    if (g_watch_thread)
    {
        // Unbounded join is safe: every blocking wait in the thread is released
        // by the wake event / CancelIoEx above, and the notify loop is bounded
        // (64KB buffer), so the thread always makes progress towards exit.
        DWORD w = WaitForSingleObject(g_watch_thread, INFINITE);
        if (w != WAIT_OBJECT_0)
            gm_log("Watcher: join FAILED err=%u", GetLastError());
        CloseHandle(g_watch_thread);
        g_watch_thread = NULL;
    }
    if (g_watch_dir)
    {
        CloseHandle((HANDLE)g_watch_dir);
        g_watch_dir = NULL;
    }
    InterlockedExchange(&g_pending_foreign, 0);
    gm_log("Watcher: stopped");
}

void project_watcher_rearm_pending()
{
    InterlockedExchange(&g_pending_foreign, 1);
    gm_log("Watcher: pending re-armed — flow will re-run");
}

void project_watcher_start(const std::wstring& path)
{
    // Lazy-create the main-thread timer window here (first start). Called on the
    // main thread during a project load/save — never from DllMain, so creating a
    // window is safe (no loader lock).
    project_watcher_ensure_timer_window();
    // Idempotent: the audit thread (MM tick + hang watchdog) lives for the whole
    // process, independent of watcher stop/restart cycles.
    mm_audit::start();
    // Main-menu entry for the dead-asset scan (idempotent; the main form
    // exists by now, which is why this can't run from DLL attach).
    dead_asset_check_ensure_menu();
    project_watcher_stop();
    if (!g_watch_wake)
        g_watch_wake = CreateEventW(NULL, TRUE, FALSE, NULL);
    ResetEvent(g_watch_wake);
    InterlockedExchange(&g_pending_foreign, 0);
    // Safe to mutate: stop() guarantees the previous thread has fully exited.
    g_watch_path = path;
    g_save_end_ft = now_ft(); // everything we load/read predates now → not foreign
    g_watching = true;
    g_watch_thread = CreateThread(NULL, 0, watch_thread, NULL, 0, NULL);
    gm_log("Watcher: start requested for '%S'", path.c_str());
}

bool project_watcher_is_running()
{
    return g_watching;
}

void project_watcher_ensure_timer_window(); // defined below (lazy, main thread)

// (The old safety gate — "main window foreground + no editor form open" — was
// replaced by the merge_flow model: non-editor modals defer the tick, editor
// windows are closed through merge_flow_close_editors after one prompt, and
// everything else runs regardless of focus. See merge_flow.h.)

// ==== Reload ====
// GM80_LoadRecentProject (RVA 0x19B860) with the current project path: it checks
// the path, shows the progress form, runs InitializeProject, then our hook at
// 0x59B91B routes .gm80 → gm80_load_project, then reloads action libraries.
// Our load hook re-starts the watcher (project_watcher_start) after a successful
// load, so no explicit re-arm is needed here.
//
// The disk is preflighted BEFORE GM80_LoadRecentProject. GM's reload destroys
// the current project first (InitializeProject), so a state that cannot load is
// rejected up front — that saves a guaranteed-doomed teardown. This is NOT a
// safety promise: a preflight pass says nothing about the actual load, and a
// load that fails after it leaves the same half-initialized memory as before.
static std::wstring g_last_preflight_error;
// Defined with the load-report state below; the reload path needs it before
// that block (a failed load never writes GM80_ProjectPath).
static std::string g_last_gm80_path;
// Log-side UTF-8 conversion of a wide string (definition with the load-report
// block below). Used by the reload path so localized diagnostics reach the log
// instead of being swallowed by the C locale's %S conversion.
static std::string load_report_utf8(const std::wstring& w);

// Calls GM80_LoadRecentProject(path). It is __usercall: EAX=path and EBX/EDI/ESI
// zeroed. Those three are callee-saved under MSVC's convention, so inlining this
// asm into a normal function made the compiler's own references to them wrong
// (C4731) — in Release the surrounding code kept live values there and was
// corrupted. Kept in its own function, where nothing else depends on those
// registers, with explicit save/restore for the caller's benefit.
//
// Argument slots: cdecl pushes right-to-left, so on entry [esp+4]=fn and
// [esp+8]=path; the three pushes below shift both up by 12.
static void __declspec(naked) call_load_recent_project(uint32_t fn, uint32_t path)
{
    __asm {
        push ebx
        push edi
        push esi
        mov ecx, [esp+16] // fn  (4 return + 4 fn + 4 path + 12 saved = +16)
        mov eax, [esp+20] // path
        xor ebx, ebx
        xor edi, edi
        xor esi, esi
        call ecx
        pop esi
        pop edi
        pop ebx
        ret
    }
}

ProjectReloadResult project_watcher_reload_project()
{
    project_watcher_stop();
    project_watcher_mark_saved();
    g_last_preflight_error.clear();
    uint8_t* b = (uint8_t*)GetModuleHandle(NULL);
    if (!b) return ProjectReloadResult::FAILED;
    char** pp = (char**)(b + 0x1EA27C);
    char* path = (pp && *pp) ? *pp : nullptr;
    // A failed load never reaches step 18 (GM80_ProjectPath write), so after
    // one the global is empty. Fall back to the metadata file path the
    // open/reload entry was given — that is what makes the recovery reload
    // (and therefore the agent's fix→sync loop) possible.
    bool pathIsGm80 = false;
    if (path)
    {
        size_t n = strlen(path);
        pathIsGm80 = n >= 5 && _stricmp(path + n - 5, ".gm80") == 0;
    }
    if (!pathIsGm80)
        path = g_last_gm80_path.empty() ? nullptr : &g_last_gm80_path[0];
    if (!path)
    {
        gm_log("Watcher: reload aborted, no project path");
        return ProjectReloadResult::FAILED;
    }
    // Preflight the project DIRECTORY: the path may be the metadata file.
    {
        int cch = MultiByteToWideChar(CP_ACP, 0, path, -1, NULL, 0);
        if (cch <= 0)
        {
            g_last_preflight_error = tr(L"the project path could not be read",
                L"无法读取工程路径");
            gm80_load_report_publish_blocked(g_last_preflight_error);
            if (!g_watch_path.empty()) project_watcher_start(g_watch_path);
            return ProjectReloadResult::BLOCKED;
        }
        std::wstring w((size_t)cch, L'\0');
        MultiByteToWideChar(CP_ACP, 0, path, -1, &w[0], cch);
        while (!w.empty() && w.back() == L'\0') w.pop_back();
        fs::path p(w);
        std::wstring dir = p.wstring();
        std::error_code ec;
        if (fs::is_regular_file(p, ec)) dir = p.parent_path().wstring();
        std::wstring err;
        if (!gm80_preflight_load(dir, err))
        {
            g_last_preflight_error = err;
            gm_log("Watcher: reload BLOCKED by preflight: %s",
                load_report_utf8(err).c_str());
            gm80_load_report_publish_blocked(err);
            // The watcher was stopped above; re-arm it so external edits are
            // still observed while the disk stays invalid.
            if (!g_watch_path.empty()) project_watcher_start(g_watch_path);
            return ProjectReloadResult::BLOCKED;
        }
    }
    uint32_t fn = (uint32_t)b + 0x19B860; // GM80_LoadRecentProject
    uint32_t pathVal = (uint32_t)path;
    // GM80_LoadRecentProject reads GM80_ProjectPath to find what to load, and
    // our load hook reads the same global to decide whether it is a .gm80. Both
    // are empty after a failed load (a successful load is the only writer, and
    // close_project_silent clears it too), so the path discovered above has to
    // be put back before the reload — otherwise the hook sees no path, falls
    // back to the native .gmk loader, and reports "not a GameMaker file".
    gm80_set_project_path(path);
    gm_log("Watcher: preflight passed for '%s'", path);
    // Preserve the resource tree's expanded folders across the reload — GM 8.0
    // persists no tree state, so capture the current expansion into
    // tree_state.yyd now; load_resource_tree restores it after the reload.
    if (!g_watch_path.empty())
        gm80_capture_tree_state(b, g_watch_path);
    gm_log("Watcher: reloading project '%s'", path);
    // Unattended reload: keep load warnings (missing extension packages) in the
    // log — a modal box here would stall the silent flow. A manual open reports
    // them.
    gm80_load_set_quiet(true);
    // Ambiguity guards for the reload: the load hook records whether it ran and
    // whether the project loaded, and the caller must not report a reload when
    // the load failed (the IDE memory is then half-initialized). Arm the
    // failure-box swallow too — if this reload fails, GM raises its own modal
    // right after our report, and that box would block every later sync.
    gm80_load_attempt_reset();
    InterlockedExchange((volatile LONG*)&g_swallow_next_msg, 1);
    call_load_recent_project((uint32_t)b + 0x19B860, pathVal);
    gm80_load_set_quiet(false);
    gm_log("Watcher: reload returned");
    bool ok = false;
    if (!gm80_load_attempt_result(&ok))
    {
        gm_log("Watcher: reload did not reach the .gm80 load hook");
        return ProjectReloadResult::FAILED;
    }
    if (!ok)
    {
        // The project reset on this path was already done INSIDE the hook
        // (check_and_do_gm80_load calls gm80_close_project_silent right after
        // gm80_load_project returns failure). Calling it again here would run
        // InitializeProject twice for one failed load — the double-reset that
        // gm80_load.cpp warns about.
        gm_log("Watcher: project load FAILED after reload");
        return ProjectReloadResult::FAILED;
    }
    gm_log("Watcher: reload RELOADED");
    return ProjectReloadResult::RELOADED;
}

const std::wstring& project_watcher_last_preflight_error()
{
    return g_last_preflight_error;
}

// ==== Main-thread timer ====
// The main window as MessageBox owner: the prompt is then modal to the IDE
// (main window + its controls are disabled while it is up) and stays in front.
// Falls back to the foreground window (the gate already requires it == main).
HWND gm80_prompt_owner()
{
    HWND main = FindWindowW(L"TMainForm", NULL);
    if (!main) main = GetForegroundWindow();
    return main;
}

// ==== Flow state (main thread only; g_flow_active also blocks re-entrant
// ticks while our dialogs / the merge tool pump messages) ====
static bool g_flow_active = false;

// The watcher watches g_watch_path (a .gm80 project folder). If the current
// project (GM80_ProjectPath, 0x1EA27C — the metadata FILE inside that folder) no
// longer resolves to the same folder, the project changed (e.g. File > New) and
// a stale watch must not reload the old one.
static bool watcher_path_current()
{
    uint8_t* b = (uint8_t*)GetModuleHandle(NULL);
    if (!b) return false;
    char** pp = (char**)(b + 0x1EA27C);
    if (!pp || !*pp) return false; // no current project → not our .gm80
    std::string proj(pp[0]);
    if (proj.size() < 6) return false;
    if (_stricmp(proj.c_str() + proj.size() - 5, ".gm80") != 0) return false;
    size_t slash = proj.find_last_of("\\/");
    std::wstring wdir;
    {
        // proj is CP_ACP (GBK on Chinese systems). A per-char char→wchar_t
        // assign SIGN-EXTENDS bytes ≥ 0x80 (0xC4 → 0xFFC4), so a Chinese
        // project path never matched the real wide watch dir and the watcher
        // silently stopped. Convert through CP_ACP like the load path does.
        size_t dlen = (slash != std::string::npos) ? slash : proj.size();
        int wl = MultiByteToWideChar(CP_ACP, 0, proj.c_str(), (int)dlen, NULL, 0);
        if (wl > 0)
        {
            wdir.resize(wl);
            MultiByteToWideChar(CP_ACP, 0, proj.c_str(), (int)dlen, &wdir[0], wl);
        }
    }
    if (wdir.empty()) return false;
    return _wcsicmp(wdir.c_str(), g_watch_path.c_str()) == 0;
}

// True when the foreground window belongs to this process (the IDE itself).
// The "user is back in Game Maker" gate: while an external editor is the
// foreground app its saves are still arriving — acting then would reload a
// half-finished edit batch. Any IDE-owned window counts (main form, a GM
// dialog, an editor), so the gate only blocks while the user is genuinely
// working somewhere else.
static bool ide_foreground()
{
    HWND fg = GetForegroundWindow();
    if (!fg) return false;
    DWORD pid = 0;
    GetWindowThreadProcessId(fg, &pid);
    return pid == GetCurrentProcessId();
}

void project_watcher_tick()
{
    if (!g_pending_foreign) return;
    if (g_flow_active) return; // re-entrant tick while our UI pumps messages
    if (!g_watching)
    {
        InterlockedExchange(&g_pending_foreign, 0);
        return;
    }
    // The project changed under us (File > New / switched project) → stop watching.
    if (!watcher_path_current())
    {
        project_watcher_stop();
        return;
    }
    // Act only while the IDE is frontmost. The pending flag survives this gate
    // untouched — the flow runs on the first tick after the user switches back
    // to Game Maker.
    {
        static bool was_fg = true;
        bool fg = ide_foreground();
        if (fg != was_fg)
        {
            gm_log("Watcher: %s", fg ? "IDE foreground — resuming flow"
                                     : "IDE not foreground — deferring");
            was_fg = fg;
        }
        if (!fg) return;
    }
    // A modal that is not a resource editor (message box, file dialog,
    // preferences…) — defer politely; the pending flag stays set.
    if (merge_flow_non_editor_modal_open()) return;
    // Standalone code editors are invisible to both the modal stack and the
    // forms arrays (raw Win32 blocking, no resource array slot), but a reload
    // with one open corrupts its state — defer the same way.
    if (merge_flow_code_editor_open())
    {
        gm_log("Watcher: standalone code editor open — deferring");
        return;
    }
    // A wedged Delphi MM pool lock (see mm_audit.h) makes the next MM op spin
    // forever INSIDE GM's own CAS loop — the merge flow (staging save + reload)
    // is by far the heaviest MM user, so starting it now is what turns a latent
    // wedge into the permanent "加载游戏数据 未响应". Defer; the pending flag
    // stays set and the flow resumes once the audit reads clean.
    {
        mm_audit::StuckPool sp = {};
        bool wedged = mm_audit::any_stuck_sustained(&sp);
        if (!wedged) wedged = mm_audit::last_nonzero(&sp); // tick 兜底（池信息同源）
        if (wedged)
        {
            gm_log("Watcher: MM pool lock wedged (idx=%u size=%u value=0x%02X) — deferring merge flow",
                sp.index, sp.block_size, sp.value);
            return;
        }
    }

    // Claim the event and run the whole merge flow. Analysis, the editor gate
    // (which fires only once a reload is imminent), the merge tool and the
    // reload itself all live in merge_flow_run; it pumps messages itself
    // where needed (editor modal unwinds, the tool wait), so the old
    // cross-tick close-flow state machine is gone (2026-09-20).
    g_flow_active = true;
    mm_audit::note_flow_active(true);
    InterlockedExchange(&g_pending_foreign, 0);
    merge_flow_run(g_watch_path, false);
    g_flow_active = false;
    mm_audit::note_flow_active(false);
}

// ==== Force-sync entry for external agents (unattended) ====
// The tick only acts while the IDE is the foreground process: its model is
// "the user alt-tabs back to Game Maker, then we catch up". An AI coding loop
// driven by the gm8 MCP server has no such moment — it edits the project
// while the IDE sits in the background and wants the very same merge flow on
// demand, right after its edit batch is complete and before triggering run.
//
// Protocol (see GMEnhance mcp/server.mjs for the caller side): the agent
// RegisterWindowMessageW's "GMSave.ForceSync" (same string → same message id
// system-wide), finds this process's hidden "GMSave.Watcher" window by pid,
// PostMessages the id in wParam, then polls a small named file mapping
//
//     Local\GMSave.SyncStatus.<pid>   (28 bytes: magic 'GMS1', reqId, status,
//                                     detail, caps, uiKind, uiSeq)
//
// until reqId matches its own (written last, as the commit marker). The
// mapping doubles as the capability probe: no mapping ⇒ deployed GMSave
// predates force-sync. Status codes:
//   1 reloaded       — merge flow ran and the project was reloaded from disk
//   2 nothing-to-do  — disk matches the base snapshot
//   3 deferred       — retry later; detail: 1 flow already active,
//                      2 non-editor modal dialog open, 3 standalone code
//                      editor open, 4 resource editor stuck in ShowModal
//   4 needs-manual   — refused WITHOUT running anything or popping any UI;
//                      a human must handle the IDE. detail 2 = unsaved
//                      in-IDE edits present (the editor-gate prompts would
//                      fire). detail 3 = Delphi MM pool lock wedged (an
//                      internal heap lock was never released; restart the
//                      IDE — %TEMP%\GMSave_MMBroken.txt carries the record).
//                      detail 1 is unused (modal editors defer as 3:4
//                      instead — closing one may clear the block on its own).
//   5 not-watching   — no .gm80 project watched, or it changed under us
//   6 failed         — the flow RAN but did not reload: the disk may still
//                      hold unapplied external changes, so this is NOT
//                      "synced" and must not license a compile. Unlike 3 it
//                      is not a retry-later signal either — report it to the
//                      operator instead of re-syncing blindly. detail 1 = no
//                      merge baseline existed; one was re-created from the
//                      current disk and the round was skipped — redo the
//                      external change and sync again to merge it. detail 0
//                      = any other flow failure (the reason is in the GMSave
//                      log). The flow pops no dialogs on this entry, so a
//                      failed round never waits for a human.
//
// Unattended safety: the flow is allowed to proceed only when it is provably
// silent. Zero dirty flags + no modal editor ⇒ IDE memory == base snapshot ⇒
// every difference is remote-only ⇒ the fast path auto-applies with no
// prompt and no conflict tool, guaranteed. Any other state refuses with a
// status instead of surfacing a dialog nobody will answer.
//
// Quiet lease ("GMSave.SetQuiet", wParam = lease ms, 0 = clear): capabilities
// are advertised as caps bit0 in the block above. While the lease runs, the
// prompts that force-sync's own gating cannot rule out (Ctrl+S hitting
// external disk changes, a failed save, load diagnostics, fatal load errors,
// the merge editor gate) are suppressed to a log line plus a uiSeq bump, so a
// driving agent can poll instead of blocking on a box. See gm80_ui_quiet.
#pragma pack(push, 4)
struct GmSyncResultBlock
{
    uint32_t magic;
    volatile uint32_t reqId;  // written LAST: its match is the completion signal
    volatile uint32_t status;
    volatile uint32_t detail;
    uint32_t caps;                                  // bit0 = SetQuiet lease
    volatile uint32_t uiKind;                       // last suppressed UI kind
    volatile uint32_t uiSeq;                        // suppression counter
};
#pragma pack(pop)
static_assert(sizeof(GmSyncResultBlock) == 28,
    "wire format: 7 uint32 fields, caller reads fixed offsets");
static const uint32_t kSyncMagic = 0x47534D31; // 'GMS1'
static const uint32_t kSyncCapQuiet = 1;       // caps bit0: SetQuiet supported
static const uint32_t kSyncCapLoadReport = 2;  // caps bit1: LoadReport mapping
static HANDLE g_sync_map = NULL;
static GmSyncResultBlock* g_sync_view = NULL;
static UINT g_msgForceSync = 0;
static UINT g_msgSetQuiet = 0;

// ==== Quiet lease ====
// While a lease is active every user-visible prompt is replaced by a log line
// and a counter bump (see gm80_ui_suppressed), so an external agent driving the
// IDE never faces a modal box that nobody answers. Granted by the
// "GMSave.SetQuiet" registered message (wParam = lease ms, 0 = clear) or by
// GMSAVE_QUIET_MS at startup; manual use never sets either, so the interactive
// behaviour is unchanged.
//
// Expiry is an absolute 32-bit tick compared with wrap-safe subtraction. Both
// the deadline and the comparison stay 32 bits on purpose: a volatile 64-bit
// read is not atomic in a 32-bit process and could tear between the halves.
static volatile LONG g_quiet_until = 0;
// Suppression bookkeeping kept outside the mapping: a suppression can happen
// before the channel exists (the very first project load runs ahead of the
// first project_watcher_start, which is what creates the mapping). Seeding the
// mapping from these when it is created keeps the counter monotonic.
static volatile LONG g_ui_kind = 0;
static volatile LONG g_ui_seq = 0;

bool gm80_ui_quiet()
{
    LONG until = g_quiet_until;
    // 0 is the "no lease" sentinel, not a timestamp: GetTickCount() passes
    // 2^31 after ~24.8 days of uptime, after which the subtraction below would
    // read the sentinel as a deadline in the future.
    if (until == 0) return false;
    return (LONG)(GetTickCount() - (DWORD)until) < 0;
}

void gm80_ui_suppressed(uint32_t kind)
{
    InterlockedExchange(&g_ui_kind, (LONG)kind);
    InterlockedIncrement(&g_ui_seq);
    if (g_sync_view)
    {
        InterlockedExchange((volatile LONG*)&g_sync_view->uiKind, (LONG)kind);
        InterlockedExchange((volatile LONG*)&g_sync_view->uiSeq, g_ui_seq);
    }
    gm_log("UI: suppressed kind=%u (quiet lease)", kind);
}

// ==== Last-load report ====
// Variable-length UTF-8 report published for the external agent. The header is
// fixed-size; text[] carries one "warn=<line>" / "error=<line>" record per
// line. seq is written last as the commit marker (the agent re-reads when it
// changes, so a torn read is retried rather than trusted).
#pragma pack(push, 4)
struct GmLoadReportBlock
{
    uint32_t magic;
    volatile uint32_t seq;
    uint32_t flags; // bit0 = the load failed
    uint32_t warnCount;
    uint32_t errorCount;
    uint32_t textLen;
    char text[16384];
};
#pragma pack(pop)
static_assert(sizeof(GmLoadReportBlock) == 16408,
    "wire format: 24-byte header + 16 KiB UTF-8 text");

static const uint32_t kLoadReportMagic = 0x474D4C31; // 'GML1'
static const uint32_t kLoadReportFailed = 1;
static const uint32_t kLoadReportBlocked = 2;
static HANDLE g_load_map = NULL;
static GmLoadReportBlock* g_load_view = NULL;
static std::vector<std::wstring> g_load_warnings;
static std::vector<std::wstring> g_load_errors;
static bool g_load_failed = false;
static bool g_load_attempted = false;
static bool g_load_attempt_ok = false;
static uint32_t g_load_seq = 0;

static std::string load_report_utf8(const std::wstring& w)
{
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(
        CP_UTF8, 0, w.c_str(), (int)w.size(), NULL, 0, NULL, NULL);
    if (n <= 0) return std::string();
    std::string s(n, '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, NULL, NULL);
    return s;
}

// One record per line: fold CR/LF (diagnostics are single-line, but a
// formatted error may not be).
static std::wstring load_report_one_line(std::wstring s)
{
    for (auto& c : s)
        if (c == L'\r' || c == L'\n') c = L' ';
    return s;
}

void gm80_load_report_begin()
{
    g_load_warnings.clear();
    g_load_errors.clear();
    g_load_failed = false;
    g_load_attempted = false;
    g_load_attempt_ok = false;
}

void gm80_load_report_warn(const std::wstring& text)
{
    if (text.empty()) return;
    for (auto& w : g_load_warnings)
        if (w == text) return;
    g_load_warnings.push_back(text);
}

void gm80_load_report_error(const std::wstring& text)
{
    if (text.empty()) return;
    for (auto& w : g_load_errors)
        if (w == text) return;
    g_load_errors.push_back(text);
}

void gm80_load_report_publish(bool ok)
{
    if (!ok && g_load_errors.empty())
        g_load_errors.push_back(L"project load failed (see %TEMP%\\GMSave.log)");
    if (!g_load_map)
    {
        const std::wstring name =
            L"Local\\GMSave.LoadReport." + std::to_wstring(GetCurrentProcessId());
        g_load_map = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
            0, sizeof(GmLoadReportBlock), name.c_str());
        if (g_load_map)
        {
            g_load_view = (GmLoadReportBlock*)MapViewOfFile(
                g_load_map, FILE_MAP_WRITE, 0, 0, sizeof(GmLoadReportBlock));
            // Readers reject a block whose magic does not match, so it must be
            // set once at creation (not per publish — seq is the per-publish
            // commit marker; magic only says "this is a load report").
            if (g_load_view) g_load_view->magic = kLoadReportMagic;
        }
    }
    if (g_load_view)
    {
        std::string body;
        for (auto& w : g_load_warnings)
            body += "warn=" + load_report_utf8(load_report_one_line(w)) + "\n";
        for (auto& e : g_load_errors)
            body += "error=" + load_report_utf8(load_report_one_line(e)) + "\n";
        if (body.size() > sizeof(g_load_view->text) - 1)
            body.resize(sizeof(g_load_view->text) - 1);
        g_load_view->flags = ok ? 0 : kLoadReportFailed;
        g_load_view->warnCount = (uint32_t)g_load_warnings.size();
        g_load_view->errorCount = (uint32_t)g_load_errors.size();
        g_load_view->textLen = (uint32_t)body.size();
        memset(g_load_view->text, 0, sizeof(g_load_view->text));
        if (!body.empty()) memcpy(g_load_view->text, body.data(), body.size());
        InterlockedExchange((volatile LONG*)&g_load_view->seq, (LONG)++g_load_seq);
    }
    g_load_failed = !ok;
    g_load_attempted = true;
    g_load_attempt_ok = ok;
    gm_log("Load report: %s, %zu warning(s), %zu error(s)", ok ? "ok" : "FAILED",
        g_load_warnings.size(), g_load_errors.size());
    // The report body is the only thing the agent can act on; mirror it into
    // the log so a failed load stays diagnosable without attaching to the
    // mapping. Logged as UTF-8 bytes (not %S): the CRT's wide->narrow
    // conversion runs in the C locale, where any non-ASCII character aborts it
    // and the line comes out empty.
    for (auto& w : g_load_warnings)
        gm_log("  report warn: %s",
            load_report_utf8(load_report_one_line(w)).c_str());
    for (auto& e : g_load_errors)
        gm_log("  report error: %s",
            load_report_utf8(load_report_one_line(e)).c_str());
}

void gm80_load_report_publish_blocked(const std::wstring& error)
{
    // A preflight refusal did not touch the IDE, so the load-failed flag keeps
    // its previous value: a good project stays good, a broken one stays broken.
    // Only the body and the block flag are replaced.
    const uint32_t keepFailed = g_load_failed ? kLoadReportFailed : 0;
    if (!g_load_map)
    {
        const std::wstring name =
            L"Local\\GMSave.LoadReport." + std::to_wstring(GetCurrentProcessId());
        g_load_map = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
            0, sizeof(GmLoadReportBlock), name.c_str());
        if (g_load_map)
        {
            g_load_view = (GmLoadReportBlock*)MapViewOfFile(
                g_load_map, FILE_MAP_WRITE, 0, 0, sizeof(GmLoadReportBlock));
            if (g_load_view) g_load_view->magic = kLoadReportMagic;
        }
    }
    if (g_load_view)
    {
        std::string body;
        for (auto& w : g_load_warnings)
            body += "warn=" + load_report_utf8(load_report_one_line(w)) + "\n";
        for (auto& e : g_load_errors)
            body += "error=" + load_report_utf8(load_report_one_line(e)) + "\n";
        body += "error=" + load_report_utf8(load_report_one_line(error)) + "\n";
        if (body.size() > sizeof(g_load_view->text) - 1)
            body.resize(sizeof(g_load_view->text) - 1);
        g_load_view->flags = keepFailed | kLoadReportBlocked;
        g_load_view->warnCount = (uint32_t)g_load_warnings.size();
        g_load_view->errorCount = (uint32_t)g_load_errors.size() + 1;
        g_load_view->textLen = (uint32_t)body.size();
        memset(g_load_view->text, 0, sizeof(g_load_view->text));
        if (!body.empty()) memcpy(g_load_view->text, body.data(), body.size());
        InterlockedExchange((volatile LONG*)&g_load_view->seq, (LONG)++g_load_seq);
    }
    gm_log("Load report: BLOCKED by preflight — %s",
        load_report_utf8(error).c_str());
    for (auto& w : g_load_warnings)
        gm_log("  report warn: %s",
            load_report_utf8(load_report_one_line(w)).c_str());
    for (auto& e : g_load_errors)
        gm_log("  report error: %s",
            load_report_utf8(load_report_one_line(e)).c_str());
}

void gm80_load_report_reset()
{
    if (g_load_attempted || g_load_failed)
        gm_log("Load report: cleared (native project opened)");
    g_load_warnings.clear();
    g_load_errors.clear();
    g_load_failed = false;
    g_load_attempted = false;
    g_load_attempt_ok = false;
    g_last_gm80_path.clear();
    if (g_load_view)
    {
        g_load_view->flags = 0;
        g_load_view->warnCount = 0;
        g_load_view->errorCount = 0;
        g_load_view->textLen = 0;
        memset(g_load_view->text, 0, sizeof(g_load_view->text));
        InterlockedExchange((volatile LONG*)&g_load_view->seq, (LONG)++g_load_seq);
    }
}

void gm80_close_project_silent()
{
    uint8_t* b = (uint8_t*)GetModuleHandle(NULL);
    if (!b)
    {
        gm_log("CloseProject: no module base, skipped");
        return;
    }
    // *(base+0x1EA5AC) is the ADDRESS of the form-pointer slot; the slot holds
    // the TMainForm instance (dead_asset_check.cpp documents the same chain).
    void** formSlot = *(void***)(b + 0x1EA5AC);
    void* mainForm = formSlot ? *formSlot : nullptr;
    if (!mainForm || (uintptr_t)mainForm < 0x10000)
    {
        gm_log("CloseProject: main form not available, skipped");
        return;
    }
    gm_log("CloseProject: closing the half-initialized project");
    // Close the editor child forms (New1Click's first step) and clear the
    // project path. InitializeProject is deliberately NOT called here: on every
    // path that reaches this function, GM's own failure branch runs it right
    // after the load returns (GM80_LoadRecentProject at 0x59B954:
    // `if (!Project) { ShowMessage; GM80_InitializeProject }`). Calling it here
    // too would reset the project twice for one failed load.
    uint32_t fnClose = (uint32_t)b + ADDR_CLOSE_ALL_CHILD_FORMS;
    __asm {
        mov eax, mainForm
        mov edx, [eax + 0x428]
        mov ecx, fnClose
        call ecx
    }
    uint32_t pathVar = (uint32_t)b + 0x1EA27C; // &GM80_ProjectPath
    uint32_t fnClr = (uint32_t)b + ADDR_LSTRCLR;
    __asm {
        mov eax, pathVar
        mov ecx, fnClr
        call ecx
    }
    // The caption is rebuilt by GM's CheckTimer tick; a blank path makes it
    // "<new game>". Calling it now shows that immediately instead of up to a
    // second later. The dirty flags reset as part of InitializeProject, which
    // GM runs immediately after this returns.
    uint32_t fnTick = (uint32_t)b + ADDR_CHECK_TIMER_TICK;
    __asm {
        mov eax, mainForm
        mov ecx, fnTick
        call ecx
    }
    gm_log("CloseProject: forms closed, project path cleared");
}

bool gm80_load_last_failed()
{
    return g_load_failed;
}

void project_watcher_note_gm80_path(const std::string& ansiPath)
{
    if (!ansiPath.empty()) g_last_gm80_path = ansiPath;
}

void gm80_load_attempt_reset()
{
    g_load_attempted = false;
    g_load_attempt_ok = false;
}

bool gm80_load_attempt_result(bool* ok)
{
    if (!g_load_attempted) return false;
    if (ok) *ok = g_load_attempt_ok;
    return true;
}

// Lease in milliseconds, 0 = clear immediately.
static void set_quiet_lease(uint32_t ms)
{
    if (ms == 0)
    {
        InterlockedExchange(&g_quiet_until, 0);
        gm_log("Quiet: lease cleared");
        return;
    }
    // A lease this long would sit more than 2^31 ahead of the current tick and
    // the wrap-safe comparison would read it as already expired: clamp to the
    // longest deadline the 32-bit form can represent.
    if (ms > 0x7FFFFFFFu) ms = 0x7FFFFFFFu;
    DWORD until = GetTickCount() + ms;
    // A deadline of 0 would collide with the "no lease" sentinel.
    if (until == 0) until = 1;
    InterlockedExchange(&g_quiet_until, (LONG)until);
    gm_log("Quiet: lease granted for %u ms", ms);
}

void project_watcher_init_quiet_from_env()
{
    // GMSAVE_QUIET_MS covers the window a launcher cannot reach with a message:
    // a new process starts loading its project before the agent knows its pid,
    // so the first load — the one that reports diagnostics — would otherwise
    // pop boxes. Reading a variable and setting one volatile LONG is
    // loader-safe, so this runs from ide_hooks_install (DllMain); anything that
    // creates the hidden window must stay lazy.
    wchar_t msBuf[32];
    DWORD n = GetEnvironmentVariableW(L"GMSAVE_QUIET_MS", msBuf, 32);
    if (n > 0 && n < 32)
    {
        msBuf[n] = 0;
        unsigned long ms = std::wcstoul(msBuf, NULL, 10);
        if (ms > 0) set_quiet_lease((uint32_t)ms);
    }
}

// Status names for the log only — the wire format stays the numeric block
// above; these exist so a log reader never has to consult the protocol table.
static const char* force_sync_status_name(uint32_t status)
{
    switch (status)
    {
    case 1: return "reloaded";
    case 2: return "nothing-to-do";
    case 3: return "deferred";
    case 4: return "needs-manual";
    case 5: return "not-watching";
    case 6: return "failed";
    default: return "unknown";
    }
}

static void force_sync_report(uint32_t reqId, uint32_t status, uint32_t detail)
{
    if (g_sync_view)
    {
        g_sync_view->status = status;
        g_sync_view->detail = detail;
        InterlockedExchange((volatile LONG*)&g_sync_view->reqId, (LONG)reqId);
    }
    gm_log("ForceSync: req=%u -> status=%u (%s) detail=%u",
        reqId, status, force_sync_status_name(status), detail);
}

// Runs on the main thread — the timer window's wndproc dispatches it, the
// same thread the WM_TIMER tick and merge_flow_run itself live on.
static void project_watcher_force_sync(uint32_t reqId)
{
    if (g_flow_active)
    {
        force_sync_report(reqId, 3, 1);
        return;
    }
    if (merge_flow_non_editor_modal_open())
    {
        force_sync_report(reqId, 3, 2);
        return;
    }
    if (merge_flow_code_editor_open())
    {
        force_sync_report(reqId, 3, 3);
        return;
    }
    if (merge_flow_any_modal_editor_open())
    {
        force_sync_report(reqId, 3, 4);
        return;
    }
    // Delphi MM pool lock already wedged (mm_audit.h): running the flow would
    // spin forever inside GM's own CAS loop. Refuse without touching anything.
    {
        mm_audit::StuckPool sp = {};
        bool wedged = mm_audit::any_stuck_sustained(&sp);
        if (!wedged) wedged = mm_audit::last_nonzero(&sp);
        if (wedged)
        {
            gm_log("ForceSync: req=%u refused — MM pool lock wedged (idx=%u size=%u value=0x%02X)",
                reqId, sp.index, sp.block_size, sp.value);
            force_sync_report(reqId, 4, 3);
            return;
        }
    }
    // Recovery path after a failed load. GM's reload already ran
    // InitializeProject and the load aborted, so IDE memory is half-initialized:
    // the merge flow's staging would classify every disk file as locally deleted
    // and apply would remove the real files. Retry a PLAIN reload instead — the
    // disk is the source of truth, so this both reports the current load error
    // and lets the agent's fix→sync loop converge once the files are valid.
    if (gm80_load_last_failed())
    {
        gm_log("ForceSync: req=%u — last load failed, retrying a plain reload",
            reqId);
        switch (project_watcher_reload_project())
        {
        case ProjectReloadResult::RELOADED: force_sync_report(reqId, 1, 0); break;
        case ProjectReloadResult::BLOCKED:  force_sync_report(reqId, 6, 3); break;
        default:                            force_sync_report(reqId, 6, 2); break;
        }
        return;
    }
    if (!g_watching || !watcher_path_current())
    {
        force_sync_report(reqId, 5, 0);
        return;
    }
    if (merge_flow_global_dirty())
    {
        force_sync_report(reqId, 4, 2);
        return;
    }
    gm_log("ForceSync: req=%u running merge flow on '%S'", reqId, g_watch_path.c_str());
    g_flow_active = true;
    mm_audit::note_flow_active(true);
    InterlockedExchange(&g_pending_foreign, 0);
    MergeFlowResult r = merge_flow_run(g_watch_path, false, true);
    g_flow_active = false;
    mm_audit::note_flow_active(false);
    // The unattended run pops no dialogs, so every non-reloaded outcome is a
    // reportable status, never a pending prompt.
    uint32_t status = 6, detail = 0;
    switch (r)
    {
    case MergeFlowResult::RELOADED:      status = 1; break;
    case MergeFlowResult::NOTHING_TO_DO: status = 2; break;
    case MergeFlowResult::REBASED:       detail = 1; break;
    case MergeFlowResult::RELOAD_FAILED: detail = 2; break;
    case MergeFlowResult::RELOAD_BLOCKED: detail = 3; break;
    case MergeFlowResult::NO_RELOAD:     break;
    }
    if (status == 6)
        gm_log("ForceSync: req=%u merge flow result=%d detail=%u — not a reload",
            reqId, (int)r, detail);
    force_sync_report(reqId, status, detail);
}

// ==== Hidden timer window (main-thread polling, self-contained) ====
// A message-only window with a 1s WM_TIMER. The thread's message pump
// (Application.Run → DispatchMessage) delivers WM_TIMER to it, so project_watcher_tick
// runs on the main thread even while GM idles. No GM window is touched.
static const wchar_t* kWatcherWndClass = L"GMSave.Watcher";
static HWND g_timer_wnd = NULL;
static const UINT kTimerId = 1;
static const UINT kMenuTimerId = 2; // dead-asset menu injection poll

static LRESULT CALLBACK watcher_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (g_msgForceSync && msg == g_msgForceSync)
    {
        project_watcher_force_sync((uint32_t)wp);
        return 0;
    }
    if (g_msgSetQuiet && msg == g_msgSetQuiet)
    {
        set_quiet_lease((uint32_t)wp);
        return 0;
    }
    if (msg == WM_TIMER && wp == kTimerId)
    {
        // mm_audit runs on its own background thread: a main-thread tick goes
        // blind the moment the main thread stops pumping messages.
        project_watcher_tick();
        return 0;
    }
    if (msg == WM_TIMER && wp == kMenuTimerId)
    {
        // Idempotent; stops itself once the entry is in (or given up + logged).
        if (dead_asset_check_menu_ready()) KillTimer(hwnd, kMenuTimerId);
        else dead_asset_check_ensure_menu();
        return 0;
    }
    return DefWindowProc(hwnd, msg, wp, lp);
}

void project_watcher_ensure_timer_window()
{
    if (g_timer_wnd) return;
    // Force-sync channel: registered message id + per-pid named mapping (the
    // agent's capability probe and result block). Created once, on the main
    // thread, together with the window — both live until process exit.
    g_msgForceSync = RegisterWindowMessageW(L"GMSave.ForceSync");
    g_msgSetQuiet = RegisterWindowMessageW(L"GMSave.SetQuiet");
    if (!g_sync_map)
    {
        const std::wstring mapName =
            L"Local\\GMSave.SyncStatus." + std::to_wstring(GetCurrentProcessId());
        g_sync_map = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
            0, sizeof(GmSyncResultBlock), mapName.c_str());
        if (g_sync_map)
        {
            g_sync_view = (GmSyncResultBlock*)MapViewOfFile(
                g_sync_map, FILE_MAP_ALL_ACCESS, 0, 0, 0);
            if (g_sync_view)
            {
                g_sync_view->reqId = 0;
                g_sync_view->status = 0;
                g_sync_view->detail = 0;
                g_sync_view->caps = kSyncCapQuiet | kSyncCapLoadReport;
                // Carry over suppressions that happened before the channel
                // existed (first load reports diagnostics ahead of this).
                g_sync_view->uiKind = (uint32_t)g_ui_kind;
                g_sync_view->uiSeq = (uint32_t)g_ui_seq;
                // Published LAST: a caller that sees the magic is then also
                // guaranteed to see the capability fields above.
                g_sync_view->magic = kSyncMagic;
            }
        }
        gm_log("Watcher: sync mapping '%S' %s", mapName.c_str(),
            g_sync_view ? "created" : "FAILED");
    }
    HINSTANCE inst = (HINSTANCE)GetModuleHandle(NULL);
    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = watcher_wndproc;
    wc.hInstance = inst;
    wc.lpszClassName = kWatcherWndClass;
    RegisterClassExW(&wc); // harmless if already registered
    g_timer_wnd = CreateWindowExW(
        0, kWatcherWndClass, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, inst, NULL);
    if (g_timer_wnd)
    {
        SetTimer(g_timer_wnd, kTimerId, 1000, NULL);
        SetTimer(g_timer_wnd, kMenuTimerId, 1000, NULL);
        gm_log("Watcher: timer window created");
    }
    else
    {
        gm_log("Watcher: timer window create FAILED err=%u", GetLastError());
    }
}
