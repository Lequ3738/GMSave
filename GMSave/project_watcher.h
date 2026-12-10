// File watcher for .gm80 projects — IDE-style external-change handling
// (silent reload when the user hasn't made changes; Yes/No prompt on conflict)
#pragma once
#include <cstdint>
#include <string>

// Start watching a project directory recursively (stops any previous watch).
// Call on the main thread. Records SAVE_END = now so the load itself isn't seen
// as a foreign change.
void project_watcher_start(const std::wstring& path);

// Stop watching and clear the pending-foreign-change flag.
void project_watcher_stop();

// Set the pending-foreign-change flag while the watcher keeps running: the
// next tick re-runs the whole flow against the current disk. Used by
// merge_flow when an apply was aborted because the disk moved under the tool
// session — the newer disk content must be re-classified, not clobbered.
// No-op in effect if the watcher is stopped (the flag is cleared on the next
// start/stop); the save-side disk_differs check covers that path.
void project_watcher_rearm_pending();

// Record SAVE_END = now (call after our own save completes so our writes aren't
// treated as foreign changes).
void project_watcher_mark_saved();

// Ensure the hidden timer window exists (creates it on the main thread). Call
// once from ide_hooks_install. The timer drives project_watcher_tick every 1s.
void project_watcher_ensure_timer_window();

// Called every second on the main thread (hidden-window WM_TIMER).
// Modern-IDE external-change flow (see merge_flow.h):
//   - defer while a non-editor modal dialog is up (don't stack prompts)
//   - editor windows open → ask once (apply / discard / cancel), close them,
//     wait a tick for the modal loops to unwind
//   - then: staging save → three-way classify → silent auto-apply of clean
//     results → GMSaveMerge tool for conflicts → reload
void project_watcher_tick();

// Stop the watcher, capture tree state, and reload the current project via
// GM80_LoadRecentProject (RVA 0x19B860). Exposed for merge_flow's apply step.
// The disk project is preflighted BEFORE GM80_LoadRecentProject: GM's reload
// runs InitializeProject first, destroying the current project, so a state
// that cannot load must be rejected while the old project is still intact.
enum class ProjectReloadResult
{
    RELOADED, // the project was loaded from disk
    BLOCKED,  // preflight failed; nothing was touched, the old project is intact
    FAILED,   // preflight passed but the actual load failed (IDE memory is now
              // half-initialized)
};
ProjectReloadResult project_watcher_reload_project();
// Reason of the last BLOCKED reload (localized, one line).
const std::wstring& project_watcher_last_preflight_error();

bool project_watcher_is_running();

// Main-window HWND for modal dialog owners (FindWindow("TMainForm"), falling
// back to the foreground window). Share ONE implementation across all plugin
// message boxes so the dialog stays in front of the IDE and disables it.
HWND gm80_prompt_owner();

// Quiet lease: while active, every user-visible prompt is replaced by a log
// line plus a counter bump, so an external agent driving the IDE never faces
// a modal box. Granted by the "GMSave.SetQuiet" window message (wParam = lease
// ms, 0 = clear) or by the GMSAVE_QUIET_MS environment variable at startup.
bool gm80_ui_quiet();

// Grant the startup lease from GMSAVE_QUIET_MS. Called from ide_hooks_install
// so the very first project load is already covered — the hidden window and its
// message channel are created later, on the first project_watcher_start.
void project_watcher_init_quiet_from_env();

// Record one suppressed prompt of `kind` (1 = save disk-differs choice,
// 2 = save failure box, 3 = load diagnostics summary, 4 = load fatal error box,
// 5 = merge editor gate) and bump the suppression counter the external agent
// polls.
void gm80_ui_suppressed(uint32_t kind);

// Remember the .gm80 metadata FILE path handed to the open/reload path. A
// failed load never sets GM80_ProjectPath (step 18 runs only on success), so
// the recovery reload needs this fallback. Cleared by
// gm80_load_report_reset() when a native project is opened.
void project_watcher_note_gm80_path(const std::string& ansiPath);

// ==== Last project load report ====
// The external agent (GMEnhance MCP) must be able to read what the load
// warned about (missing fonts/extensions, broken references, registry
// mismatch) and why it failed, without scraping %TEMP% logs. The load path
// fills this report; it is published to
//
//     Local\GMSave.LoadReport.<pid>   (header + UTF-8 "warn=" / "error=" lines)
//
// at the end of every .gm80 load, success or failure. The mapping is created
// on first publish and lives until process exit.
void gm80_load_report_begin();
void gm80_load_report_warn(const std::wstring& text);
void gm80_load_report_error(const std::wstring& text);
void gm80_load_report_publish(bool ok);
// A reload was refused by the preflight: publish the reason with the BLOCKED
// flag (bit1). The load-failed flag (bit0) keeps its previous value — a good
// project stays good, a broken one stays broken.
void gm80_load_report_publish_blocked(const std::wstring& error);
// Clear the report state without a load (a native .gmk/.gm6 project was
// opened, so the previous .gm80 report no longer describes the IDE state).
void gm80_load_report_reset();
// True when the most recent .gm80 load failed. force-sync refuses to run the
// merge flow against a half-initialized project (it would read an empty IDE
// memory as "everything was deleted").
bool gm80_load_last_failed();

// Close whatever project is open and return the IDE to GM's blank state,
// silently (no prompt, no dialog). Used right after a load that failed:
// GM's reload already ran InitializeProject and then aborted, so the resource
// arrays are half-initialized — leaving them like that is itself dangerous
// (the save hook would serialize a stub project over the real files).
//
// Composes the first steps of GM's own New1Click tail (verified 2026-12-10 in
// IDA): CloseAllChildForms → LStrClr(&GM80_ProjectPath), then a CheckTimer tick
// so the caption turns to "<new game>" immediately.
//
// InitializeProject is deliberately NOT part of this: GM's own failure branch
// runs it right after the load returns (GM80_LoadRecentProject 0x59B954,
// `if (!Project) { ShowMessage; GM80_InitializeProject }`). Doing it here too
// would reset the project twice per failed load.
//
// The dirty-check prompt New1Click runs first is skipped: this path is only
// reached when the project never loaded, so there is nothing worth saving, and
// a modal box would stall an unattended agent.
void gm80_close_project_silent();

// Write the .gm80 metadata path into GM80_ProjectPath (0x1EA27C), the global
// GM's load/open flows read to decide what they are loading. Needed by the
// reload path: a failed load leaves the global empty (step 18 runs on success
// only) and close_project_silent clears it too, so without this the reload's
// load hook sees no path, treats the project as not-.gm80, and falls back to
// the native .gmk loader (which then reports "not a GameMaker file").
void gm80_set_project_path(const std::string& ansiPath);

// Set by any path that is about to trigger a load whose failure it reports
// itself (initial open, sync reload). Read and cleared by the ShowMessage hook
// when GM's own "加载错误: 文件已损坏" box is about to be raised — that box is
// not under the quiet lease and would otherwise keep every later sync deferred.
extern volatile LONG g_swallow_next_msg;

// Load-attempt tracking for the reload path: reset before
// GM80_LoadRecentProject, then ask whether the load hook ran and succeeded.
void gm80_load_attempt_reset();
bool gm80_load_attempt_result(bool* ok);
