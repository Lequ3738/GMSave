// GM80 multi-file load — direct Delphi object creation
#pragma once
#include <filesystem>
#include <set>
#include <string>
namespace fs = std::filesystem;

// Direct Delphi object creation (covers scripts, fonts, triggers, settings, etc.)
// gm_base: GetModuleHandle(NULL) of GameMaker.exe
bool gm80_load_project(void* gm_base, const std::wstring& path);

// Reload preflight: read-only checks mirroring the loader's only deterministic
// failure points (project folder missing, a .gm80 metadata candidate exists
// but none is readable, file version newer than this build). A reload calls
// this BEFORE GM80_LoadRecentProject: the IDE's reload destroys the current
// project first (InitializeProject), so a state that cannot load must be
// rejected while the old project is still intact. Initial open does not use
// it — there is no previous project to protect.
bool gm80_preflight_load(const std::wstring& projDir, std::wstring& error);

// Background reloads (watcher tick, merge apply, force-sync) run unattended:
// while quiet, load problems are logged but shown no message box — a modal
// box would stall the silent flow. Manual opens report them. Set around
// GM80_LoadRecentProject in project_watcher_reload_project.
void gm80_load_set_quiet(bool quiet);

// ==== Instance code-hash map (gm82save model) ====
// instances.txt's 4th column is a stable 8-hex "hash" that names the instance's
// creation-code file. The instance ID itself is GM's counter-based value and is
// NOT serialized. The map (id → hash) is filled on load from the file and
// consulted/extended on save, so the hash column never changes just because the
// project was re-saved (git-friendly).
void gm80_instance_hashes_clear();
const std::string* gm80_instance_hash_get(int32_t id);
void gm80_instance_hash_set(int32_t id, const std::string& hash);
// Collect all current hashes (for uniqueness checks when generating new ones).
void gm80_instance_hashes_collect(std::set<std::string>& out);

// Is a code-hash usable as a file name (safe path chars, sane length)?
// Rejects malformed/foreign hashes so a bad one never reaches CreateFileW.
bool gm80_valid_code_hash(const std::string& h);
