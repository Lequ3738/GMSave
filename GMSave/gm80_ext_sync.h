// Project-local extension packages: directory sync + change fingerprint.
//
// gm80_ext_project.cpp only reads <project>\extensions\*.ged when a project
// loads. This module owns the write side that makes that directory behave like
// the project's own package shelf:
//
//   gm80_ext_sync()        — reconcile extensions\ with settings\extensions.txt
//                            (import listed-but-missing, drop present-but-unlisted)
//   gm80_ext_fingerprint() — name/size/mtime digest of the directory
//   gm80_ext_changed()     — compare against the stored baseline
//   gm80_ext_ack()         — adopt the current state as the new baseline
#pragma once
#include <string>

// Reconcile the project's extensions directory with its extension list:
// import listed-but-missing, then remove present-but-unlisted.
// Returns imported*1000 + removedFiles (0 = nothing to do).
int gm80_ext_sync(const std::wstring& projDir, bool quiet);

// Import only (listed but missing). The load path calls this so opening a
// project never deletes anything.
int gm80_ext_import(const std::wstring& projDir, bool quiet);

// Digest of <projDir>\extensions; empty when the directory is absent or empty.
std::string gm80_ext_fingerprint(const std::wstring& projDir);

// True when the directory differs from the stored baseline. A missing baseline
// is adopted silently and reports false (no phantom change on first run).
bool gm80_ext_changed(const std::wstring& projDir);

// Store the current directory state as the baseline.
void gm80_ext_ack(const std::wstring& projDir);
