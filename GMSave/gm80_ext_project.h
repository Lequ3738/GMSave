// Project-local extension packages: <proj>.gm80\extensions\*.ged|*.dat.
//
// GM 8.0 resolves extension functions from ONE global package table, built by
// sub_5A7910 from <exe>\extensions\*.ged only — there is no project-scoped
// extension concept in the binary. Rather than redirecting that enumeration
// (which would drop every globally installed package), the project directory is
// layered ON TOP of it:
//
//   1. native sub_5A7910 runs untouched → global packages enter the table
//   2. this module then loads the project's *.ged the same way native does
//      (sub_4F043C constructor + sub_4F07B0 GED load)
//   3. a project package whose NAME matches a global one REPLACES that slot,
//      so lookup order makes the project's version win
//
// Replacement (not append) is required: sub_5A80A8 scans the array from index
// 0 and returns the first name match, so an appended duplicate would never be
// reached and the global version would keep winning.
//
// The .gex → .ged/.dat conversion is NOT done here: that is a build-time
// concern (see the project's gm82gex-style packing script). This module only
// consumes the extracted pair.
#pragma once
#include <string>
#include <vector>

// Layer <projDir>\extensions\*.ged over the freshly rebuilt global table.
// `quiet` suppresses the failure report (unattended reloads).
// Returns the number of project packages that entered the table.
int gm80_ext_project_overlay(const std::wstring& projDir, bool quiet);

// Names of the project packages currently overlaid, in load order.
const std::vector<std::string>& gm80_ext_project_names();

// Forget the project directory. Called when a non-.gm80 project is opened: the
// action-library redirect is a static patch and would otherwise keep pointing
// into the last .gm80 project for every project opened afterwards.
void gm80_ext_project_clear();
