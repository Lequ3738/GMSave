// GM 8.0 IDE memory addresses — verified via IDA similarity search against GM 8.1
// All values are offsets from GetModuleHandle(NULL) base.
// Format: A_D_D_R_E_S_S absolute = base + O_F_F_S_E_T
#pragma once

// Current .gm80 format version written by this plugin. Files carrying a NEWER
// gm80_version are refused on load (the format may have changed under us);
// a missing key is treated as an old file and loaded tolerantly.
// (gm82save parity: it refuses gm82_version > 6.)
#define GM80_VERSION 5

// ==== Delphi RTL (Delphi 7 AnsiString era) ====
#define ADDR_COMPARETEXT           0xA0C8     // CompareText — case-insensitive AnsiString compare
#define ADDR_LSTRASG              0x005528   // @LStrAsg — AnsiString assign
#define ADDR_LSTRCAT              0x005544   // @LStrCat — AnsiString concat (+0x1C from LStrAsg)
// @LStrClr — AnsiString free. Takes Var* in EAX (NOT the string), decrements
// the refcount at [ptr-8] and FreeMems when it hits zero.
// CORRECTED 2026-12-10: this used to read 0x0047E8, which IDA shows as a bare
// `retn` (nullsub_43) — calling it would silently leak instead of freeing.
#define ADDR_LSTRCLR              0x0054D4   // Verified: GM80_LStrClr @ 0x4054D4
#define ADDR_MEMSTREAM_CREATE     0x004560   // TMemoryStream.Create
#define ADDR_TOBJECT_FREE         0x004590   // TObject.Free
#define ADDR_GETCURRENTTIME       0x0CF18    // Now() / GetCurrentTime — returns double

// ==== Project lifecycle (verified 2026-12-10 in IDA) ====
// TMainForm's published method table at 0x5D7FD6 lists id=16 "New1Click"
// @ 0x5DA9C4. It is 44 bytes and IDA never defined it as a function, so
// xrefs_to/decompile find nothing — the bytes are valid code (53 8B D8 ...).
//   push ebx; mov ebx,eax            ; Self = TMainForm
//   call 0x5DC054                    ; CloseAllChildForms
//   call 0x5D94A4                    ; dirty check + save prompt (1=go, 0=cancel)
//   jz  ret                          ; cancel
//   LStrClr(&GM80_ProjectPath)
//   call 0x59B7EC                    ; GM80_InitializeProject
// The tail from 0x5DA9DF is the zero-dialog part; GMSave composes the same
// three steps itself so it can close a half-initialized project silently.
#define ADDR_NEW_PROJECT_CLICK    0x1DA9C4   // New1Click (menu OnClick, EAX=Self)
#define ADDR_PROJECT_DIRTY_ASK    0x1D94A4   // dirty check + "save changes?" prompt
#define ADDR_CLOSE_ALL_CHILD_FORMS 0x1DC054  // GM80_CloseAllChildForms(form)
#define ADDR_INIT_PROJECT         0x197B7EC  // GM80_InitializeProject
#define ADDR_CHECK_TIMER_TICK     0x1D9BC4   // CheckTimerTimer — rebuilds the title

// ==== Save / Load / Init ====
#define ADDR_SAVE_PROJECT         0x19B620   // Save project to stream (section dispatcher)
#define ADDR_SAVE_OUTER           0x19BA38   // Save project outer (backup + stream creation)
#define ADDR_LOAD_PROJECT         0x1D453C   // Load project from stream (section dispatcher)
#define ADDR_CMPTEXT_SAVE_HOOK    0x1DACEC   // CALL CompareText(ext, ".gmk") — direct save check
#define ADDR_GMK_STRING_DATA      0x1DAD58   // ".gmk" Delphi AnsiString data ptr for save check
#define ADDR_DIRECT_SAVE_CALL     0x1DAD19   // CALL sub_59BA38 — direct save (Ctrl+S path)
#define ADDR_RELOAD_ACTIONS       0x1A93B4   // Reload action libraries (project init hook point)
#define ADDR_SAVE_PREFERENCES     0x0EC4D8   // Registry write (save preferences)
#define ADDR_LOAD_PREFERENCES     0x0EC690   // Registry read (load preferences)

// ==== Section serializers (called from ADDR_SAVE_PROJECT) ====
#define ADDR_SAVE_SETTINGS        0x19E648
#define ADDR_SAVE_SPRITES         0x15D2F0
#define ADDR_SAVE_SOUNDS          0x173618
#define ADDR_SAVE_BACKGROUNDS     0x1462F0
#define ADDR_SAVE_PATHS           0x14032C
#define ADDR_SAVE_SCRIPTS         0x136A74
#define ADDR_SAVE_FONTS           0x156E14
#define ADDR_SAVE_TIMELINES       0x15BB9C
#define ADDR_SAVE_OBJECTS         0x158C54
#define ADDR_SAVE_ROOMS           0x162638
#define ADDR_SAVE_INCLUDED_FILES  0x1965B0
#define ADDR_SAVE_EXTENSIONS      0x153E20
#define ADDR_SAVE_GAME_INFO       0x19AE20
#define ADDR_SAVE_LIBRARY_INIT    0x1A7D4C
#define ADDR_SAVE_ROOM_ORDER      0x1991A0
#define ADDR_SAVE_RESOURCE_TREE   0x1A96A8

// ==== Resource Timestamp Updates ====
#define ADDR_UPDATE_SPRITE_TS     0x140810
#define ADDR_UPDATE_SOUND_TS      0x16F5F8  // verified via similarity (high confidence)
#define ADDR_UPDATE_BG_TS         0x146F68   // verified via similarity
#define ADDR_UPDATE_PATH_TS       0x13FFD0   // verified via similarity
#define ADDR_UPDATE_SCRIPT_TS     0x136F5C
#define ADDR_UPDATE_FONT_TS       0x1590C4
#define ADDR_UPDATE_TIMELINE_TS   0x157284
#define ADDR_UPDATE_OBJECT_TS     0x196AE0
#define ADDR_UPDATE_ROOM_TS       0x162AA4

// ==== Resource Arrays (verified from save function decomplilation) ====
// Each resource has: array of pointers (4B/entry), count (u32),
// timestamps array (double/8B), updated flag (byte)
struct GM80ResourceGlobals {
    uint32_t off_array;
    uint32_t off_count;
    uint32_t off_timestamps;
    uint32_t off_updated_flag;
};

// NOTE: these macros are documentation only (unused by the C++ code, which uses
// hardcoded offsets). Values corrected 2026-08-02 from GM80_Save*/Load* disasm;
// previously every label was shifted by one. {array, count, timestamps, updated}
#define RESOURCE_SPRITES      {0x1E9108, 0x1E911C, 0x1E9114, 0x1EFCA0}
#define RESOURCE_SOUNDS       {0x1E9278, 0x1E9288, 0x1E9284, 0x1EFCE8}
#define RESOURCE_BACKGROUNDS  {0x1E9094, 0x1E90A8, 0x1E90A0, 0x1EFC38}
#define RESOURCE_PATHS        {0x1E92AC, 0x1E92BC, 0x1E92B8, 0x1EFCFC}
#define RESOURCE_SCRIPTS      {0x1E92D4, 0x1E92E4, 0x1E92E0, 0x1EFD04}
#define RESOURCE_FONTS        {0x1E92C0, 0x1E92D0, 0x1E92CC, 0x1EFD0C}
#define RESOURCE_TIMELINES    {0x1E9300, 0x1E9310, 0x1E930C, 0x1EFD3C}
#define RESOURCE_OBJECTS      {0x1E9354, 0x1E9364, 0x1E9360, 0x1F61E8}
#define RESOURCE_ROOMS        {0x1E9294, 0x1E92A4, 0x1E92A0, 0x1EFCF4}
#define RESOURCE_EXTENSIONS   {0x1E9460, 0x1E9464, 0x2000BC, 0}
#define RESOURCE_TRIGGERS     {0x1E92E8, 0x1E92EC, 0x1EFD1C, 0x1EFD14}
#define RESOURCE_CONSTANTS    {0x1E92FC, 0x1E932C, 0x1F1CA0, 0x1F1C98}
#define RESOURCE_INCLUDED     {0x1E9248, 0x1E9258, 0x1E9250, 0x1EFE10}

// ==== Settings Globals (verified from GM80_SaveSettings 0x59E648 disasm, 2026-08-02) ====
// Field order = .gmk settings section order. Types match how SaveSettings reads
// them (movzx byte vs mov dword). Previously these were all shifted by one slot.
#define ADDR_SETTING_FULLSCREEN      0x1E93A0   // byte bool
#define ADDR_SETTING_INTERPOLATE     0x1E93A4   // byte bool
#define ADDR_SETTING_DONT_DRAW_BORDER 0x1E93A8  // byte bool
#define ADDR_SETTING_DISPLAY_CURSOR  0x1E93AC   // byte bool
#define ADDR_SETTING_SCALING         0x1E93B0   // i32  (Fixed scale %)
#define ADDR_SETTING_ALLOW_RESIZE    0x1E93B4   // byte bool
#define ADDR_SETTING_WINDOW_ON_TOP   0x1E93B8   // byte bool
#define ADDR_SETTING_CLEAR_COLOR     0x1E93BC   // u32 RGBA
#define ADDR_SETTING_SET_RESOLUTION  0x1E93C0   // byte bool
#define ADDR_SETTING_COLOR_DEPTH     0x1E93C4   // u32
#define ADDR_SETTING_RESOLUTION      0x1E93C8   // u32
#define ADDR_SETTING_FREQUENCY       0x1E93CC   // u32
#define ADDR_SETTING_DONT_SHOW_BUTTONS 0x1E93D0 // byte
#define ADDR_SETTING_FREEZE_ON_LOSE_FOCUS 0x1E93D4 // byte
#define ADDR_SETTING_VSYNC           0x1E93D8   // byte
#define ADDR_SETTING_DISABLE_SCREENSAVER 0x1E93DC // byte
#define ADDR_SETTING_F4_FULLSCREEN   0x1E93E0   // byte
#define ADDR_SETTING_F1_HELP         0x1E93E4   // byte
#define ADDR_SETTING_ESC_CLOSE       0x1E93E8   // byte
#define ADDR_SETTING_F5_SAVE_F6_LOAD 0x1E93EC   // byte
#define ADDR_SETTING_F9_SCREENSHOT   0x1E93F0   // byte
#define ADDR_SETTING_TREAT_CLOSE_AS_ESC 0x1E93F4 // byte
#define ADDR_SETTING_PRIORITY        0x1E93F8   // u32 (0 Normal, 1 High, 2 Highest)
#define ADDR_SETTING_LOADING_BAR     0x1E93FC   // u32 (0 none, 1 default, 2 custom)
// Loading-bar look / icon (verified sub_59E648):
#define ADDR_SETTING_CUSTOM_LOADER   0x1E9400   // byte flag
#define ADDR_SETTING_LOADER_IMAGE    0x1E9404   // TBitmap*
#define ADDR_SETTING_BAR_FRONT       0x1E9408   // TBitmap*
#define ADDR_SETTING_BAR_BACK        0x1E940C   // TBitmap*
#define ADDR_SETTING_BAR_TRANSPARENT 0x1E9410   // byte
#define ADDR_SETTING_BAR_TRANSLUCENCY 0x1E9414  // u32 (alpha 0-255)
#define ADDR_SETTING_BAR_SCALE       0x1E9418   // byte
#define ADDR_SETTING_GAME_ICON       0x1E941C   // TIcon*
// String globals verified from GM80_SaveSettings disasm (0x59E960-0x59EA08)
#define ADDR_SETTING_AUTHOR          0x1E9430   // dword_5E9430 → sub_4EA9E4
#define ADDR_SETTING_VERSION         0x1E9434   // off_5E9434 → sub_4EA9E4
#define ADDR_SETTING_INFO            0x1E9438   // dword_5E9438 → sub_4EA9E4
#define ADDR_SETTING_COMPANY         0x1E944C   // dword_5E944C → sub_4EA9E4
#define ADDR_SETTING_PRODUCT         0x1E9450   // dword_5E9450 → sub_4EA9E4
#define ADDR_SETTING_COPYRIGHT       0x1E9454   // dword_5E9454 → sub_4EA9E4
#define ADDR_SETTING_DESCRIPTION     0x1E9458   // dword_5E9458 → sub_4EA9E4
// dbl_5F6240 (verified sub_59DD5C: `dbl_5F6240 = sub_4EA8DC()`)
#define ADDR_SETTINGS_TIMESTAMP      0x1F6240   // double

// ==== Game ID & Global Settings ====
#define ADDR_GAME_ID             0x1F6218   // dword_5F6218
#define ADDR_GUID_STORAGE        0x1F6220   // 16-byte GUID follows game ID

// ==== Dirty flags cleared by sub_59BA38 after successful save (16 flags) ====
// These control the '*' in the title bar and "unsaved changes" state
// Verified: IDA int_convert from off_* pointer values → RVAs
#define ADDR_DIRTY_FLAGS { \
    0x1E945C, 0x1F61E8, 0x1EFCE8, 0x1EFCA0, \
    0x1EFCF4, 0x1EFC38, 0x1EFCFC, 0x1EFD0C, \
    0x1EFD04, 0x1EFD3C, 0x1F61F8, 0x1F6248, \
    0x2000B4, 0x1F6210, 0x1EFD14, 0x1F1C98  \
}

// ==== VCL / IDE UI ====
#define ADDR_CONTROL_SETTEXT     0x060B90   // TControl.SetText
#define ADDR_APP_MESSAGEBOX      0x07F57C   // TApplication.MessageBox
#define ADDR_GET_SCRIPT_BY_NAME  0x15BF50   // Find script by name → returns index

// ==== Native progress form ("Saving…"/"Loading" window) ====
// Verified 2026-09-20 in IDA 8.0 (disasm + native callers). The singleton form
// object is dword_5F6208; its bar control is at form+0x364; FShowing byte at
// form+0x57. Native callers pass .rdata AnsiString literals as the title:
//   GM80_LoadRecentProject @0x59B8A6, GM80_SaveProject_Outer @0x59BA67
//   (mov eax, offset dword_59BCD0), GM80_OpenProject @0x5D4572.
#define ADDR_PROGRESS_SHOW       0x199620   // (title: AnsiString @EAX): MainForm.SetEnabled(false)
                                            // (vtable+0x68, edx=0); Caption=title only if changed;
                                            // bar:=0; Show via sub_47B6B0 ONLY if FShowing==0 →
                                            // repeat calls update title+bar IN PLACE (no 2nd form);
                                            // then App ProcessMessages pump (0x47F1E4).
                                            // Title is Delphi AnsiString DATA ptr: LStrAddRef'd
                                            // ([ptr-8] refcount, sub_405988=GM80_LStrAddRef) and
                                            // LStrClr'd at exit — both no-ops for refcount -1.
#define ADDR_PROGRESS_STEP       0x1996B8   // (pos 0..100 @EAX): bar.Position:=eax + pump
#define ADDR_PROGRESS_CLOSE      0x1996D8   // MainForm.SetEnabled(true) (vtable+0x68, dl=1)
                                            // + pump + form Hide (sub_47B508). Idempotent.
#define ADDR_PROGRESS_FORM       0x1F6208   // dword_5F6208 — singleton progress form object
#define OFF_PROGRESS_BAR         0x364      // form+0x364 = bar control
#define OFF_FORM_FSHOWING        0x57       // form+0x57 = FShowing (skip Show when set)
#define ADDR_PROGRESS_TITLE_SAVE 0x19BCD0   // GM's "Saving…" title literal (char data)

// ==== VCL Application / Screen / Modal machinery ====
// Verified 2026-09-15 in IDA (8.0) and cross-checked against GM 8.1 + gm82save
// source. 8.1 equivalents in comments — offsets DIFFER between versions, never
// mix them.
#define ADDR_APPLICATION         0x1EE5BC   // TApplication object ptr (8.1: 0x3882EC)
#define ADDR_SCREEN              0x1EE5C0   // TScreen object ptr (8.1: 0x3882F0)
#define ADDR_APP_HANDLEMESSAGE   0x47F1FC   // TApplication.HandleMessage (8.1: 0x51F734)
#define ADDR_APP_IDLE            0x47FC30   // TApplication.Idle (8.1: 0x520418)
#define ADDR_FORM_SHOWMODAL      0x47B7A0   // TCustomForm.ShowModal (8.1: 0x51ADC8)
#define ADDR_FORM_CLOSEMODAL     0x47B610   // TCustomForm.CloseModal
#define ADDR_FORM_CLOSEQUERY     0x47B5AC   // TCustomForm.CloseQuery (OnCloseQuery @ form+0x2E0)
#define ADDR_SCRIPTFORM_CREATE   0x55A3EC   // TScriptForm create + show (MODELESS)
#define ADDR_SCRIPTFORM_ONCLOSE  0x55A750   // applies editor text to script + marks
                                           // updated on close/destroy — closing the
                                           // script editor never loses code

// TScreen field offsets (8.0 — 8.1 uses +0x74/+0x78 instead)
#define OFF_SCREEN_FFOCUSEDFORM      0x78   // current modal form (0 while none)
#define OFF_SCREEN_FSAVEFOCUSEDLIST  0x7C   // TList; FCount @ +8
#define OFF_TLIST_FCOUNT             0x8

// TForm field offsets (8.0 — 8.1 uses 0x2B8 for ModalResult instead)
#define OFF_FORM_MODALRESULT     0x294      // write 1=mrOk / 2=mrCancel to end ShowModal
#define OFF_FORM_FORMSTATE       0x358      // FS_MODAL_FLAG set while inside ShowModal
#define FS_MODAL_FLAG            0x08
#define OFF_FORM_ONCLOSEQUERY    0x2E0      // event code (+0x2E4 data)

// ==== Main Form (offsets from MainForm pointer) ====
// MainForm pointer stored at base+0x1F0100
// TMainForm.ResourceTree at MainForm+0x3B8  (verified: same Delphi 7 VCL layout)
// TMainForm.HelpBtn at MainForm+0x3FC
// MainForm address NOT at 0x1F0100 (runtime null). Need to find via IDA.
// Try: sub_59ABBC uses Form+0x368 which accesses resource tree component.
// MainForm might be found via Application.MainForm or at a different RVA.
//#define ADDR_MAINFORM            0x1F0100   // WRONG — runtime null
#define OFF_MAINFORM_RESOURCETREE 0x3B8
#define OFF_MAINFORM_HELPBTN     0x3FC
#define OFF_MAINFORM_ROOMITEM    0x3B8

// ==== Preferences Form ====
#define ADDR_PREFS_FORM          0x19A7F4   // Preferences form global pointer
#define OFF_PREFS_SOUNDS_CB     0x42C
#define OFF_PREFS_AUTOSAVE_CB   0x4C4
#define OFF_PREFS_COMPATIBLE_CB 0x4C8

// ==== TMenuItem helpers ====
// TMenuItem.Add — vtable method, call via asm
// TMenuItem.SetChecked: offset 0xF0 in vtable (Delphi 7)
// TMenuItem.GetChecked: offset 0xEC in vtable
#define OFF_MENUITEM_ADD         0x0DD244   // TMenuItem.Add (function address)
#define OFF_MENUITEM_SETCHECKED  0x0C0238   // SetChecked method address
#define OFF_MENUITEM_GETCHECKED  0x0C01F8   // GetChecked method address

// ==== String & UI Helpers ====
#define ADDR_SHOWMESSAGE         0x07F5AC   // ShowMessage (simple)
#define ADDR_MESSAGEDLG          0x0E437C   // MessageDlgPosHelp
#define ADDR_EXTRACTFILEPATH     0x00735C   // ExtractFilePath
#define ADDR_FORCEDIRECTORIES    0x006EAC   // ForceDirectories
#define ADDR_USTRASG             0x007EB8   // @UStrAsg (WideString, rarely used in GM8.0)
#define ADDR_USTRCAT             0x0082DC   // @UStrCat
#define ADDR_USTRCOPY            0x0086A8   // @UStrCopy

// ==== Temp / Exe Path ====
#define ADDR_TEMP_DIR            0x1F8974   // Temp directory string pointer
#define ADDR_APP_EXENAME         0x120290   // TApplication.GetExeName

// ==== Room Editor ====
// Corrected 2026-08-03 (previously WRONG 0x1F9320/0x1F9324 — no such globals).
// Verified via 8.1→8.0 similarity: 8.1 GM81_LAST_INSTANCE_ID=0x77F2E0 /
// GM81_LAST_TILE_ID=0x77F2E4 map to 8.0 dword_5E928C / dword_5E9290. GM assigns
// instance.id = ++LAST_INSTANCE_ID (GM80_Room_AddInstance 0x548FE4, room load
// post-process 0x549880) and tile.id = ++LAST_TILE_ID (GM80_Room_AddTile
// 0x5494B0). The .gmk root stores/restores these (GM80_PTR_LAST_INSTANCE_ID
// 0x1EAADC → 0x1E928C, GM80_PTR_LAST_TILE_ID 0x1EA47C → 0x1E9290).
#define ADDR_LAST_INSTANCE_ID    0x1E928C   // GM80_LAST_INSTANCE_ID (dword_5E928C)
#define ADDR_LAST_TILE_ID        0x1E9290   // GM80_LAST_TILE_ID (dword_5E9290)

// ==== Resource Tree Helper ====
#define ADDR_TREENODE_COUNT      0x0AD490   // TTreeNode.GetCount
#define ADDR_TREENODE_ADDCHILD   0x0AD4E0   // TTreeNode.AddChild
#define ADDR_TREENODE_SETDATA    0x0AD520   // TTreeNode.SetData

// ==== Image / Thumbnail ====
#define ADDR_IMAGELIST_ONCHANGE  0x081B8    // ImageList OnChange notification

// ==== Code Editor ====
#define ADDR_CODE_EDITOR_SHOW    0x0B2000   // Show resource at cursor

// ==== Editor Forms Arrays (open editor windows per resource type) ====
// Each resource type keeps {ptr array, count} of its open editor forms.
// merge_flow counts these to detect open editors and closes them (ModalResult
// for modal ones, TObject.Free for modeless) before merging/reloading.
// IDA names: GM80_FormsArr_<Type> / GM80_FormsCnt_<Type> (saved 2026-09-15).
#define ADDR_FORMSARR_SPRITES     0x1E910C
#define ADDR_FORMSCNT_SPRITES     0x1E911C
#define ADDR_FORMSARR_SOUNDS      0x1E927C
#define ADDR_FORMSCNT_SOUNDS      0x1E9288
#define ADDR_FORMSARR_BACKGROUNDS 0x1E9098
#define ADDR_FORMSCNT_BACKGROUNDS 0x1E90A8
#define ADDR_FORMSARR_PATHS       0x1E92B0
#define ADDR_FORMSCNT_PATHS       0x1E92BC
#define ADDR_FORMSARR_SCRIPTS     0x1E92D8
#define ADDR_FORMSCNT_SCRIPTS     0x1E92E4
#define ADDR_FORMSARR_FONTS       0x1E92C4
#define ADDR_FORMSCNT_FONTS       0x1E92D0
#define ADDR_FORMSARR_TIMELINES   0x1E9304
#define ADDR_FORMSCNT_TIMELINES   0x1E9310
#define ADDR_FORMSARR_OBJECTS     0x1E9358
#define ADDR_FORMSCNT_OBJECTS     0x1E9364
#define ADDR_FORMSARR_ROOMS       0x1E9298
#define ADDR_FORMSCNT_ROOMS       0x1E92A4

// ==== Delphi MM small-block pool table (pool-lock audit, mm_audit.cpp) ====
// 小块池表 = 静态数组，池记录 32 字节步长（索引步 4，地址 = base + TABLE + 8*idx）；
// 锁字节在记录 +0（合法值只有 0/未持有、1/持有，临界区微秒级），块尺寸 +2。
// 表范围由尺寸类映射 byte_5EB5C0 的最大索引 208（+4/+8 尝试链）界定到 idx 212。
// 任何锁字节长期非 0 且无释放者 ⇒ 下一次该池 alloc/free 在 GM 自己的 CAS 自旋
// （free 0x401CFE / alloc 0x4019B3）里永久死循环 = 重载"未响应"（已实验证明）。
// 中/大块路径另有一把全局锁 byte_5EB718（合法持有可到毫秒级）。
#define ADDR_MM_POOL_TABLE        0x1E304C   // pool[idx=0]；pool_ptr = base + 0x1E304C + 8*idx
#define ADDR_MM_POOL_COUNT        216        // 表槽位数（索引单位）；池索引 0..212 步 4
#define ADDR_MM_GLOBAL_LOCK       0x1EB718   // byte：中/大块路径全局锁

// ==== Standalone code editor ("Execute Code" action editor) ====
// Window class TCodeForm (class-name strings @ VA 0x54A715/0x54A756, form
// name "Action_Code"; IDB comment saved 2026-09-15). It blocks the main
// window via raw Win32 disabling — NOT ShowModal, so it never enters
// Screen.FSaveFocusedList — and it appears in NO forms array above. Both
// watcher gates therefore miss it; reloading while it is open corrupts its
// singleton state (reopen fails with VCL "Cannot make a visible window
// modal"). merge_flow_code_editor_open() detects it via EnumWindows by this
// class name (+ title "执行代码" fallback) and defers.
// The script editor is a different class: TScriptForm / "Script_Form"
// (strings @ VA 0x55A38B/0x55A3C6/0x55A3DC, created by GM80_ScriptForm_Create
// 0x55A3EC) and IS tracked in ADDR_FORMSARR_SCRIPTS.
