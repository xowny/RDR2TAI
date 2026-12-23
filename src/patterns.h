#pragma once

#include <cstdint>

// Pinned-build constants for RDR2.exe 1.0.1491.50 (Steam).
// Source of truth: a runtime memory dump of the pinned build.
// All RVAs are for the UNPACKED in-memory image (the exe is packed on disk).
namespace rdop {

// PE pin: TimeDateStamp + SizeOfImage read from the in-memory header at runtime.
inline constexpr uint32_t kPeTimeDateStamp = 0x65EEC92E;
inline constexpr uint32_t kPeSizeOfImage = 0x07397600;

// S1: NETWORK_READY wait function prologue (RVA 0x249D74 in dump).
// 20 bytes, occurs exactly once in .text+.text2 of the pinned dump
// (verified once, exactly once, against a runtime dump of the pinned build).
inline constexpr unsigned char kS1Prologue[] = {0x48, 0x8B, 0xC4, 0x55, 0x53, 0x57, 0x48, 0x8D, 0x68, 0xA1, 0x48, 0x81, 0xEC, 0xD0, 0x00, 0x00, 0x00, 0x80, 0x79, 0x1C};
inline constexpr uint32_t kS1ExpectedRva = 0x249D74;

// S1 patch site (decompile-S1.md): `jae rel32` at funcRva+0x91 guards the
// timeout-expired fallthrough. 6xNOP = take expiry ("timed_out") instantly.
// (Encoding verified against the dump; an earlier rel8
// misreading was caught by that gate before any patched build shipped.)
inline constexpr uint32_t kS1PatchOffset = 0x91;
inline constexpr unsigned char kS1PatchExpected[] = {0x0F, 0x83, 0xA5, 0x01, 0x00, 0x00};
inline constexpr unsigned char kS1PatchReplacement[] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90};

// T1 (v2): telemetry config caller func 0x27E54BC. At +0x12E sits
// `je disabled_path` (0x27E55EA). Forcing the jump taken makes every config
// apply take the game's own disabled branch (flag mgr+0x28C cleared at
// 0x27E56CB, parse func 0x27CE0FC never runs). See v2 T001 note.
// 48-byte prologue verified exactly-once on the pinned dump.
inline constexpr unsigned char kTelemetryPrologue[] = {0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x6C, 0x24, 0x18, 0x56, 0x57, 0x41, 0x54, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x30, 0x48, 0x83, 0xB9, 0xA0, 0x16, 0x00, 0x00, 0x00, 0x4D, 0x8B, 0xE1, 0x49, 0x8B, 0xF0, 0x48, 0x8B, 0xD9, 0x75, 0x3F, 0x48, 0x8B, 0x01, 0xFF, 0x50, 0x38, 0xBE};
inline constexpr uint32_t kTelemetryExpectedRva = 0x27E54BC;
inline constexpr uint32_t kTelemetryPatchOffset = 0x12E;
inline constexpr unsigned char kTelemetryPatchExpected[] = {0x0F, 0x84, 0xCC, 0x00, 0x00, 0x00};
inline constexpr unsigned char kTelemetryPatchReplacement[] = {0xE9, 0xCD, 0x00, 0x00, 0x00, 0x90};

// C1 (v6): crashpad/backtrace registration call in func 0x22730.
// NOP-ing the register call (0x2275C) prevents minidump upload to Rockstar
// backtrace endpoints on crash; normal startup flow is untouched (rax is
// overwritten by the following lea before the global store).
inline constexpr unsigned char kCrashUploadPrologue[] = {0x48, 0x83, 0xEC, 0x28, 0x48, 0x8D, 0x0D, 0x60, 0x1A, 0xEC, 0x05, 0xE8, 0x70, 0xD2, 0xE2, 0x02, 0x4C, 0x8D, 0x0D, 0xB9, 0x93, 0x2E, 0x03, 0x4C, 0x8D, 0x05, 0x02, 0x94, 0x2E, 0x03, 0x48, 0x8D};
inline constexpr uint32_t kCrashUploadExpectedRva = 0x22730;
inline constexpr uint32_t kCrashUploadPatchOffset = 0x2C;
inline constexpr unsigned char kCrashUploadPatchExpected[] = {0xE8, 0xF7, 0x29, 0x57, 0x02};
inline constexpr unsigned char kCrashUploadPatchReplacement[] = {0x90, 0x90, 0x90, 0x90, 0x90};

// Social Club pin (used by the H1 suppression thread below).
inline constexpr uint32_t kSocialClubTimeDateStamp = 0x6B10CE1F;
inline constexpr uint32_t kSocialClubSizeOfImage = 0x610000;

// H1 (v13): SocialClubHelper spawn-function no-op. Func RVA 0x90810 in
// socialclub.dll spawns SocialClubHelper.exe via CreateProcessW (+0x2A3);
// SDK init treats spawn failure as fatal, and the same function is the
// watchdog respawn path after a kill. Entry rewrite (mov eax,0; ret)
// makes respawn a fake-success no-op. MUST be applied only after the
// entitlement check completes (~120 s after process start; killing the
// helper/launcher earlier yields "account is not entitled" alert).
// The D3D12 renderer itself is neutralized separately by installing the
// stub renderer DLL (see stub_renderer.h / SuppressHelper in main.cpp);
// renderer *absence* hangs title load (see Overlay notes above), a stub
// that loads and returns success does not.
inline constexpr unsigned char kSpawnPrologue[] = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x48, 0x89, 0x7C, 0x24, 0x18, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x8D, 0xAC, 0x24, 0xC0, 0x9C, 0xFF, 0xFF, 0xB8, 0x40, 0x64, 0x00};
inline constexpr uint32_t kSpawnExpectedRva = 0x90810;
inline constexpr uint32_t kSpawnPatchOffset = 0x0;
inline constexpr unsigned char kSpawnPatchExpected[] = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x48};
inline constexpr unsigned char kSpawnPatchReplacement[] = {0xB8, 0x00, 0x00, 0x00, 0x00, 0xC3};

// Bugfix tranche (2026-12-14; findings in the rdr2-engine-bug-re goal):
// store-file loader checks (trampolines T1-T3), text-builder capacity
// guard (T4-T6), scanf width limit (B1-B3). Trampoline stubs are emitted
// at runtime by InstallTrampoline in main.cpp (rel32s are address-based);
// the byte arrays below pin the host funcs and the overwritten windows.
// Loader func 0x2F03E48 (paired .db/.dbs loader): fail label 0x2F0403B is
// the vanilla `xor al,al` return-0 cleanup. T1 checks ReadFile #1 BOOL,
// T2 checks the payload alloc result, T3 checks ReadFile #2 BOOL and the
// bytes-read count against 2*record_count.
inline constexpr unsigned char kLoaderPrologue[] = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x20, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x81, 0xEC, 0x40, 0x04, 0x00, 0x00, 0x48};
inline constexpr uint32_t kLoaderExpectedRva = 0x2F03E48;
inline constexpr uint32_t kLoaderFailRva = 0x2F0403B;
inline constexpr uint32_t kLoaderRead1SiteRva = 0x2F03FAF;
inline constexpr unsigned char kLoaderRead1Expected[] = {0x48, 0x8B, 0x46, 0x18, 0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF};
inline constexpr uint32_t kLoaderAllocSiteRva = 0x2F03FE9;
inline constexpr unsigned char kLoaderAllocExpected[] = {0x48, 0x8B, 0xD8, 0x45, 0x8B, 0x44, 0x0F, 0x5C};
inline constexpr uint32_t kLoaderRead2SiteRva = 0x2F03FFD;
inline constexpr unsigned char kLoaderRead2Expected[] = {0x48, 0x8B, 0x4E, 0x18, 0x49, 0x83, 0xC4, 0x60, 0x41, 0x8B, 0x54, 0x0F, 0x5C};

// Text-builder append func 0x25DFBF4: buffer [obj+0x80], length counter
// [obj+0x480] (implied capacity 0x400). T4/T5/T6 refuse appends that
// would cross 0x400 by jumping to the vanilla return-0 label 0x25DFD5E.
inline constexpr unsigned char kAppendPrologue[] = {0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x08, 0x48, 0x89, 0x68, 0x10, 0x48, 0x89, 0x70, 0x18, 0x48, 0x89, 0x78, 0x20, 0x41, 0x56, 0x48, 0x83, 0xEC, 0x20, 0x33, 0xDB, 0x45, 0x8A, 0xF0, 0x48, 0x8B, 0xF2, 0x48, 0x8B, 0xF9, 0x38, 0x1A, 0x74, 0x7F};
inline constexpr uint32_t kAppendExpectedRva = 0x25DFBF4;
inline constexpr uint32_t kAppendFailRva = 0x25DFD5E;
inline constexpr uint32_t kAppendASiteRva = 0x25DFCB1;
inline constexpr unsigned char kAppendAExpected[] = {0x48, 0x63, 0x8F, 0x80, 0x04, 0x00, 0x00, 0x8D, 0x04, 0x19};
inline constexpr uint32_t kAppendB1SiteRva = 0x25DFD01;
inline constexpr unsigned char kAppendB1Expected[] = {0x48, 0x63, 0x8F, 0x80, 0x04, 0x00, 0x00, 0x8D, 0x41, 0x01};
inline constexpr uint32_t kAppendB2SiteRva = 0x25DFD29;
inline constexpr unsigned char kAppendB2Expected[] = {0x48, 0x63, 0x97, 0x80, 0x04, 0x00, 0x00, 0x8D, 0x04, 0x1A};

// Class4 tranche4 bulk-append guards (2026-12-14): inlined whole-segment
// appends in the XML-writer family copy `rcx` bytes to [obj+0x80+len]
// after `len += rcx` with NO capacity check (11 sites, one shared
// 10-byte window: movsxd rdx,[rbx+0x480]; lea eax,[rdx+rcx]). Guards
// trampoline the window: cmp len+rcx,0x400; jg -> per-site skip target
// (the block's own after-copy label, i.e. the existing js target).
inline constexpr unsigned char kBulkExpected[] = {0x48, 0x63, 0x93, 0x80, 0x04, 0x00, 0x00, 0x8D, 0x04, 0x0A};
inline constexpr uint32_t kBulk1SiteRva = 0x25D9130;
inline constexpr uint32_t kBulk1SkipRva = 0x25D9165;
inline constexpr uint32_t kBulk1HostRva = 0x25D8C30;
inline constexpr uint32_t kBulk2SiteRva = 0x25D9187;
inline constexpr uint32_t kBulk2SkipRva = 0x25D91BC;
inline constexpr uint32_t kBulk2HostRva = 0x25D8C30;
inline constexpr uint32_t kBulk3SiteRva = 0x25DCCD2;
inline constexpr uint32_t kBulk3SkipRva = 0x25DCD09;
inline constexpr uint32_t kBulk3HostRva = 0x25DCC58;
inline constexpr uint32_t kBulk4SiteRva = 0x25E0C9C;
inline constexpr uint32_t kBulk4SkipRva = 0x25E0CD1;
inline constexpr uint32_t kBulk4HostRva = 0x25E09C8;
inline constexpr uint32_t kBulk5SiteRva = 0x25E0FC0;
inline constexpr uint32_t kBulk5SkipRva = 0x25E0FF6;
inline constexpr uint32_t kBulk5HostRva = 0x25E09C8;
inline constexpr uint32_t kBulk6SiteRva = 0x25E12DD;
inline constexpr uint32_t kBulk6SkipRva = 0x25E1313;
inline constexpr uint32_t kBulk6HostRva = 0x25E09C8;
inline constexpr uint32_t kBulk7SiteRva = 0x25E35BF;
inline constexpr uint32_t kBulk7SkipRva = 0x25E35F5;
inline constexpr uint32_t kBulk7HostRva = 0x25E3290;
inline constexpr uint32_t kBulk8SiteRva = 0x25E38D9;
inline constexpr uint32_t kBulk8SkipRva = 0x25E390F;
inline constexpr uint32_t kBulk8HostRva = 0x25E3290;
inline constexpr uint32_t kBulk9SiteRva = 0x25E9A95;
inline constexpr uint32_t kBulk9SkipRva = 0x25E9ACB;
inline constexpr uint32_t kBulk9HostRva = 0x25E97B4;
inline constexpr uint32_t kBulk10SiteRva = 0x25EAB5C;
inline constexpr uint32_t kBulk10SkipRva = 0x25EAB92;
inline constexpr uint32_t kBulk10HostRva = 0x25EAAA4;
inline constexpr uint32_t kBulk11SiteRva = 0x25EAEA0;
inline constexpr uint32_t kBulk11SkipRva = 0x25EAED6;
inline constexpr uint32_t kBulk11HostRva = 0x25EAAA4;
// Escape-append helper 0x25E0064 (obj=rcx, char=dl): appends 1/4/5/6
// bytes by char class with no length check. Entry guard: if len >
// 0x3FA return without appending (max append 6 -> len <= 0x400).
inline constexpr uint32_t kEscSiteRva = 0x25E0064;
inline constexpr unsigned char kEscExpected[] = {0x44, 0x8B, 0xC2, 0x4C, 0x8B, 0xC9, 0x48, 0x63, 0x89, 0x80, 0x04, 0x00, 0x00};

// SafeTextParsing: the version.txt parser (func 0x185AF4) scans tokens
// with bare "%s" into a ~0x40 stack buffer and 32-byte globals. B1 writes
// "%31s" into verified-zero padding at 0x330D75B (right after the "%u"
// slot at 0x330D758, whose string stays intact); B2 repoints the parser's
// three "%s" leas (+11 disp) at it. The shared "%s" at 0x330D750 is NOT
// patched (357 callers game-wide). P4a format at 0x34946D0 has exactly
// one caller and is widened in place. The "%u=%s" format at 0x3646BD4 is
// deliberately NOT patched: a printf site shares it, where %31s would
// mean padding, not truncation.
inline constexpr unsigned char kVersionPrologue[] = {0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x08, 0x48, 0x89, 0x70, 0x10, 0x48, 0x89, 0x78, 0x18, 0x4C, 0x89, 0x70, 0x20, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x60, 0x48, 0x8D, 0x0D, 0xD5, 0x78, 0x18, 0x03};
inline constexpr uint32_t kVersionExpectedRva = 0x185AF4;
inline constexpr uint32_t kScanf31StrRva = 0x330D75B;
inline constexpr unsigned char kScanf31Expected[] = {0x00, 0x00, 0x00, 0x00, 0x00};
inline constexpr unsigned char kScanf31Replacement[] = {0x25, 0x33, 0x31, 0x73, 0x00};
inline constexpr uint32_t kVersionLea1Rva = 0x185B84;
inline constexpr unsigned char kVersionLea1Expected[] = {0x48, 0x8D, 0x15, 0xC5, 0x7B, 0x18, 0x03};
inline constexpr unsigned char kVersionLea1Replacement[] = {0x48, 0x8D, 0x15, 0xD0, 0x7B, 0x18, 0x03};
inline constexpr uint32_t kVersionLea2Rva = 0x185BBA;
inline constexpr unsigned char kVersionLea2Expected[] = {0x48, 0x8D, 0x15, 0x8F, 0x7B, 0x18, 0x03};
inline constexpr unsigned char kVersionLea2Replacement[] = {0x48, 0x8D, 0x15, 0x9A, 0x7B, 0x18, 0x03};
inline constexpr uint32_t kVersionLea3Rva = 0x185C71;
inline constexpr unsigned char kVersionLea3Expected[] = {0x48, 0x8D, 0x15, 0xD8, 0x7A, 0x18, 0x03};
inline constexpr unsigned char kVersionLea3Replacement[] = {0x48, 0x8D, 0x15, 0xE3, 0x7A, 0x18, 0x03};
// B1 (2026-12-14 tranche 2): "%u=%s" sscanf at RVA 0x27E6F4B writes an
// unbounded %s token into a 64-byte stack buffer (rbp+0x40..rbp+0x80 in
// fn 0x27E6ADC). The format string is shared with printf callers, so it
// cannot be widened in place (printf would pad to width 63); mirror the
// %31s technique: cave string "%u=%63s" in .rdata zero padding, retarget
// only this call site's lea (RVA 0x27E6F40).
inline constexpr uint32_t kU63sStrRva = 0x330BA50;
inline constexpr unsigned char kU63sExpected[] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
inline constexpr unsigned char kU63sReplacement[] = {0x25, 0x75, 0x3D, 0x25, 0x36, 0x33, 0x73, 0x00};
inline constexpr uint32_t kUeqLeaRva = 0x27E6F40;
inline constexpr unsigned char kUeqLeaExpected[] = {0x48, 0x8D, 0x15, 0x8D, 0xFC, 0xE5, 0x00};
inline constexpr unsigned char kUeqLeaReplacement[] = {0x48, 0x8D, 0x15, 0x09, 0x4B, 0xB2, 0x00};
inline constexpr uint32_t kUeqExpectedRva = 0x27E6ADC;
// B2 (TS HTTP-date %39s/%31s) constants removed 2026-12-14: boot-crash
// bisect (V1/V2/V3) proved the cave writes @0x3312D08 corrupt live .rdata
// (fault 0x25D0F8B).
inline constexpr unsigned char kP4aPrologue[] = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x4C, 0x89, 0x4C, 0x24, 0x20, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x8D, 0x6C, 0x24, 0xD9, 0x48, 0x81, 0xEC, 0xD0, 0x00, 0x00};
inline constexpr uint32_t kP4aExpectedRva = 0x153CF94;
inline constexpr uint32_t kP4aFmtRva = 0x34946D0;
inline constexpr unsigned char kP4aFmtExpected[] = {0x25, 0x64, 0x20, 0x25, 0x64, 0x20, 0x25, 0x73, 0x00, 0x00, 0x00, 0x00};
inline constexpr unsigned char kP4aFmtReplacement[] = {0x25, 0x64, 0x20, 0x25, 0x64, 0x20, 0x25, 0x33, 0x31, 0x73, 0x00, 0x00};

// NightAccuracy (2026-12-14): ped accuracy sampling func 0x11600B0 draws a
// per-shot accuracy roll uniform in [min,max] (out+4/out+8 around +8dc
// combat accuracy pipeline 0xC4F8DC/0xC4FC08). At +0xE0 the clamped bounds
// are stored and sampled (subss xmm1,xmm2). Trampoline the 9-byte window
// (movss [rbx+8],xmm1; subss xmm1,xmm2): at night multiply min/max/avg by
// 0.5 so the sampled roll halves exactly; player ped types 1/2 skip
// (mirrors the SET_PED_ACCURACY tail 0xFE883C [ped+0xC4] guard). Night is
// read from the plain int clock-hours global (GET_CLOCK_HOURS getter
// 0xF6156C and SET_CLOCK_TIME writer 0x7579CB both target it; dump live
// values h/m/s/year at +0/+4/+8/-4 confirm the layout).
inline constexpr unsigned char kNightPrologue[] = {0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x08, 0x48, 0x89, 0x68, 0x10, 0x48, 0x89, 0x70, 0x18, 0x57, 0x48, 0x83, 0xEC, 0x40, 0x48, 0x8B, 0x5C, 0x24, 0x70, 0x49, 0x8B, 0xE8, 0x0F, 0x29, 0x70, 0xE8};
inline constexpr uint32_t kNightExpectedRva = 0x11600B0;
inline constexpr uint32_t kNightSiteRva = 0x1160190;
inline constexpr unsigned char kNightExpected[] = {0xF3, 0x0F, 0x11, 0x4B, 0x08, 0xF3, 0x0F, 0x5C, 0xCA};
inline constexpr uint32_t kClockHoursRva = 0x4584998;

// NightSky (2026-12-14, Seki's Dark Nights method): visualsettings values
// sky.MoonIntensity (stock 1.0) and Exposure.curve.scale (stock -1.15) are
// fetched once from the param store (getter 0xF2994C) into VSObj+0x5EC and
// a plain global. Fetch anchors in the pinned dump: caller func 0x1471E00
// lea rcx -> kVsObjRva @0x1471E23; fetch func 0x1471E54 mov edx,0xDC95D067
// (joaat "sky.moonintensity") @0x1471F04 + movss [rbx+0x5EC],xmm0
// @0x1471F21; exposure fetch func 0x7D85AC mov edx,0x17E89F28
// (joaat "exposure.curve.scale") @0x7D85CE + movss [rip],xmm0 @0x7D85F6
// -> kExposureScaleGlobalRva. Dump live values: 1.0 / -1.15 (stock).
// The ASI poll-writes Seki's values (0.01 / -1.12); every anchor below was
// checked against the pinned build.
inline constexpr uint32_t kVsObjRva = 0x4F3E4A0;
inline constexpr uint32_t kMoonIntensityFieldOff = 0x5EC;
inline constexpr uint32_t kExposureScaleGlobalRva = 0x4592F38;

// PerfSpinYield (2026-12-14 perf hunt, Lane B #1): the four sing131/132
// dispatcher fence-poll loops call Sleep(0) (thunk 0x25A7410 -> KERNEL32
// Sleep, IAT slot below) on every failed predicate re-test, paying a
// kernel transition where ~32 pause+retest iterations suffice. Patch
// replaces xor+call (7B) with a jmp to a cave spin (pause burst, then
// Sleep fallback preserving yield cadence on long waits). Predicate,
// exit, and worker call are unchanged (visual-neutral by construction).
// Sites are the xor-ecx insn RVAs; expected blobs are exactly-once in
// the pinned dump.
inline constexpr uint32_t kSpinPatchRvas[] = {0x26D13F4, 0x26D1484, 0x26D1507, 0x26D158B};
inline constexpr uint32_t kSpinTestHeadRvas[] = {0x26D13FB, 0x26D148B, 0x26D150E, 0x26D1592};
inline constexpr unsigned char kSpinExpected0[] = {0x33, 0xC9, 0xE8, 0x15, 0x60, 0xED, 0xFF};
inline constexpr unsigned char kSpinExpected1[] = {0x33, 0xC9, 0xE8, 0x85, 0x5F, 0xED, 0xFF};
inline constexpr unsigned char kSpinExpected2[] = {0x33, 0xC9, 0xE8, 0x02, 0x5F, 0xED, 0xFF};
inline constexpr unsigned char kSpinExpected3[] = {0x33, 0xC9, 0xE8, 0x7E, 0x5E, 0xED, 0xFF};
inline constexpr uint32_t kSpinSleepSlotRva = 0x6032198;
// PerfSpinYield extension (2026-12-14 perf hunt round 2, Lane E Hit 2):
// the two tail-allocator poll loops sleep 1 ms per failed vcall poll
// (mov ecx,1; call Sleep thunk). Same cave treatment: pause burst +
// vcall retest, Sleep(1) fallback preserved. Patch block is
// mov-ecx,1+call (10B); cave exits to the original post-test insn with
// rax holding the successful vcall result, exactly as vanilla flow.
inline constexpr uint32_t kSpin2PatchRvas[] = {0x2684E3A, 0x2684DCE};
inline constexpr uint32_t kSpin2ExitRvas[] = {0x2684E57, 0x2684DEB};
inline constexpr uint32_t kSpin2VcallDisps[] = {0x438, 0x440};
inline constexpr unsigned char kSpin2Expected0[] = {0xB9, 0x01, 0x00, 0x00, 0x00, 0xE8, 0xCC, 0x25, 0xF2, 0xFF};
inline constexpr unsigned char kSpin2Expected1[] = {0xB9, 0x01, 0x00, 0x00, 0x00, 0xE8, 0x38, 0x26, 0xF2, 0xFF};
inline constexpr uint32_t kTailAllocGlobalRva = 0x571B5D8;
// PerfSpinYield round-3 extension (2026-12-14, owner directive after the
// both-toggles-on stability pass): untaken GFX Sleep(1) poll loops found
// by Lane I / parent DX32-D. Same cave treatment (pause burst + predicate
// retest, Sleep(1) fallback, exit to original test head). Patch block is
// mov-ecx,1+call (10B) at each site; expected blobs exactly-once in the
// pinned dump.
// Shape A: fence-state mask polls (and rax,0xC0000000000000 cmp
// 0x40000000000000 on [rdi]; sites 3-4 are the ring-full helpers'
// neighbors 0x26DE950/0x26DE9E8).
inline constexpr uint32_t kSpin3PatchRvas[] = {0x26D737D, 0x26D7429, 0x26DE982, 0x26DEA1A};
inline constexpr uint32_t kSpin3TestHeadRvas[] = {0x26D7387, 0x26D7433, 0x26DE98C, 0x26DEA24};
inline constexpr unsigned char kSpin3Expected0[] = {0xB9, 0x01, 0x00, 0x00, 0x00, 0xE8, 0x89, 0x00, 0xED, 0xFF};
inline constexpr unsigned char kSpin3Expected1[] = {0xB9, 0x01, 0x00, 0x00, 0x00, 0xE8, 0xDD, 0xFF, 0xEC, 0xFF};
inline constexpr unsigned char kSpin3Expected2[] = {0xB9, 0x01, 0x00, 0x00, 0x00, 0xE8, 0x84, 0x8A, 0xEC, 0xFF};
inline constexpr unsigned char kSpin3Expected3[] = {0xB9, 0x01, 0x00, 0x00, 0x00, 0xE8, 0xEC, 0x89, 0xEC, 0xFF};
// Shape B: slot==-2 polls (mov reg,[base+idx*8] cmp -2 je sleep).
inline constexpr uint32_t kSpin4PatchRvas[] = {0x2689337, 0x26893C0};
inline constexpr uint32_t kSpin4TestHeadRvas[] = {0x2689341, 0x26893CA};
inline constexpr unsigned char kSpin4Expected0[] = {0xB9, 0x01, 0x00, 0x00, 0x00, 0xE8, 0xCF, 0xE0, 0xF1, 0xFF};
inline constexpr unsigned char kSpin4Expected1[] = {0xB9, 0x01, 0x00, 0x00, 0x00, 0xE8, 0x46, 0xE0, 0xF1, 0xFF};
// Shape C: counter poll (quantity [rdi+0x60] vs [rbx+0x20], jg sleep).
// Shape D: flag-call poll (call 0x25A7360(rcx=[rbx+0x28]); test al; je work).
inline constexpr uint32_t kSpin5PatchRvas[] = {0x26D78E5, 0x26B5114};
inline constexpr uint32_t kSpin5TestHeadRvas[] = {0x26D78EF, 0x26B511E};
inline constexpr unsigned char kSpin5Expected0[] = {0xB9, 0x01, 0x00, 0x00, 0x00, 0xE8, 0x21, 0xFB, 0xEC, 0xFF};
inline constexpr unsigned char kSpin5Expected1[] = {0xB9, 0x01, 0x00, 0x00, 0x00, 0xE8, 0xF2, 0x22, 0xEF, 0xFF};
inline constexpr uint32_t kSpinFlagFnRva = 0x25A7360;

// ThreadPriorityFix (2026-12-14 perf hunt, Lane C #1-#3): creation-site
// priority immediates -1 (BELOW_NORMAL) -> 0 (NORMAL). Only the arg
// preparation is patched; the engine wrapper applies the value unless
// its name-callback table overrides (sentinel -1000 keeps caller value;
// live readback in the ASI settles which path ran). Sites are fixed RVAs
// verified by expected bytes under freeze (short blobs recur in the
// image, and the wider windows stay inside their functions per the .pdata table).
inline constexpr uint32_t kPrioRenderSiteRva = 0xAA9657;
inline constexpr unsigned char kPrioRenderExpected[] = {0x83, 0xCA, 0xFF};
inline constexpr unsigned char kPrioRenderReplacement[] = {0x31, 0xD2, 0x90};
inline constexpr uint32_t kPrioPlace1Rva = 0x2B37A2D;
inline constexpr uint32_t kPrioPlace2Rva = 0x2B37A7E;
inline constexpr unsigned char kPrioPlaceExpected[] = {0x41, 0x83, 0xC9, 0xFF};
inline constexpr unsigned char kPrioPlaceReplacement[] = {0x41, 0x31, 0xC9, 0x90};
inline constexpr uint32_t kPrioFlusherRva = 0x268A332;
inline constexpr unsigned char kPrioFlusherExpected[] = {0x44, 0x8B, 0xCB};
inline constexpr unsigned char kPrioFlusherReplacement[] = {0x45, 0x33, 0xC9};

// SH2NativeGuard (2026-12-16): ScriptHookRDR2.dll (V2, build 1.9 Tester
// 2024-07-16) nativeCall helper 0x2C4B0: on native-hash lookup failure
// (0x2C290 returns 0) the error logger 0x2C550 returns normally and
// execution falls through to `call rsi` (0x2C4F9) with rsi==0 -> AV ->
// V2 SEH swallows it as a faulted fiber (mod thread silently dead).
// AB ScriptHook returns the stale result buffer on unknown hashes.
// Replacement at the lookup-fail fallthrough (0x2C4C8, reached only
// when the lookup returned 0): jmp +0x31 to the post-call epilogue
// (0x2C4FB lea rcx,[resultslot]; call 0x20F4A0), skipping the error
// log and the null call; found-path (jne -> call rsi) untouched.
// Default OFF (INI SH2NativeGuard). Patterns are RVAs in
// ScriptHookRDR2.dll, pinned to the on-disk image SHA256 BC638608...
inline constexpr unsigned char kSH2Prologue[] = {0x55, 0x56, 0x48, 0x83, 0xEC, 0x48, 0x48, 0x8D, 0x6C, 0x24, 0x40, 0xE8, 0xD0, 0xFD, 0xFF, 0xFF};
inline constexpr uint32_t kSH2FuncRva = 0x2C4B0;
inline constexpr uint32_t kSH2SiteRva = 0x2C4C8;
inline constexpr unsigned char kSH2Expected[] = {0x48, 0x8B, 0x0D, 0x81, 0x3D, 0x41, 0x00};
inline constexpr unsigned char kSH2Replacement[] = {0xEB, 0x31, 0x90, 0x90, 0x90, 0x90, 0x90};

// SH2SchedAmortize (2026-12-16): V2 scheduler bookkeeping (0x203DE0)
// dispatches IS_THREAD_ACTIVE(id,0) (native 0x46E9AE36D8FA6417) once
// per started script per tick. Alive-branch at 0x203ECA (mov rcx,r15
// + call nativeInit, 8 stolen bytes) is trampolined to a cave stub
// that dispatches iff the entry stamp predates the last
// scrThread::Reset forceBase snapshot or counter-stamp >=
// stride*256 candidates (per-entry 512-slot stamp table; a global
// round-robin counter was REFUTED by companion sim, because entries can
// starve forever); skipped candidates jmp to the vanilla
// next-entry path at 0x203EFF. Reset handler prologue (0x87A0, 5
// stolen push bytes) snapshots forceBase := counter. Default OFF
// (INI SH2SchedAmortize; stride via SH2SchedStride, pow2-clamped,
// 1 = vanilla/no-install). Patterns are RVAs in ScriptHookRDR2.dll;
// Pinned to the on-disk ScriptHookRDR2.dll image, SHA256 BC638608...
inline constexpr unsigned char kSH2SchedPrologue[] = {0x85, 0xF6, 0x74, 0x35, 0x4C, 0x89, 0xF9, 0xE8, 0x9E, 0x85, 0xE2, 0xFF};
inline constexpr uint32_t kSH2SchedMatchRva = 0x203EC6;
inline constexpr uint32_t kSH2SchedSiteRva = 0x203ECA;
inline constexpr uint32_t kSH2SchedNativeInitRva = 0x2C470;
inline constexpr uint32_t kSH2SchedSkipRva = 0x203EFF;
inline constexpr unsigned char kSH2SchedExpected[] = {0x4C, 0x89, 0xF9, 0xE8, 0x9E, 0x85, 0xE2, 0xFF};
inline constexpr unsigned char kSH2ResetPrologue[] = {0x41, 0x56, 0x56, 0x57, 0x53, 0x48, 0x83, 0xEC, 0x38, 0x4C, 0x89, 0xCE, 0x4C, 0x89, 0xC7, 0x89, 0xD3, 0x49, 0x89, 0xCE, 0x48, 0x8B, 0x05, 0xC5, 0x64, 0x43, 0x00, 0x48, 0x31, 0xE0, 0x48, 0x89, 0x44, 0x24, 0x30, 0x81, 0xFA, 0xD7, 0x33, 0xEB, 0x27};
inline constexpr uint32_t kSH2ResetSiteRva = 0x87A0;
inline constexpr unsigned char kSH2ResetExpected[] = {0x41, 0x56, 0x56, 0x57, 0x53};

}  // namespace rdop
