#include <windows.h>

#include <tlhelp32.h>

#include "log.h"
#include "patterns.h"
#include "scan.h"
#include "strutil.h"
#include "stub_renderer.h"

// Freestanding CRT bits (struct zero-init emits memset calls; no CRT linked).
extern "C" void* memset(void* dst, int v, size_t n) {
    unsigned char* d = static_cast<unsigned char*>(dst);
    for (size_t i = 0; i < n; ++i) d[i] = static_cast<unsigned char>(v);
    return dst;
}
extern "C" void* memcpy(void* dst, const void* src, size_t n) {
    unsigned char* d = static_cast<unsigned char*>(dst);
    const unsigned char* s = static_cast<const unsigned char*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}
// Freestanding FP marker: float arithmetic (NightSky scale/probe) emits
// a _fltused reference under the MSVC ABI; no CRT is linked to provide it.
extern "C" __attribute__((used)) int _fltused = 0;

extern "C" void* memmove(void* dst, const void* src, size_t n) {
    unsigned char* d = static_cast<unsigned char*>(dst);
    const unsigned char* s = static_cast<const unsigned char*>(src);
    if (d < s) {
        for (size_t i = 0; i < n; ++i) d[i] = s[i];
    } else {
        for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1];
    }
    return dst;
}

namespace {

using namespace rdop;

// Poll bounds: the exe is packed on disk and decrypted in place at process
// start; this ASI loads via dinput8.dll at t~0, possibly before decryption.
// Polling absorbs that ordering. 120 s cap keeps a never-appearing pattern
// from spinning forever (fail-closed no op afterwards).
constexpr uint32_t kPollTimeoutMs = 120000;
constexpr uint32_t kPollIntervalMs = 250;

char g_iniPathBuf[MAX_PATH] = {};
bool g_iniPathReady = false;

bool ResolveIniPath(HMODULE selfModule) {
    if (g_iniPathReady) return g_iniPathBuf[0] != 0;
    g_iniPathReady = true;
    const DWORD len = GetModuleFileNameA(selfModule, g_iniPathBuf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return false;
    char* slash = nullptr;
    for (char* p = g_iniPathBuf; *p; ++p) {
        if (*p == '\\' || *p == '/') slash = p;
    }
    if (!slash) return false;
    return CopyBounded(slash + 1, MAX_PATH - static_cast<size_t>(slash + 1 - g_iniPathBuf), "RDR2TAI.ini");
}

// Canonical [RDR2TAI] section wins; legacy [Patches] section (pre-rename
// INI files) is the fallback; compiled default last.
int ReadIniValue(HMODULE selfModule, const char* key, int defaultValue) {
    if (!ResolveIniPath(selfModule)) return defaultValue;
    const int canonical = GetPrivateProfileIntA("RDR2TAI", key, -999, g_iniPathBuf);
    if (canonical != -999) return canonical;
    return GetPrivateProfileIntA("Patches", key, defaultValue, g_iniPathBuf);
}

bool ReadIniToggle(HMODULE selfModule, const char* key, int defaultValue) {
    return ReadIniValue(selfModule, key, defaultValue) != 0;
}

// Renamed keys (mod-ini-design migration 2026-12-16): canonical behavior
// name in [RDR2TAI] wins, then the legacy mechanism name in [RDR2TAI],
// then either name in legacy [Patches], then the compiled default.
int ReadIniValueAlias(HMODULE selfModule, const char* canonical, const char* legacy,
                      int defaultValue) {
    if (!ResolveIniPath(selfModule)) return defaultValue;
    int v = GetPrivateProfileIntA("RDR2TAI", canonical, -999, g_iniPathBuf);
    if (v != -999) return v;
    v = GetPrivateProfileIntA("RDR2TAI", legacy, -999, g_iniPathBuf);
    if (v != -999) return v;
    v = GetPrivateProfileIntA("Patches", canonical, -999, g_iniPathBuf);
    if (v != -999) return v;
    return GetPrivateProfileIntA("Patches", legacy, defaultValue, g_iniPathBuf);
}

bool ReadIniToggleAlias(HMODULE selfModule, const char* canonical, const char* legacy,
                        int defaultValue) {
    return ReadIniValueAlias(selfModule, canonical, legacy, defaultValue) != 0;
}

// Bounded decimal float parser for INI values (no CRT strtod in this
// freestanding build). Grammar: [-] digits [. digits] [(e|E)[-]digits],
// at least one digit overall; trailing junk rejected. Input buffer is
// fixed-size in ReadIniFloat, so magnitudes stay inside double range.
bool ParseIniFloat(const char* s, float& out) {
    bool neg = false;
    const char* p = s;
    if (*p == '-' || *p == '+') {
        neg = (*p == '-');
        ++p;
    }
    double v = 0.0;
    bool any = false;
    while (*p >= '0' && *p <= '9') {
        v = v * 10.0 + static_cast<double>(*p - '0');
        ++p;
        any = true;
    }
    if (*p == '.') {
        ++p;
        double frac = 0.1;
        while (*p >= '0' && *p <= '9') {
            v += static_cast<double>(*p - '0') * frac;
            frac *= 0.1;
            ++p;
            any = true;
        }
    }
    if (!any) return false;
    if (*p == 'e' || *p == 'E') {
        ++p;
        bool eneg = false;
        if (*p == '-' || *p == '+') {
            eneg = (*p == '-');
            ++p;
        }
        int exp = 0;
        bool eany = false;
        while (*p >= '0' && *p <= '9') {
            if (exp < 100) exp = exp * 10 + (*p - '0');
            ++p;
            eany = true;
        }
        if (!eany) return false;
        while (exp-- > 0) v = eneg ? v / 10.0 : v * 10.0;
    }
    if (*p != 0) return false;
    out = static_cast<float>(neg ? -v : v);
    return true;
}

float ReadIniFloat(HMODULE selfModule, const char* key, float defaultValue) {
    if (!ResolveIniPath(selfModule)) return defaultValue;
    char buf[32] = {};
    const DWORD len = GetPrivateProfileStringA("RDR2TAI", key, "", buf, sizeof(buf), g_iniPathBuf);
    if (len == 0) {
        const DWORD len2 = GetPrivateProfileStringA("Patches", key, "", buf, sizeof(buf), g_iniPathBuf);
        if (len2 == 0) return defaultValue;
    }
    float parsed = defaultValue;
    return ParseIniFloat(buf, parsed) ? parsed : defaultValue;
}

bool CheckPePin(HMODULE mainModule) {
    const unsigned char* base = reinterpret_cast<const unsigned char*>(mainModule);
    const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        LogPrintf("build check: bad DOS signature, REFUSED");
        return false;
    }
    const IMAGE_NT_HEADERS64* nt =
        reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        LogPrintf("build check: bad NT signature, REFUSED");
        return false;
    }
    const uint32_t stamp = nt->FileHeader.TimeDateStamp;
    const uint32_t sizeOfImage = nt->OptionalHeader.SizeOfImage;
    LogPrintf("build check: TimeDateStamp=0x%08X (expected 0x%08X) SizeOfImage=0x%X (expected 0x%X)",
              stamp, kPeTimeDateStamp, sizeOfImage, kPeSizeOfImage);
    if (stamp != kPeTimeDateStamp || sizeOfImage != kPeSizeOfImage) {
        LogPrintf("build check: MISMATCH, REFUSED (no patches)");
        return false;
    }
    LogPrintf("build check: PASS");
    return true;
}

HMODULE PollModuleHandle(const char* moduleName, uint32_t timeoutMs, uint32_t intervalMs) {
    const uint64_t startTick = GetTickCount64();
    for (;;) {
        HMODULE mod = GetModuleHandleA(moduleName);
        if (mod) return mod;
        const uint64_t elapsed = GetTickCount64() - startTick;
        if (elapsed >= timeoutMs) return nullptr;
        const uint64_t remaining = timeoutMs - elapsed;
        Sleep(remaining < intervalMs ? static_cast<DWORD>(remaining) : intervalMs);
    }
}

bool CheckSocialClubPin(HMODULE mod) {
    const unsigned char* base = reinterpret_cast<const unsigned char*>(mod);
    const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        LogPrintf("socialclub build check: bad DOS signature, REFUSED");
        return false;
    }
    const IMAGE_NT_HEADERS64* nt =
        reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        LogPrintf("socialclub build check: bad NT signature, REFUSED");
        return false;
    }
    const uint32_t stamp = nt->FileHeader.TimeDateStamp;
    const uint32_t sizeOfImage = nt->OptionalHeader.SizeOfImage;
    LogPrintf("socialclub build check: TimeDateStamp=0x%08X (expected 0x%08X) SizeOfImage=0x%X (expected 0x%X)",
              stamp, kSocialClubTimeDateStamp, sizeOfImage, kSocialClubSizeOfImage);
    if (stamp != kSocialClubTimeDateStamp || sizeOfImage != kSocialClubSizeOfImage) {
        LogPrintf("socialclub build check: MISMATCH, REFUSED (no overlay patches)");
        return false;
    }
    LogPrintf("socialclub build check: PASS");
    return true;
}

// SuppressHelper (v13): stub renderer install + delayed spawn-function no op
// + Launcher/Helper kill. Runs only inside the game session (this ASI is
// loaded by the game itself); nothing persists outside RDR2.exe.
uint64_t g_workerStartTick = 0;

bool InstallStubRenderer() {
    const wchar_t* path =
        L"C:\\Program Files\\Rockstar Games\\Social Club\\SocialClubD3D12Renderer.dll";
    // Already-stub check first: size + first 64 bytes match -> no churn.
    {
        HANDLE rf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (rf != INVALID_HANDLE_VALUE) {
            unsigned char head[64] = {};
            DWORD rd = 0;
            const DWORD fsize = GetFileSize(rf, nullptr);
            const bool haveHead =
                ReadFile(rf, head, sizeof(head), &rd, nullptr) && rd == sizeof(head);
            CloseHandle(rf);
            if (haveHead && fsize == sizeof(kStubRendererBytes) &&
                MemEq(head, kStubRendererBytes, sizeof(head))) {
                LogPrintf("SUPPRESS_HELPER: stub renderer already in place, skipping write");
                return true;
            }
        }
    }
    HANDLE f = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        LogPrintf("SUPPRESS_HELPER: stub install skipped (CreateFile failed err=%lu; already loaded or path absent)",
                  GetLastError());
        return false;
    }
    DWORD written = 0;
    const BOOL ok = WriteFile(f, kStubRendererBytes, sizeof(kStubRendererBytes), &written, nullptr);
    if (ok && written == sizeof(kStubRendererBytes)) {
        // Truncate any original tail beyond the stub (OPEN_EXISTING keeps it).
        SetFilePointer(f, static_cast<LONG>(written), nullptr, FILE_BEGIN);
        SetEndOfFile(f);
    }
    CloseHandle(f);
    LogPrintf("SUPPRESS_HELPER: stub renderer %s (%lu bytes written)",
              (ok && written == sizeof(kStubRendererBytes)) ? "installed" : "WRITE FAILED",
              static_cast<unsigned long>(written));
    return ok && written == sizeof(kStubRendererBytes);
}

uint32_t TerminateProcessesByName(const wchar_t* exeName) {
    uint32_t killed = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    const DWORD myPid = GetCurrentProcessId();
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == myPid) continue;
            bool nameMatch = true;
            for (size_t ci = 0;; ++ci) {
                wchar_t a = pe.szExeFile[ci], b = exeName[ci];
                if (a >= L'a' && a <= L'z') a = static_cast<wchar_t>(a - L'a' + L'A');
                if (b >= L'a' && b <= L'z') b = static_cast<wchar_t>(b - L'a' + L'A');
                if (a != b) { nameMatch = false; break; }
                if (a == 0) break;
            }
            if (!nameMatch) continue;
            HANDLE proc = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID);
            if (!proc) continue;
            if (TerminateProcess(proc, 0)) ++killed;
            CloseHandle(proc);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return killed;
}

DWORD WINAPI SuppressHelperThread(LPVOID /*param*/) {
    LogPrintf("SUPPRESS_HELPER: thread entered (entitlement gate: patch after 120s uptime; watchdog armed)");
    HMODULE scModule = PollModuleHandle("socialclub.dll", 180000, 250);
    if (!scModule) {
        LogPrintf("SUPPRESS_HELPER: socialclub.dll never loaded, REFUSED");
        return 0;
    }
    bool pinOk = CheckSocialClubPin(scModule);
    if (!pinOk) {
        LogPrintf("SUPPRESS_HELPER: socialclub pin mismatch, spawn patch disabled (kill watchdog only)");
    }
    {
        const uint64_t elapsed = GetTickCount64() - g_workerStartTick;
        if (elapsed < 120000) Sleep(static_cast<DWORD>(120000 - elapsed));
    }
    // Watchdog loop. The previous one-shot design exited after a single
    // sweep: any helper spawned after that sweep (or a socialclub.dll
    // reload wiping the spawn patch) stayed alive for the rest of the
    // session, and a pattern-scan failure returned early WITHOUT ever
    // killing. Now: re-verify/re-apply the spawn patch and re-run the
    // kill sweep every 5s until the game exits; the sweep runs even when
    // patching is unavailable.
    bool patchApplied = false;
    bool patchFailLogged = false;
    uint32_t totalKilled = 0;
    uint32_t loopTick = 0;
    uint32_t quietSweeps = 0;
    for (;;) {
        ++loopTick;
        // In the patch-unavailable state, full pattern scans every 5s would
        // burn ~20% duty cycle forever; retry the scan only every 12th tick
        // (60s). Kill sweep below still runs every tick while helpers keep
        // appearing; once sweeps come back empty 4x in a row the process
        // snapshot (the only real churn here) backs off to every 12th tick
        // too. The 6-byte patch verification above stays every tick (free).
        const bool tryPatch = (loopTick % 12) == 1;
        const bool doSweep = (quietSweeps < 4) || ((loopTick % 12) == 1);
        HMODULE cur = GetModuleHandleA("socialclub.dll");
        if (cur && cur != scModule) {
            scModule = cur;
            patchApplied = false;
            pinOk = CheckSocialClubPin(scModule);
        }
        if (pinOk && cur) {
            unsigned char* entry =
                reinterpret_cast<unsigned char*>(scModule) + kSpawnExpectedRva;
            if (MemEq(entry, kSpawnPatchReplacement,
                      static_cast<uint32_t>(sizeof(kSpawnPatchReplacement)))) {
                if (!patchApplied) {
                    patchApplied = true;
                    LogPrintf("SUPPRESS_HELPER: spawn fn no op verified at RVA 0x%X",
                              kSpawnExpectedRva);
                }
            } else if (tryPatch) {
                patchApplied = false;
                const ScanResult scan = PollPattern(
                    scModule, kSpawnPrologue,
                    static_cast<uint32_t>(sizeof(kSpawnPrologue)), 1000, 250);
                if (scan.count != 1) {
                    if (!patchFailLogged) {
                        LogPrintf("SUPPRESS_HELPER: spawn pattern count=%u (patch unavailable, kill watchdog continues)",
                                  scan.count);
                        patchFailLogged = true;
                    }
                } else if (scan.firstRva != kSpawnExpectedRva) {
                    if (!patchFailLogged) {
                        LogPrintf("SUPPRESS_HELPER: spawn RVA 0x%X != pinned 0x%X (patch unavailable, kill watchdog continues)",
                                  scan.firstRva, kSpawnExpectedRva);
                        patchFailLogged = true;
                    }
                } else {
                    unsigned char* target = reinterpret_cast<unsigned char*>(scModule) +
                        scan.firstRva + kSpawnPatchOffset;
                    if (ApplyBytePatch(target, kSpawnPatchExpected, kSpawnPatchReplacement,
                                       static_cast<uint32_t>(sizeof(kSpawnPatchExpected)))) {
                        patchApplied = true;
                        patchFailLogged = false;
                        LogPrintf("SUPPRESS_HELPER: spawn fn no op applied at RVA 0x%X",
                                  scan.firstRva);
                    } else if (!patchFailLogged) {
                        LogPrintf("SUPPRESS_HELPER: spawn patch REFUSED (kill watchdog continues)");
                        patchFailLogged = true;
                    }
                }
            }
        }
        if (doSweep) {
            const uint32_t killedLauncher = TerminateProcessesByName(L"Launcher.exe");
            const uint32_t killedHelper = TerminateProcessesByName(L"SocialClubHelper.exe");
            if (killedLauncher || killedHelper) {
                totalKilled += killedLauncher + killedHelper;
                quietSweeps = 0;
                LogPrintf("SUPPRESS_HELPER: killed Launcher.exe x%u, SocialClubHelper.exe x%u (total %u)",
                          killedLauncher, killedHelper, totalKilled);
            } else {
                ++quietSweeps;
            }
        }
        Sleep(5000);
    }
}

// ---- Bugfix trampolines (2026-12-14 tranche) ----
// Mid-function checks that do not fit same-length byte patches use a
// small RWX cave allocated near the game image (rel32 reachability is
// verified, else fail-closed). Stubs are hand-emitted bytes ending in a
// jmp back to the first unpatched instruction; the game site is patched
// with jmp rel32 + NOP padding via ApplyBytePatch (expected-bytes
// verified). Stub encodings were verified offline against the pinned
// dump (patched function disassembly simulation).
// the static half of that verification.
unsigned char* g_cave = nullptr;
size_t g_caveUsed = 0;
constexpr size_t kCaveSize = 0x10000;

// Single lock serialising every freeze -> patch -> resume sequence and the
// cave allocator above. Two installer threads otherwise clobber the one shared
// FrozenThreads array -- the loser's suspended game threads are never resumed
// (permanent hang) -- and can be handed the same cave block twice. Scope: the
// guarded installers (InstallTrampoline, InstallAbsoluteJump,
// InstallThreadPriorities, the SafeTextParsing block, InitCave, CaveAlloc).
// The plain byte-patch writers (S1/Telemetry/CrashUpload in the main pass, the
// SH2 guard thread, the SuppressHelper spawn patch) do NOT take it: they write
// disjoint memory from a single thread and never freeze.
// CRITICAL_SECTION is re-entrant, so nested installs (CaveAlloc inside
// InstallTrampoline) stay safe. Initialised in WorkerMain before any
// installer thread is created; EnsureInstallLock keeps detached threads
// correct if that ordering ever changes.
CRITICAL_SECTION g_installLock;
volatile LONG g_installLockReady = 0;

void EnsureInstallLock() {
    const LONG state = InterlockedCompareExchange(&g_installLockReady, 1, 0);
    if (state == 0) {
        InitializeCriticalSection(&g_installLock);
        InterlockedExchange(&g_installLockReady, 2);
        return;
    }
    // Another thread is initialising (1) or done (2): wait for done.
    while (InterlockedCompareExchange(&g_installLockReady, 2, 2) != 2) Sleep(0);
}

struct InstallLockGuard {
    InstallLockGuard() {
        EnsureInstallLock();
        EnterCriticalSection(&g_installLock);
    }
    ~InstallLockGuard() { LeaveCriticalSection(&g_installLock); }
    InstallLockGuard(const InstallLockGuard&) = delete;
    InstallLockGuard& operator=(const InstallLockGuard&) = delete;
};

bool Rel32Ok(uintptr_t fromAfterVa, uintptr_t toVa) {
    const int64_t rel = static_cast<int64_t>(toVa) - static_cast<int64_t>(fromAfterVa);
    return rel >= -2147483647LL - 1 && rel <= 2147483647LL;
}

void PutRel32(unsigned char* dst, uintptr_t fromAfterVa, uintptr_t toVa) {
    const int32_t rel = static_cast<int32_t>(static_cast<int64_t>(toVa) - static_cast<int64_t>(fromAfterVa));
    memcpy(dst, &rel, 4);
}

// Backpatch a rel32 field whose target (a stub-local label) was not yet
// known at emit time: relField points at the 4-byte disp32; the disp is
// relative to the end of the jump instruction (field + 4).
void BackPatchRel32(unsigned char* relField, uintptr_t toVa) {
    PutRel32(relField, reinterpret_cast<uintptr_t>(relField) + 4, toVa);
}

bool InitCave(unsigned char* gameBase) {
    InstallLockGuard installLock;
    if (g_cave) return true;
    const uintptr_t base = reinterpret_cast<uintptr_t>(gameBase);
    for (uint32_t attempt = 0; attempt < 128; ++attempt) {
        const uintptr_t hint = attempt < 64
            ? base + 0x7400000 + static_cast<uintptr_t>(attempt) * 0x100000
            : base - 0x100000 - static_cast<uintptr_t>(attempt - 64) * 0x100000;
        void* p = VirtualAlloc(reinterpret_cast<LPVOID>(hint), kCaveSize,
                               MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!p) continue;
        if (Rel32Ok(reinterpret_cast<uintptr_t>(p), base) && Rel32Ok(base, reinterpret_cast<uintptr_t>(p))) {
            g_cave = static_cast<unsigned char*>(p);
            g_caveUsed = 0;
            return true;
        }
        VirtualFree(p, 0, MEM_RELEASE);
    }
    void* p = VirtualAlloc(nullptr, kCaveSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (p && Rel32Ok(reinterpret_cast<uintptr_t>(p), base) && Rel32Ok(base, reinterpret_cast<uintptr_t>(p))) {
        g_cave = static_cast<unsigned char*>(p);
        g_caveUsed = 0;
        return true;
    }
    if (p) VirtualFree(p, 0, MEM_RELEASE);
    LogPrintf("BUGFIX: trampoline cave allocation failed / out of rel32 reach, REFUSED (no trampolines)");
    return false;
}

unsigned char* CaveAlloc(size_t len) {
    InstallLockGuard installLock;
    if (!g_cave) return nullptr;
    g_caveUsed = (g_caveUsed + 15) & ~static_cast<size_t>(15);
    if (g_caveUsed + len > kCaveSize) return nullptr;
    unsigned char* p = g_cave + g_caveUsed;
    g_caveUsed += len;
    return p;
}

struct StubEmit {
    unsigned char* p;
    void Bytes(const unsigned char* b, size_t n) { memcpy(p, b, n); p += n; }
    void Je32(uintptr_t targetVa) { p[0] = 0x0F; p[1] = 0x84; PutRel32(p + 2, reinterpret_cast<uintptr_t>(p) + 6, targetVa); p += 6; }
    void Jb32(uintptr_t targetVa) { p[0] = 0x0F; p[1] = 0x82; PutRel32(p + 2, reinterpret_cast<uintptr_t>(p) + 6, targetVa); p += 6; }
    void Jg32(uintptr_t targetVa) { p[0] = 0x0F; p[1] = 0x8F; PutRel32(p + 2, reinterpret_cast<uintptr_t>(p) + 6, targetVa); p += 6; }
    void Jmp32(uintptr_t targetVa) { p[0] = 0xE9; PutRel32(p + 1, reinterpret_cast<uintptr_t>(p) + 5, targetVa); p += 5; }
    // Forward jumps to stub-local labels: emit with a zero disp, return the
    // disp32 field pointer for BackPatchRel32 once the label address is known.
    unsigned char* Je32Fwd() { unsigned char* f = p + 2; p[0] = 0x0F; p[1] = 0x84; PutRel32(f, reinterpret_cast<uintptr_t>(p) + 6, 0); p += 6; return f; }
    unsigned char* Jae32Fwd() { unsigned char* f = p + 2; p[0] = 0x0F; p[1] = 0x83; PutRel32(f, reinterpret_cast<uintptr_t>(p) + 6, 0); p += 6; return f; }
    unsigned char* Jb32Fwd() { unsigned char* f = p + 2; p[0] = 0x0F; p[1] = 0x82; PutRel32(f, reinterpret_cast<uintptr_t>(p) + 6, 0); p += 6; return f; }
    unsigned char* Jbe32Fwd() { unsigned char* f = p + 2; p[0] = 0x0F; p[1] = 0x86; PutRel32(f, reinterpret_cast<uintptr_t>(p) + 6, 0); p += 6; return f; }
    unsigned char* Jne32Fwd() { unsigned char* f = p + 2; p[0] = 0x0F; p[1] = 0x85; PutRel32(f, reinterpret_cast<uintptr_t>(p) + 6, 0); p += 6; return f; }
    unsigned char* Jle32Fwd() { unsigned char* f = p + 2; p[0] = 0x0F; p[1] = 0x8E; PutRel32(f, reinterpret_cast<uintptr_t>(p) + 6, 0); p += 6; return f; }
    unsigned char* Jmp32Fwd() { unsigned char* f = p + 1; p[0] = 0xE9; PutRel32(f, reinterpret_cast<uintptr_t>(p) + 5, 0); p += 5; return f; }
};

// Freeze every other thread of this process for the duration of a
// multi-byte patch write, so no game thread can execute through a
// half-written jmp. Paired suspend/resume (one level each); if the
// snapshot fails, callers fail closed instead of patching unfrozen.
struct FrozenThreads {
    HANDLE threads[1024];
    DWORD count = 0;
};

void ResumeAllThreads(FrozenThreads& frozen);

FrozenThreads g_frozenThreads;  // namespace-scope BSS: no magic statics, no stack probe

// Threads exit during early load while we enumerate them; a thread that
// vanishes between snapshot and OpenThread must not fail the whole
// freeze. Retry the snapshot up to 6 times (resuming between attempts);
// only a persistent failure fails closed. Observed 2026-12-14: first
// version failed exactly one install this way (BUG_LOADER_ALLOC).
// 2026-12-15: PERF_SPIN_COUNT exhausted 3 under load churn (pid3408);
// raised to 6 attempts with Sleep(2) backoff, fail-closed kept.
bool FreezeAllThreads(FrozenThreads& frozen) {
    frozen.count = 0;
    for (uint32_t attempt = 0; attempt < 6; ++attempt) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) continue;
        const DWORD pid = GetCurrentProcessId();
        const DWORD selfTid = GetCurrentThreadId();
        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        bool dirty = false;
        DWORD openFailures = 0, suspendFailures = 0, overflow = 0;
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32OwnerProcessID != pid || te.th32ThreadID == selfTid) continue;
                HANDLE h = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                if (!h) { ++openFailures; dirty = true; continue; }
                if (SuspendThread(h) == static_cast<DWORD>(-1)) {
                    ++suspendFailures; dirty = true; CloseHandle(h); continue;
                }
                if (frozen.count >= 1024) {
                    ++overflow; dirty = true; ResumeThread(h); CloseHandle(h); continue;
                }
                frozen.threads[frozen.count++] = h;
            } while (Thread32Next(snap, &te));
        } else {
            dirty = true;
        }
        CloseHandle(snap);
        if (!dirty) return true;
        const DWORD suspended = frozen.count;
        // Resume BEFORE logging: the installer logs under the log lock, and a
        // line that blocks on a lock held by a thread we just suspended would
        // deadlock the freezer.
        ResumeAllThreads(frozen);
        LogPrintf("freeze: attempt %u dirty (openFail=%lu suspendFail=%lu overflow=%lu suspended=%lu), retrying",
                  attempt + 1, openFailures, suspendFailures, overflow, suspended);
        Sleep(2);
    }
    LogPrintf("freeze: exhausted retries, REFUSED");
    return false;
}

void ResumeAllThreads(FrozenThreads& frozen) {
    for (DWORD i = 0; i < frozen.count; ++i) {
        ResumeThread(frozen.threads[i]);
        CloseHandle(frozen.threads[i]);
    }
    frozen.count = 0;
}

bool InstallTrampoline(const char* name, unsigned char* base, uint32_t siteRva, uint32_t patchLen,
                       const unsigned char* expected, unsigned char* stub, uint32_t stubLen) {
    InstallLockGuard installLock;
    unsigned char* target = base + siteRva;
    if (patchLen < 5 || patchLen > 16) {
        LogPrintf("%s: bad patchLen %u, REFUSED", name, patchLen);
        return false;
    }
    if (!Rel32Ok(reinterpret_cast<uintptr_t>(target) + 5, reinterpret_cast<uintptr_t>(stub))) {
        LogPrintf("%s: stub out of rel32 reach from site, REFUSED (no write)", name);
        return false;
    }
    unsigned char patch[16];
    patch[0] = 0xE9;
    PutRel32(patch + 1, reinterpret_cast<uintptr_t>(target) + 5, reinterpret_cast<uintptr_t>(stub));
    for (uint32_t i = 5; i < patchLen; ++i) patch[i] = 0x90;
    FlushInstructionCache(GetCurrentProcess(), stub, stubLen);
    FrozenThreads& frozen = g_frozenThreads;
    if (!FreezeAllThreads(frozen)) {
        LogPrintf("%s: thread freeze failed, REFUSED (no write)", name);
        return false;
    }
    const bool ok = ApplyBytePatch(target, expected, patch, patchLen);
    ResumeAllThreads(frozen);
    LogPrintf("%s: trampoline %s at RVA 0x%X (stub %u bytes)", name, ok ? "installed" : "REFUSED",
              siteRva, stubLen);
    return ok;
}

bool PollFuncOnce(HMODULE mainModule, const char* name, const unsigned char* prologue,
                  uint32_t len, uint32_t expectedRva) {
    const ScanResult scan = PollPattern(mainModule, prologue, len, kPollTimeoutMs, kPollIntervalMs);
    if (scan.count != 1 || scan.firstRva != expectedRva) {
        LogPrintf("%s: pattern count=%u rva=0x%X (expected 0x%X), REFUSED", name, scan.count,
                  scan.firstRva, expectedRva);
        return false;
    }
    LogPrintf("%s: pattern matched exactly once at RVA 0x%X", name, scan.firstRva);
    return true;
}

// Loader T1: after first ReadFile, fail the load on BOOL=0 (vanilla
// proceeds with a stale record). Relocates mov rax,[rsi+18] + mov rcx,-1.
bool InstallLoaderRead1(unsigned char* base) {
    unsigned char* stub = CaveAlloc(64);
    if (!stub) return false;
    StubEmit e{stub};
    static const unsigned char kTestEax[] = {0x85, 0xC0};
    static const unsigned char kMovRax[] = {0x48, 0x8B, 0x46, 0x18};
    static const unsigned char kMovRcx[] = {0x48, 0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF};
    e.Bytes(kTestEax, sizeof(kTestEax));
    e.Je32(reinterpret_cast<uintptr_t>(base + kLoaderFailRva));
    e.Bytes(kMovRax, sizeof(kMovRax));
    e.Bytes(kMovRcx, sizeof(kMovRcx));
    e.Jmp32(reinterpret_cast<uintptr_t>(base + kLoaderRead1SiteRva + 11));
    return InstallTrampoline("BUG_LOADER_READ1", base, kLoaderRead1SiteRva, 11,
                             kLoaderRead1Expected, stub, static_cast<uint32_t>(e.p - stub));
}

// Loader T2: payload alloc result must be non-null before the terminator
// store. Relocates mov rbx,rax + mov r8d,[r15+rcx+5C].
bool InstallLoaderAlloc(unsigned char* base) {
    unsigned char* stub = CaveAlloc(64);
    if (!stub) return false;
    StubEmit e{stub};
    static const unsigned char kTestRax[] = {0x48, 0x85, 0xC0};
    static const unsigned char kMovRbx[] = {0x48, 0x8B, 0xD8};
    static const unsigned char kMovR8d[] = {0x45, 0x8B, 0x44, 0x0F, 0x5C};
    e.Bytes(kTestRax, sizeof(kTestRax));
    e.Je32(reinterpret_cast<uintptr_t>(base + kLoaderFailRva));
    e.Bytes(kMovRbx, sizeof(kMovRbx));
    e.Bytes(kMovR8d, sizeof(kMovR8d));
    e.Jmp32(reinterpret_cast<uintptr_t>(base + kLoaderAllocSiteRva + 8));
    return InstallTrampoline("BUG_LOADER_ALLOC", base, kLoaderAllocSiteRva, 8,
                             kLoaderAllocExpected, stub, static_cast<uint32_t>(e.p - stub));
}

// Loader T3: second ReadFile must succeed AND deliver 2*count bytes
// (short reads at EOF return BOOL=1 with fewer bytes in vanilla).
// Relocates mov rcx,[rsi+18] + add r12,0x60 + mov edx,[r15+rcx+5C].
bool InstallLoaderRead2(unsigned char* base) {
    unsigned char* stub = CaveAlloc(64);
    if (!stub) return false;
    StubEmit e{stub};
    static const unsigned char kTestEax[] = {0x85, 0xC0};
    static const unsigned char kMovRcx[] = {0x48, 0x8B, 0x4E, 0x18};
    static const unsigned char kAddR12[] = {0x49, 0x83, 0xC4, 0x60};
    static const unsigned char kMovEdx[] = {0x41, 0x8B, 0x54, 0x0F, 0x5C};
    static const unsigned char kLeaEax[] = {0x8D, 0x04, 0x12};
    static const unsigned char kCmpBytes[] = {0x39, 0x84, 0x24, 0x80, 0x04, 0x00, 0x00};
    e.Bytes(kTestEax, sizeof(kTestEax));
    e.Je32(reinterpret_cast<uintptr_t>(base + kLoaderFailRva));
    e.Bytes(kMovRcx, sizeof(kMovRcx));
    e.Bytes(kAddR12, sizeof(kAddR12));
    e.Bytes(kMovEdx, sizeof(kMovEdx));
    e.Bytes(kLeaEax, sizeof(kLeaEax));
    e.Bytes(kCmpBytes, sizeof(kCmpBytes));
    e.Jb32(reinterpret_cast<uintptr_t>(base + kLoaderFailRva));
    e.Jmp32(reinterpret_cast<uintptr_t>(base + kLoaderRead2SiteRva + 13));
    return InstallTrampoline("BUG_LOADER_READ2", base, kLoaderRead2SiteRva, 13,
                             kLoaderRead2Expected, stub, static_cast<uint32_t>(e.p - stub));
}

uint32_t InstallLoaderChecks(unsigned char* base) {
    if (!InitCave(base)) return 0;
    uint32_t n = 0;
    if (InstallLoaderRead1(base)) ++n;
    if (InstallLoaderAlloc(base)) ++n;
    if (InstallLoaderRead2(base)) ++n;
    return n;
}

// Append guards: refuse (vanilla return-0 label) any append that would
// push the length counter past the 0x400-byte buffer implied by the
// [obj+0x80] -> [obj+0x480] layout. T4 = whole-append path, T5 =
// single-char path, T6 = mismatch whole-append path.
bool InstallAppendGuard(unsigned char* base, const char* name, uint32_t siteRva,
                        const unsigned char* expected, const unsigned char* movsxdBytes,
                        const unsigned char* leaBytes, const unsigned char* movStoreBytes) {
    unsigned char* stub = CaveAlloc(64);
    if (!stub) return false;
    StubEmit e{stub};
    static const unsigned char kCmp400[] = {0x3D, 0x00, 0x04, 0x00, 0x00};
    e.Bytes(movsxdBytes, 7);
    e.Bytes(leaBytes, 3);
    e.Bytes(kCmp400, sizeof(kCmp400));
    e.Jg32(reinterpret_cast<uintptr_t>(base + kAppendFailRva));
    e.Bytes(movStoreBytes, 6);
    e.Jmp32(reinterpret_cast<uintptr_t>(base + siteRva + 10));
    return InstallTrampoline(name, base, siteRva, 10, expected, stub,
                             static_cast<uint32_t>(e.p - stub));
}

uint32_t InstallAppendGuards(unsigned char* base) {
    if (!InitCave(base)) return 0;
    static const unsigned char kMovsxdRc[] = {0x48, 0x63, 0x8F, 0x80, 0x04, 0x00, 0x00};
    static const unsigned char kMovsxdRd[] = {0x48, 0x63, 0x97, 0x80, 0x04, 0x00, 0x00};
    static const unsigned char kLeaA[] = {0x8D, 0x04, 0x19};
    static const unsigned char kLeaB1[] = {0x8D, 0x41, 0x01};
    static const unsigned char kLeaB2[] = {0x8D, 0x04, 0x1A};
    static const unsigned char kMovStore[] = {0x89, 0x87, 0x80, 0x04, 0x00, 0x00};
    uint32_t n = 0;
    if (InstallAppendGuard(base, "BUG_APPEND_A", kAppendASiteRva, kAppendAExpected, kMovsxdRc, kLeaA, kMovStore)) ++n;
    if (InstallAppendGuard(base, "BUG_APPEND_B1", kAppendB1SiteRva, kAppendB1Expected, kMovsxdRc, kLeaB1, kMovStore)) ++n;
    if (InstallAppendGuard(base, "BUG_APPEND_B2", kAppendB2SiteRva, kAppendB2Expected, kMovsxdRd, kLeaB2, kMovStore)) ++n;
    return n;
}

// ---- SH2NativeGuard (2026-12-16): V2 unknown native null call ----
DWORD WINAPI SH2NativeGuardThread(LPVOID /*param*/) {
    HMODULE sh2 = nullptr;
    for (int i = 0; i < 480 && !sh2; ++i) {
        sh2 = GetModuleHandleW(L"ScriptHookRDR2.dll");
        if (!sh2) Sleep(250);
    }
    if (!sh2) {
        LogPrintf("SH2GUARD: ScriptHookRDR2.dll not loaded within poll, inert");
        return 0;
    }
    if (!PollFuncOnce(sh2, "SH2GUARD", kSH2Prologue,
                      static_cast<uint32_t>(sizeof(kSH2Prologue)), kSH2FuncRva)) {
        return 0;
    }
    unsigned char* base = reinterpret_cast<unsigned char*>(sh2);
    if (ApplyBytePatch(base + kSH2SiteRva, kSH2Expected, kSH2Replacement,
                       static_cast<uint32_t>(sizeof(kSH2Expected)))) {
        LogPrintf("SH2GUARD: unknown native null call neutralized at RVA 0x%X (jmp to after call epilogue)",
                  kSH2SiteRva);
    } else {
        LogPrintf("SH2GUARD: patch REFUSED");
    }
    return 0;
}

// ---- SH2SchedAmortize (2026-12-16): per-entry stamp IS_THREAD_ACTIVE ----
// V2 bookkeeping tick dispatches IS_THREAD_ACTIVE(id,0) per started
// script per tick; the result-0 recreate branch IS also the
// save-reload restart path, so the check is amortized, never
// removed. Cave stub keeps a per-entry last-dispatched candidate
// stamp (512-entry table in the cave block; index from the tick
// vector cursor): dispatch iff stamp < forceBase (Reset snapshot)
// or counter-stamp >= stride*256 candidates, else jmp-skip to the
// vanilla next-entry path (0x203EFF). A global round-robin counter
// was REFUTED by companion sim (entries sharing a factor with the
// stride starve forever); stamps cannot starve (counter grows
// unboundedly past any fixed stamp). Stub touches r9/r10/r11 only
// (rax=entry, r15=hash, rdi=cursor are live). Byte layout mirrors
// a byte level simulator (including the trap cases C=128 and C=130).
int g_sh2SchedStride = 16;  // set from INI before spawn (pow2, 1..64)
unsigned char* g_sh2Cave = nullptr;

unsigned char* InitSH2Cave(unsigned char* v2Base) {
    if (g_sh2Cave) return g_sh2Cave;
    const uintptr_t base = reinterpret_cast<uintptr_t>(v2Base);
    for (uint32_t attempt = 0; attempt < 128; ++attempt) {
        const uintptr_t hint = attempt < 64
            ? base + 0x7400000 + static_cast<uintptr_t>(attempt) * 0x100000
            : base - 0x100000 - static_cast<uintptr_t>(attempt - 64) * 0x100000;
        void* p = VirtualAlloc(reinterpret_cast<LPVOID>(hint), 0x1000,
                               MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!p) continue;
        if (Rel32Ok(reinterpret_cast<uintptr_t>(p), base) && Rel32Ok(base, reinterpret_cast<uintptr_t>(p))) {
            g_sh2Cave = static_cast<unsigned char*>(p);
            return g_sh2Cave;
        }
        VirtualFree(p, 0, MEM_RELEASE);
    }
    LogPrintf("SH2SCHED: cave allocation near ScriptHookRDR2 failed, REFUSED");
    return nullptr;
}

struct SH2SchedLayout {
    unsigned char* aliveStub;     // block+0x00
    unsigned char* resetStub;     // block+0xC0
    unsigned char* counter;       // block+0xF0 (candidate clock)
    unsigned char* forceBase;     // block+0xF4 (Reset snapshot)
    unsigned char* dispCount;     // block+0xF8 (logging test)
    unsigned char* resetCount;    // block+0xFC (logging test)
    unsigned char* stamps;        // block+0x100 (512 dwords)
};

uint32_t EmitSH2AliveStub(StubEmit& e, const SH2SchedLayout& lay, unsigned char* base) {
    unsigned char* const stubStart = e.p;
    const uint32_t threshold = static_cast<uint32_t>(g_sh2SchedStride) * 256u;
    // add dword [counter], 1   (83 05 disp32 01)
    {
        static const unsigned char kOp[] = {0x83, 0x05};
        e.Bytes(kOp, sizeof(kOp));
        PutRel32(e.p, reinterpret_cast<uintptr_t>(e.p) + 5, reinterpret_cast<uintptr_t>(lay.counter));
        e.p += 4;
        *e.p++ = 0x01;
    }
    // mov r10, [rbp-0x40]      (list ptr saved by tick at entry)
    {
        static const unsigned char kOp[] = {0x4C, 0x8B, 0x55, 0xC0};
        e.Bytes(kOp, sizeof(kOp));
    }
    // mov r10, [r10+0x50]      (entries vector begin)
    {
        static const unsigned char kOp[] = {0x4D, 0x8B, 0x52, 0x50};
        e.Bytes(kOp, sizeof(kOp));
    }
    // mov r11, rdi; sub r11, r10; shr r11, 3   (entry index)
    {
        static const unsigned char kSeq[] = {0x49, 0x89, 0xFB, 0x4D, 0x2B, 0xDA, 0x49, 0xC1, 0xEB, 0x03};
        e.Bytes(kSeq, sizeof(kSeq));
    }
    // cmp r11d, 512            (41 81 FB imm32)
    {
        static const unsigned char kOp[] = {0x41, 0x81, 0xFB};
        e.Bytes(kOp, sizeof(kOp));
        const uint32_t kCap = 512;
        memcpy(e.p, &kCap, 4);
        e.p += 4;
    }
    unsigned char* jaeDisp = nullptr;
    {
        *e.p++ = 0x73;  // jae dispatch (overflow entries: always check)
        jaeDisp = e.p;
        *e.p++ = 0x00;
    }
    // lea r10, [stamps]        (4C 8D 15 disp32)
    {
        static const unsigned char kOp[] = {0x4C, 0x8D, 0x15};
        e.Bytes(kOp, sizeof(kOp));
        PutRel32(e.p, reinterpret_cast<uintptr_t>(e.p) + 4, reinterpret_cast<uintptr_t>(lay.stamps));
        e.p += 4;
    }
    // mov r9d, [r10+r11*4]     (stamp)
    {
        static const unsigned char kOp[] = {0x47, 0x8B, 0x0C, 0x9A};
        e.Bytes(kOp, sizeof(kOp));
    }
    // cmp r9d, [forceBase]     (44 3B 0D disp32)
    {
        static const unsigned char kOp[] = {0x44, 0x3B, 0x0D};
        e.Bytes(kOp, sizeof(kOp));
        PutRel32(e.p, reinterpret_cast<uintptr_t>(e.p) + 4, reinterpret_cast<uintptr_t>(lay.forceBase));
        e.p += 4;
    }
    unsigned char* jbForceDisp = nullptr;
    {
        *e.p++ = 0x72;  // jb dispatch (stamp predates last Reset)
        jbForceDisp = e.p;
        *e.p++ = 0x00;
    }
    // mov r10d, [counter]      (44 8B 15 disp32)
    {
        static const unsigned char kOp[] = {0x44, 0x8B, 0x15};
        e.Bytes(kOp, sizeof(kOp));
        PutRel32(e.p, reinterpret_cast<uintptr_t>(e.p) + 4, reinterpret_cast<uintptr_t>(lay.counter));
        e.p += 4;
    }
    // sub r10d, r9d            (45 2B D1)
    {
        static const unsigned char kOp[] = {0x45, 0x2B, 0xD1};
        e.Bytes(kOp, sizeof(kOp));
    }
    // cmp r10d, threshold      (41 81 FA imm32)
    {
        static const unsigned char kOp[] = {0x41, 0x81, 0xFA};
        e.Bytes(kOp, sizeof(kOp));
        memcpy(e.p, &threshold, 4);
        e.p += 4;
    }
    // jae dispatch             (73 05: counter-stamp >= threshold;
    // fallthrough lands on the jmp-skip below. B2: jb here made
    // BOTH outcomes skip, so periodic recheck could never fire.)
    {
        static const unsigned char kOp[] = {0x73, 0x05};
        e.Bytes(kOp, sizeof(kOp));
    }
    e.Jmp32(reinterpret_cast<uintptr_t>(base + kSH2SchedSkipRva));
    const uintptr_t dispatchVa = reinterpret_cast<uintptr_t>(e.p);
    *jbForceDisp = static_cast<unsigned char>(dispatchVa - (reinterpret_cast<uintptr_t>(jbForceDisp) + 1));
    // jae (idx>=512) targets the no-store block below (mov rcx,r15):
    // writing stamps[idx] there would leave the cave page (B1).
    // dispatch: stamp := counter
    {
        static const unsigned char kOp[] = {0x44, 0x8B, 0x0D};
        e.Bytes(kOp, sizeof(kOp));
        PutRel32(e.p, reinterpret_cast<uintptr_t>(e.p) + 4, reinterpret_cast<uintptr_t>(lay.counter));
        e.p += 4;
    }
    {
        static const unsigned char kOp[] = {0x4C, 0x8D, 0x15};
        e.Bytes(kOp, sizeof(kOp));
        PutRel32(e.p, reinterpret_cast<uintptr_t>(e.p) + 4, reinterpret_cast<uintptr_t>(lay.stamps));
        e.p += 4;
    }
    {
        static const unsigned char kOp[] = {0x47, 0x89, 0x0C, 0x9A};
        e.Bytes(kOp, sizeof(kOp));
    }
    const uintptr_t noStoreVa = reinterpret_cast<uintptr_t>(e.p);
    *jaeDisp = static_cast<unsigned char>(noStoreVa - (reinterpret_cast<uintptr_t>(jaeDisp) + 1));
    // add dword [dispCount], 1 (logging test; all dispatch paths converge here)
    {
        static const unsigned char kOp[] = {0x83, 0x05};
        e.Bytes(kOp, sizeof(kOp));
        PutRel32(e.p, reinterpret_cast<uintptr_t>(e.p) + 5, reinterpret_cast<uintptr_t>(lay.dispCount));
        e.p += 4;
        *e.p++ = 0x01;
    }
    // mov rcx, r15 (replay) + call nativeInit (relocated) + jmp back
    {
        static const unsigned char kMov[] = {0x4C, 0x89, 0xF9};
        e.Bytes(kMov, sizeof(kMov));
    }
    *e.p++ = 0xE8;
    PutRel32(e.p, reinterpret_cast<uintptr_t>(e.p) + 4,
             reinterpret_cast<uintptr_t>(base + kSH2SchedNativeInitRva));
    e.p += 4;
    e.Jmp32(reinterpret_cast<uintptr_t>(base + kSH2SchedSiteRva + 8));
    return static_cast<uint32_t>(e.p - stubStart);
}

uint32_t EmitSH2ResetStub(StubEmit& e, const SH2SchedLayout& lay, unsigned char* base) {
    unsigned char* const stubStart = e.p;
    // add dword [resetCount], 1 (logging test)
    {
        static const unsigned char kOp[] = {0x83, 0x05};
        e.Bytes(kOp, sizeof(kOp));
        PutRel32(e.p, reinterpret_cast<uintptr_t>(e.p) + 5, reinterpret_cast<uintptr_t>(lay.resetCount));
        e.p += 4;
        *e.p++ = 0x01;
    }
    // mov r10d, [counter]      (44 8B 15 disp32)
    {
        static const unsigned char kOp[] = {0x44, 0x8B, 0x15};
        e.Bytes(kOp, sizeof(kOp));
        PutRel32(e.p, reinterpret_cast<uintptr_t>(e.p) + 4, reinterpret_cast<uintptr_t>(lay.counter));
        e.p += 4;
    }
    // mov [forceBase], r10d    (44 89 15 disp32)
    {
        static const unsigned char kOp[] = {0x44, 0x89, 0x15};
        e.Bytes(kOp, sizeof(kOp));
        PutRel32(e.p, reinterpret_cast<uintptr_t>(e.p) + 4, reinterpret_cast<uintptr_t>(lay.forceBase));
        e.p += 4;
    }
    static const unsigned char kPushes[] = {0x41, 0x56, 0x56, 0x57, 0x53};
    e.Bytes(kPushes, sizeof(kPushes));
    e.Jmp32(reinterpret_cast<uintptr_t>(base + kSH2ResetSiteRva + 5));
    return static_cast<uint32_t>(e.p - stubStart);
}

bool InstallSH2Sched(unsigned char* base) {
    const int stride = g_sh2SchedStride;
    if (stride <= 1) {
        LogPrintf("SH2SCHED: stride 1 (vanilla), no install");
        return false;
    }
    unsigned char* block = InitSH2Cave(base);
    if (!block) return false;
    // PutRel32 truncates silently beyond +-2GiB (D9 lesson): verify every
    // emitted jump target is in rel32 reach before writing anything.
    {
        const uintptr_t b = reinterpret_cast<uintptr_t>(block);
        const uintptr_t bb = reinterpret_cast<uintptr_t>(block + 0xC0);
        const uintptr_t baseVa = reinterpret_cast<uintptr_t>(base);
        const bool reach =
            Rel32Ok(baseVa + kSH2SchedSiteRva + 5, b) &&
            Rel32Ok(b, baseVa + kSH2SchedSkipRva) &&
            Rel32Ok(b, baseVa + kSH2SchedNativeInitRva) &&
            Rel32Ok(b, baseVa + kSH2SchedSiteRva + 8) &&
            Rel32Ok(baseVa + kSH2ResetSiteRva + 5, bb) &&
            Rel32Ok(bb, baseVa + kSH2ResetSiteRva + 5);
        if (!reach) {
            LogPrintf("SH2SCHED: cave out of rel32 reach of a jump target, REFUSED (no writes)");
            return false;
        }
    }
    SH2SchedLayout lay{block, block + 0xC0, block + 0xF0, block + 0xF4, block + 0xF8, block + 0xFC, block + 0x100};
    StubEmit ea{lay.aliveStub};
    const uint32_t lenA = EmitSH2AliveStub(ea, lay, base);
    StubEmit eb{lay.resetStub};
    const uint32_t lenB = EmitSH2ResetStub(eb, lay, base);
    if (lenA > 0xC0 || lenB > 0x30) {
        LogPrintf("SH2SCHED: stub overrun (alive=%u reset=%u), REFUSED", lenA, lenB);
        return false;
    }
    FlushInstructionCache(GetCurrentProcess(), block, 0x1000);
    const bool okB = InstallTrampoline("SH2RESET", base, kSH2ResetSiteRva, 5,
                                       kSH2ResetExpected, lay.resetStub, lenB);
    const bool okA = InstallTrampoline("SH2SCHED", base, kSH2SchedSiteRva, 8,
                                       kSH2SchedExpected, lay.aliveStub, lenA);
    LogPrintf("SH2SCHED: %s (stride=%d thresh=%u alive=%uB reset=%uB)",
              (okA && okB) ? "installed" : "REFUSED", stride,
              static_cast<uint32_t>(stride) * 256u, lenA, lenB);
    return okA && okB;
}

// Readback logger (owner-requested in-mod test, 2026-12-16): every
// 10 s, snapshot cave counters and log candidates/dispatches/resets
// deltas. Proves amortization ratio + Reset epochs from RDR2TAI.log
// alone (no external capture needed for mechanism verdict).
DWORD WINAPI SH2SchedLogThread(LPVOID /*param*/) {
    for (int i = 0; i < 480 && !g_sh2Cave; ++i) Sleep(250);
    if (!g_sh2Cave) {
        LogPrintf("SH2SCHEDSTAT: cave never installed, logger inert");
        return 0;
    }
    volatile uint32_t* counter = reinterpret_cast<volatile uint32_t*>(g_sh2Cave + 0xF0);
    volatile uint32_t* dispCount = reinterpret_cast<volatile uint32_t*>(g_sh2Cave + 0xF8);
    volatile uint32_t* resetCount = reinterpret_cast<volatile uint32_t*>(g_sh2Cave + 0xFC);
    uint32_t prevCand = *counter;
    uint32_t prevDisp = *dispCount;
    for (;;) {
        Sleep(10000);
        const uint32_t cand = *counter;
        const uint32_t disp = *dispCount;
        const uint32_t candDelta = cand - prevCand;
        const uint32_t dispDelta = disp - prevDisp;
        const uint32_t per = dispDelta ? (candDelta / dispDelta) : 0;
        LogPrintf("SH2SCHEDSTAT cand10s=%u disp10s=%u per=%u resets=%u stride=%d",
                  candDelta, dispDelta, per, *resetCount, g_sh2SchedStride);
        prevCand = cand;
        prevDisp = disp;
    }
}

DWORD WINAPI SH2SchedThread(LPVOID /*param*/) {
    HMODULE sh2 = nullptr;
    for (int i = 0; i < 480 && !sh2; ++i) {
        sh2 = GetModuleHandleW(L"ScriptHookRDR2.dll");
        if (!sh2) Sleep(250);
    }
    if (!sh2) {
        LogPrintf("SH2SCHED: ScriptHookRDR2.dll not loaded within poll, inert");
        return 0;
    }
    unsigned char* base = reinterpret_cast<unsigned char*>(sh2);
    if (!PollFuncOnce(sh2, "SH2SCHED", kSH2SchedPrologue,
                      static_cast<uint32_t>(sizeof(kSH2SchedPrologue)), kSH2SchedMatchRva)) {
        return 0;
    }
    if (!PollFuncOnce(sh2, "SH2RESET", kSH2ResetPrologue,
                      static_cast<uint32_t>(sizeof(kSH2ResetPrologue)), kSH2ResetSiteRva)) {
        return 0;
    }
    if (InstallSH2Sched(base)) {
        HANDLE logThread = CreateThread(nullptr, 0, SH2SchedLogThread, nullptr, 0, nullptr);
        LogPrintf("SH2SCHEDSTAT: logger thread handle=%llX err=%lu",
                  static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(logThread)),
                  logThread ? 0ul : GetLastError());
        if (logThread) CloseHandle(logThread);
    }
    return 0;
}

// NightAccuracy (2026-12-14): ped accuracy sampling func 0x11600B0 stored
// clamped [min,max] at out+4/out+8 (xmm2=min, xmm1=max) then samples the
// shot roll in [min,max]. Trampoline the store+subss window (9 bytes):
// replay the store, skip for null/player ped (mirroring the
// SET_PED_ACCURACY tail guard movzx word [ped+0xC4]; dec ax; cmp ax,1;
// jbe: word 1/2 = player), skip unless the cached night byte is set, else
// scale min/max/avg (out+4/+8/+0xC) and xmm1/xmm2 by 0.5 so the roll
// halves exactly. rdi still holds the ped (mov rdi,rdx at func entry,
// never rewritten before the site).
// Scale (percent of accuracy kept at night, NightAccuracyScale INI, default
// 50) is baked into the cave constant at install; 100 = vanilla-equivalent.
// Hot-path discipline (2026-12-14 optimization pass): the stub does NOT
// re-read the clock or re-test the window per call. The poll thread
// (NightSkyThread) maintains the cached byte in the cave block from the
// hours global (1 Hz, change-only writes); the stub's per-call cost is
// the replayed store + 2 guard checks. SIMD considered and rejected for
// the min/max/avg triple: the fields span 12 bytes ending right before
// the out+0x10 flag byte, so a 16-byte mulps store would corrupt that
// flag; partial-store sequences cost as much as the scalar form.
// Cave block layout: +0 half float, +16 cached night byte, stub at +32.
unsigned char* g_nightCachePtr = nullptr;  // cave byte, written by poll thread
int g_nightStartHour = 20;
int g_nightEndHour = 6;
bool g_skyValuesEnabled = false;

bool InstallNightAccuracy(unsigned char* base, int scalePercent) {
    if (!InitCave(base)) return false;
    unsigned char* block = CaveAlloc(192);
    if (!block) return false;
    const float scale = static_cast<float>(scalePercent) / 100.0f;
    memcpy(block, &scale, 4);
    block[16] = 0;  // cached night byte: daytime until first poll refresh
    unsigned char* stub = block + 32;
    const uintptr_t halfVa = reinterpret_cast<uintptr_t>(block);
    const uintptr_t cacheVa = reinterpret_cast<uintptr_t>(block + 16);
    StubEmit e{stub};
    // Replay relocated window part 1: movss [rbx+8],xmm1.
    static const unsigned char kMovssStore1[] = {0xF3, 0x0F, 0x11, 0x4B, 0x08};
    e.Bytes(kMovssStore1, sizeof(kMovssStore1));
    // test rdi,rdi ; je done (no ped -> vanilla sampling).
    static const unsigned char kTestRdi[] = {0x48, 0x85, 0xFF};
    e.Bytes(kTestRdi, sizeof(kTestRdi));
    unsigned char* jeDone = e.Je32Fwd();
    // movzx eax, word [rdi+0xC4] ; dec ax ; cmp ax,1 ; jbe done (player).
    static const unsigned char kMovzxType[] = {0x0F, 0xB7, 0x87, 0xC4, 0x00, 0x00, 0x00};
    e.Bytes(kMovzxType, sizeof(kMovzxType));
    static const unsigned char kDecCmpType[] = {0x66, 0xFF, 0xC8, 0x66, 0x83, 0xF8, 0x01};
    e.Bytes(kDecCmpType, sizeof(kDecCmpType));
    unsigned char* jbeDone = e.Jbe32Fwd();
    // cmp byte [rip+cache],0 ; je done (cached verdict, thread-maintained).
    e.p[0] = 0x80;
    e.p[1] = 0x3D;
    PutRel32(e.p + 2, reinterpret_cast<uintptr_t>(e.p) + 7, cacheVa);
    e.p[6] = 0;  // imm8: cmp byte [rip+cache],0
    e.p += 7;
    unsigned char* jeCacheDone = e.Je32Fwd();
    // Night block: halve min (xmm2), max (xmm1), avg (out+0xC via xmm0).
    // mulss xmm2,[rip+half] ; movss [rbx+4],xmm2
    e.p[0] = 0xF3;
    e.p[1] = 0x0F;
    e.p[2] = 0x59;
    e.p[3] = 0x15;
    PutRel32(e.p + 4, reinterpret_cast<uintptr_t>(e.p) + 8, halfVa);
    e.p += 8;
    static const unsigned char kStoreMin[] = {0xF3, 0x0F, 0x11, 0x53, 0x04};
    e.Bytes(kStoreMin, sizeof(kStoreMin));
    // mulss xmm1,[rip+half] ; movss [rbx+8],xmm1
    e.p[0] = 0xF3;
    e.p[1] = 0x0F;
    e.p[2] = 0x59;
    e.p[3] = 0x0D;
    PutRel32(e.p + 4, reinterpret_cast<uintptr_t>(e.p) + 8, halfVa);
    e.p += 8;
    e.Bytes(kMovssStore1, sizeof(kMovssStore1));
    // movss xmm0,[rbx+0xC] ; mulss xmm0,[rip+half] ; movss [rbx+0xC],xmm0
    static const unsigned char kLoadAvg[] = {0xF3, 0x0F, 0x10, 0x43, 0x0C};
    e.Bytes(kLoadAvg, sizeof(kLoadAvg));
    e.p[0] = 0xF3;
    e.p[1] = 0x0F;
    e.p[2] = 0x59;
    e.p[3] = 0x05;
    PutRel32(e.p + 4, reinterpret_cast<uintptr_t>(e.p) + 8, halfVa);
    e.p += 8;
    static const unsigned char kStoreAvg[] = {0xF3, 0x0F, 0x11, 0x43, 0x0C};
    e.Bytes(kStoreAvg, sizeof(kStoreAvg));
    const uintptr_t doneVa = reinterpret_cast<uintptr_t>(e.p);
    BackPatchRel32(jeDone, doneVa);
    BackPatchRel32(jbeDone, doneVa);
    BackPatchRel32(jeCacheDone, doneVa);
    // done: replay the displaced subss xmm1,xmm2, back into the game at the
    // cmp byte [rip],0 boundary (site + 9). Returning at site+8 lands
    // mid-subss on its 0xCA byte (retf) -> AV on the first sampled shot
    // (crash 2026-12-14, fault RVA 0x1160198).
    static const unsigned char kSubssReplay[] = {0xF3, 0x0F, 0x5C, 0xCA};
    e.Bytes(kSubssReplay, sizeof(kSubssReplay));
    e.Jmp32(reinterpret_cast<uintptr_t>(base + kNightSiteRva + 9));
    const bool ok = InstallTrampoline("NIGHT_ACCURACY", base, kNightSiteRva, 9,
                                      kNightExpected, stub,
                                      static_cast<uint32_t>(e.p - stub));
    if (ok) g_nightCachePtr = block + 16;
    return ok;
}

// PerfSpinYield (2026-12-14 perf hunt Lane B #1): pause-spin cave for
// the four dispatcher fence polls (see patterns.h). Per site: bounded
// pause burst re-testing the caller predicate (rdi=fence word,
// rsi=mask, rbp=target; clobbers only rax/rcx/r10d, which the original
// loop already clobbers), then Sleep(0) fallback through the game's own
// IAT slot so long waits keep vanilla yield cadence. Visual-neutral:
// identical predicate/exit/worker call, only the wait mechanic changes.
uint32_t InstallSpinYieldFixes(unsigned char* base) {
    static const unsigned char* const kExpected[4] = {kSpinExpected0, kSpinExpected1, kSpinExpected2,
                                                       kSpinExpected3};
    static const char* const kNames[4] = {"PERF_SPIN_B", "PERF_SPIN_A", "PERF_SPIN_DA0", "PERF_SPIN_4TH"};
    static const unsigned char kXorR10d[] = {0x45, 0x33, 0xD2};
    static const unsigned char kPauses[] = {0xF3, 0x90, 0xF3, 0x90, 0xF3, 0x90, 0xF3, 0x90,
                                            0xF3, 0x90, 0xF3, 0x90, 0xF3, 0x90, 0xF3, 0x90};
    static const unsigned char kTestFence[] = {0x48, 0x8B, 0x07, 0x48, 0x21, 0xF0, 0x48, 0x39, 0xE8};
    static const unsigned char kIncCmp[] = {0x41, 0xFF, 0xC2, 0x41, 0x81, 0xFA, 0x00, 0x04, 0x00, 0x00};
    static const unsigned char kXorEcx[] = {0x33, 0xC9};
    static const unsigned char kMovRaxSlot[] = {0x48, 0xA1};
    static const unsigned char kCallRax[] = {0xFF, 0xD0};
    if (!InitCave(base)) return 0;
    uint32_t installed = 0;
    for (uint32_t i = 0; i < 4; ++i) {
        unsigned char* stub = CaveAlloc(192);
        if (!stub) {
            LogPrintf("%s: cave alloc failed, REFUSED (site skipped)", kNames[i]);
            continue;
        }
        StubEmit e{stub};
        e.Bytes(kXorR10d, sizeof(kXorR10d));
        const uintptr_t spinVa = reinterpret_cast<uintptr_t>(e.p);
        e.Bytes(kPauses, sizeof(kPauses));
        e.Bytes(kTestFence, sizeof(kTestFence));
        unsigned char* jeField = e.Je32Fwd();
        e.Bytes(kIncCmp, sizeof(kIncCmp));
        e.Jb32(spinVa);
        e.Bytes(kXorEcx, sizeof(kXorEcx));
        e.Bytes(kMovRaxSlot, sizeof(kMovRaxSlot));
        const uintptr_t slotVa = reinterpret_cast<uintptr_t>(base + kSpinSleepSlotRva);
        memcpy(e.p, &slotVa, 8);
        e.p += 8;
        e.Bytes(kCallRax, sizeof(kCallRax));
        e.Jmp32(spinVa);
        BackPatchRel32(jeField, reinterpret_cast<uintptr_t>(e.p));
        e.Jmp32(reinterpret_cast<uintptr_t>(base + kSpinTestHeadRvas[i]));
        if (InstallTrampoline(kNames[i], base, kSpinPatchRvas[i], 7, kExpected[i], stub,
                              static_cast<uint32_t>(e.p - stub))) {
            ++installed;
        }
    }
    // Hit 2 (round 2): tail-allocator Sleep(1) polls. Cave replicates
    // the vcall retest (global object + [rax+disp] slot), pause-burst
    // bounded, then Sleep(1) fallback; exits to the original post-test
    // insn with rax = successful vcall result, as vanilla flow.
    static const unsigned char* const kExpected2[2] = {kSpin2Expected0, kSpin2Expected1};
    static const char* const kNames2[2] = {"PERF_SPIN_TAILA", "PERF_SPIN_TAILB"};
    static const unsigned char kMovRdxRdi[] = {0x48, 0x8B, 0xD7};
    static const unsigned char kMovRaxRcx[] = {0x48, 0x8B, 0x01};
    static const unsigned char kCallDisp[] = {0xFF, 0x90};
    static const unsigned char kTestRax[] = {0x48, 0x85, 0xC0};
    static const unsigned char kMovEcx1[] = {0xB9, 0x01, 0x00, 0x00, 0x00};
    static const unsigned char kMovRcSlot[] = {0x48, 0x8B, 0x0D};
    for (uint32_t i = 0; i < 2; ++i) {
        unsigned char* stub = CaveAlloc(192);
        if (!stub) {
            LogPrintf("%s: cave alloc failed, REFUSED (site skipped)", kNames2[i]);
            continue;
        }
        StubEmit e{stub};
        e.Bytes(kXorR10d, sizeof(kXorR10d));
        const uintptr_t spinVa = reinterpret_cast<uintptr_t>(e.p);
        e.Bytes(kPauses, sizeof(kPauses));
        e.Bytes(kMovRcSlot, sizeof(kMovRcSlot));
        PutRel32(e.p, reinterpret_cast<uintptr_t>(e.p) + 4,
                 reinterpret_cast<uintptr_t>(base + kTailAllocGlobalRva));
        e.p += 4;
        e.Bytes(kMovRdxRdi, sizeof(kMovRdxRdi));
        e.Bytes(kMovRaxRcx, sizeof(kMovRaxRcx));
        e.Bytes(kCallDisp, sizeof(kCallDisp));
        const uint32_t disp = kSpin2VcallDisps[i];
        memcpy(e.p, &disp, 4);
        e.p += 4;
        e.Bytes(kTestRax, sizeof(kTestRax));
        unsigned char jneOp[] = {0x0F, 0x85};
        e.Bytes(jneOp, sizeof(jneOp));
        unsigned char* jneField = e.p;
        PutRel32(jneField, reinterpret_cast<uintptr_t>(jneField) + 4, 0);
        e.p += 4;
        e.Bytes(kIncCmp, sizeof(kIncCmp));
        e.Jb32(spinVa);
        e.Bytes(kMovEcx1, sizeof(kMovEcx1));
        e.Bytes(kMovRaxSlot, sizeof(kMovRaxSlot));
        const uintptr_t slotVa = reinterpret_cast<uintptr_t>(base + kSpinSleepSlotRva);
        memcpy(e.p, &slotVa, 8);
        e.p += 8;
        e.Bytes(kCallRax, sizeof(kCallRax));
        e.Jmp32(spinVa);
        BackPatchRel32(jneField, reinterpret_cast<uintptr_t>(e.p));
        e.Jmp32(reinterpret_cast<uintptr_t>(base + kSpin2ExitRvas[i]));
        if (InstallTrampoline(kNames2[i], base, kSpin2PatchRvas[i], 10, kExpected2[i], stub,
                              static_cast<uint32_t>(e.p - stub))) {
            ++installed;
        }
    }
    // Round-3 extension (2026-12-14): untaken GFX Sleep(1) polls (Lane I /
    // DX32-D). Same cave skeleton; per-shape predicate retest in-cave,
    // Sleep(1) fallback preserved, exit to the original test head.
    // Shape A: fence-state mask polls (retest = kTestFence, je ready).
    static const unsigned char* const kExpected3[4] = {kSpin3Expected0, kSpin3Expected1, kSpin3Expected2,
                                                       kSpin3Expected3};
    static const char* const kNames3[4] = {"PERF_SPIN_FENCE1", "PERF_SPIN_FENCE2", "PERF_SPIN_RING1",
                                           "PERF_SPIN_RING2"};
    for (uint32_t i = 0; i < 4; ++i) {
        unsigned char* stub = CaveAlloc(192);
        if (!stub) {
            LogPrintf("%s: cave alloc failed, REFUSED (site skipped)", kNames3[i]);
            continue;
        }
        StubEmit e{stub};
        e.Bytes(kXorR10d, sizeof(kXorR10d));
        const uintptr_t spinVa = reinterpret_cast<uintptr_t>(e.p);
        e.Bytes(kPauses, sizeof(kPauses));
        e.Bytes(kTestFence, sizeof(kTestFence));
        unsigned char* jeField = e.Je32Fwd();
        e.Bytes(kIncCmp, sizeof(kIncCmp));
        e.Jb32(spinVa);
        e.Bytes(kMovEcx1, sizeof(kMovEcx1));
        e.Bytes(kMovRaxSlot, sizeof(kMovRaxSlot));
        const uintptr_t slotVa = reinterpret_cast<uintptr_t>(base + kSpinSleepSlotRva);
        memcpy(e.p, &slotVa, 8);
        e.p += 8;
        e.Bytes(kCallRax, sizeof(kCallRax));
        e.Jmp32(spinVa);
        BackPatchRel32(jeField, reinterpret_cast<uintptr_t>(e.p));
        e.Jmp32(reinterpret_cast<uintptr_t>(base + kSpin3TestHeadRvas[i]));
        if (InstallTrampoline(kNames3[i], base, kSpin3PatchRvas[i], 10, kExpected3[i], stub,
                              static_cast<uint32_t>(e.p - stub))) {
            ++installed;
        }
    }
    // Shape B: slot==-2 polls (retest load+cmp, jne ready).
    static const unsigned char* const kExpected4[2] = {kSpin4Expected0, kSpin4Expected1};
    static const char* const kNames4[2] = {"PERF_SPIN_SLOT1", "PERF_SPIN_SLOT2"};
    static const unsigned char kSlotLoad0[] = {0x48, 0x8B, 0x14, 0xDF};  // mov rdx,[rdi+rbx*8]
    static const unsigned char kSlotLoad1[] = {0x49, 0x8B, 0x1C, 0xFE};  // mov rbx,[r14+rdi*8]
    static const unsigned char kSlotCmp0[] = {0x48, 0x83, 0xFA, 0xFE};   // cmp rdx,-2
    static const unsigned char kSlotCmp1[] = {0x48, 0x83, 0xFB, 0xFE};   // cmp rbx,-2
    for (uint32_t i = 0; i < 2; ++i) {
        unsigned char* stub = CaveAlloc(192);
        if (!stub) {
            LogPrintf("%s: cave alloc failed, REFUSED (site skipped)", kNames4[i]);
            continue;
        }
        StubEmit e{stub};
        e.Bytes(kXorR10d, sizeof(kXorR10d));
        const uintptr_t spinVa = reinterpret_cast<uintptr_t>(e.p);
        e.Bytes(kPauses, sizeof(kPauses));
        if (i == 0) {
            e.Bytes(kSlotLoad0, sizeof(kSlotLoad0));
            e.Bytes(kSlotCmp0, sizeof(kSlotCmp0));
        } else {
            e.Bytes(kSlotLoad1, sizeof(kSlotLoad1));
            e.Bytes(kSlotCmp1, sizeof(kSlotCmp1));
        }
        unsigned char* jneField = e.Jne32Fwd();
        e.Bytes(kIncCmp, sizeof(kIncCmp));
        e.Jb32(spinVa);
        e.Bytes(kMovEcx1, sizeof(kMovEcx1));
        e.Bytes(kMovRaxSlot, sizeof(kMovRaxSlot));
        const uintptr_t slotVa = reinterpret_cast<uintptr_t>(base + kSpinSleepSlotRva);
        memcpy(e.p, &slotVa, 8);
        e.p += 8;
        e.Bytes(kCallRax, sizeof(kCallRax));
        e.Jmp32(spinVa);
        BackPatchRel32(jneField, reinterpret_cast<uintptr_t>(e.p));
        e.Jmp32(reinterpret_cast<uintptr_t>(base + kSpin4TestHeadRvas[i]));
        if (InstallTrampoline(kNames4[i], base, kSpin4PatchRvas[i], 10, kExpected4[i], stub,
                              static_cast<uint32_t>(e.p - stub))) {
            ++installed;
        }
    }
    // Shape C/D: counter poll (jle ready) + flag-call poll (jne ready).
    static const unsigned char* const kExpected5[2] = {kSpin5Expected0, kSpin5Expected1};
    static const char* const kNames5[2] = {"PERF_SPIN_COUNT", "PERF_SPIN_FLAG"};
    static const unsigned char kMovEaxCnt[] = {0x8B, 0x43, 0x20};        // mov eax,[rbx+0x20]
    static const unsigned char kMovEcxCnt[] = {0x8B, 0x4F, 0x60};        // mov ecx,[rdi+0x60]
    static const unsigned char kSubEcxEax[] = {0x2B, 0xC8};              // sub ecx,eax
    static const unsigned char kTestEcx[] = {0x85, 0xC9};                // test ecx,ecx
    static const unsigned char kMovRcFlag[] = {0x48, 0x8B, 0x4B, 0x28};  // mov rcx,[rbx+0x28]
    static const unsigned char kMovRaxImm[] = {0x48, 0xB8};              // mov rax,imm64
    static const unsigned char kTestAl[] = {0x84, 0xC0};                 // test al,al
    for (uint32_t i = 0; i < 2; ++i) {
        unsigned char* stub = CaveAlloc(192);
        if (!stub) {
            LogPrintf("%s: cave alloc failed, REFUSED (site skipped)", kNames5[i]);
            continue;
        }
        StubEmit e{stub};
        e.Bytes(kXorR10d, sizeof(kXorR10d));
        const uintptr_t spinVa = reinterpret_cast<uintptr_t>(e.p);
        e.Bytes(kPauses, sizeof(kPauses));
        unsigned char* readyField = nullptr;
        if (i == 0) {
            e.Bytes(kMovEaxCnt, sizeof(kMovEaxCnt));
            e.Bytes(kMovEcxCnt, sizeof(kMovEcxCnt));
            e.Bytes(kSubEcxEax, sizeof(kSubEcxEax));
            e.Bytes(kTestEcx, sizeof(kTestEcx));
            readyField = e.Jle32Fwd();
        } else {
            e.Bytes(kMovRcFlag, sizeof(kMovRcFlag));
            e.Bytes(kMovRaxImm, sizeof(kMovRaxImm));
            const uintptr_t flagVa = reinterpret_cast<uintptr_t>(base + kSpinFlagFnRva);
            memcpy(e.p, &flagVa, 8);
            e.p += 8;
            e.Bytes(kCallRax, sizeof(kCallRax));
            e.Bytes(kTestAl, sizeof(kTestAl));
            readyField = e.Jne32Fwd();
        }
        e.Bytes(kIncCmp, sizeof(kIncCmp));
        e.Jb32(spinVa);
        e.Bytes(kMovEcx1, sizeof(kMovEcx1));
        e.Bytes(kMovRaxSlot, sizeof(kMovRaxSlot));
        const uintptr_t slotVa = reinterpret_cast<uintptr_t>(base + kSpinSleepSlotRva);
        memcpy(e.p, &slotVa, 8);
        e.p += 8;
        e.Bytes(kCallRax, sizeof(kCallRax));
        e.Jmp32(spinVa);
        BackPatchRel32(readyField, reinterpret_cast<uintptr_t>(e.p));
        e.Jmp32(reinterpret_cast<uintptr_t>(base + kSpin5TestHeadRvas[i]));
        if (InstallTrampoline(kNames5[i], base, kSpin5PatchRvas[i], 10, kExpected5[i], stub,
                              static_cast<uint32_t>(e.p - stub))) {
            ++installed;
        }
    }
    return installed;
}

// ThreadPriorityFix (2026-12-14 perf hunt Lane C): creation-site
// priority immediates -1 -> 0 for Render / placement pair / pipeline
// flusher (see patterns.h). One freeze wraps all four byte patches.
// Readback thread settles the name-callback override question live:
// thread descriptions are matched 20 s after install (creation sites
// fire during graphics init, after this worker's pattern polls).
DWORD WINAPI PrioReadbackThread(LPVOID /*param*/) {
    Sleep(20000);
    using GetDescFn = HRESULT(WINAPI*)(HANDLE, PWSTR*);
    GetDescFn getDesc = nullptr;
    if (HMODULE k32 = GetModuleHandleA("kernel32.dll")) {
        getDesc = reinterpret_cast<GetDescFn>(GetProcAddress(k32, "GetThreadDescription"));
    }
    static const char* const kWant[4] = {"Render", "ResourcePlacementThread",
                                         "VirtualOnlyResourcePlacementThread", "PipelineCacheFlusher"};
    int found = 0;
    int seenDesc = 0;
    int seenNonEmpty = 0;
    if (getDesc) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            THREADENTRY32 te{};
            te.dwSize = sizeof(te);
            const DWORD pid = GetCurrentProcessId();
            if (Thread32First(snap, &te)) {
                do {
                    if (te.th32OwnerProcessID != pid) continue;
                    HANDLE th = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
                    if (!th) continue;
                    PWSTR desc = nullptr;
                    if (SUCCEEDED(getDesc(th, &desc)) && desc) {
                        char narrow[128];
                        size_t n = 0;
                        while (desc[n] && n + 1 < sizeof(narrow)) {
                            narrow[n] = desc[n] < 128 ? static_cast<char>(desc[n]) : '?';
                            ++n;
                        }
                        narrow[n] = '\0';
                        ++seenDesc;
                        bool matched = false;
                        for (const char* w : kWant) {
                            const size_t wl = StrLenA(w);
                            // substring match: real descriptions may carry prefixes/suffixes
                            for (size_t s = 0; s + wl <= n; ++s) {
                                if (MemEq(reinterpret_cast<const unsigned char*>(narrow + s),
                                          reinterpret_cast<const unsigned char*>(w), wl)) {
                                    LogPrintf("PRIO_READBACK: want=%s desc=%s prio=%d", w, narrow,
                                              GetThreadPriority(th));
                                    ++found;
                                    matched = true;
                                    break;
                                }
                            }
                            if (matched) break;
                        }
                        if (n > 0) {
                            // 2026-12-15: pid3408 showed seenDesc=128 with the
                            // first 8 sampled descriptions all empty - log every
                            // non-empty description so one launch settles
                            // whether the game sets OS thread descriptions.
                            ++seenNonEmpty;
                            LogPrintf("PRIO_READBACK: desc=%s prio=%d tid=%lu", narrow,
                                      GetThreadPriority(th), te.th32ThreadID);
                        }
                        LocalFree(desc);
                    }
                    CloseHandle(th);
                } while (Thread32Next(snap, &te));
            }
            CloseHandle(snap);
        }
    }
    LogPrintf("PRIO_READBACK: done found=%d/4 getDesc=%d seenDesc=%d seenNonEmpty=%d", found,
              getDesc ? 1 : 0, seenDesc, seenNonEmpty);
    return 0;
}

uint32_t InstallThreadPriorities(unsigned char* base) {
    InstallLockGuard installLock;
    struct PrioSite {
        const char* name;
        uint32_t rva;
        const unsigned char* expected;
        const unsigned char* replacement;
        uint32_t len;
    };
    static const PrioSite kSites[4] = {
        {"PERF_PRIO_RENDER", kPrioRenderSiteRva, kPrioRenderExpected, kPrioRenderReplacement,
         static_cast<uint32_t>(sizeof(kPrioRenderExpected))},
        {"PERF_PRIO_PLACE1", kPrioPlace1Rva, kPrioPlaceExpected, kPrioPlaceReplacement,
         static_cast<uint32_t>(sizeof(kPrioPlaceExpected))},
        {"PERF_PRIO_PLACE2", kPrioPlace2Rva, kPrioPlaceExpected, kPrioPlaceReplacement,
         static_cast<uint32_t>(sizeof(kPrioPlaceExpected))},
        {"PERF_PRIO_FLUSHER", kPrioFlusherRva, kPrioFlusherExpected, kPrioFlusherReplacement,
         static_cast<uint32_t>(sizeof(kPrioFlusherExpected))},
    };
    FrozenThreads& frozen = g_frozenThreads;
    if (!FreezeAllThreads(frozen)) {
        LogPrintf("PERF_PRIO: thread freeze failed, REFUSED (no writes)");
        return 0;
    }
    uint32_t installed = 0;
    for (const PrioSite& s : kSites) {
        const bool ok = ApplyBytePatch(base + s.rva, s.expected, s.replacement, s.len);
        LogPrintf("%s: %s at RVA 0x%X (-1 -> 0 priority immediate)", s.name,
                  ok ? "patched" : "REFUSED (bytes mismatch)", s.rva);
        if (ok) ++installed;
    }
    ResumeAllThreads(frozen);
    return installed;
}

// ---- NightSky (2026-12-14): darker nights, Seki's Dark Nights method ----
// Seki's mod edits visualsettings.dat: sky.MoonIntensity 1.0 -> 0.01 and
// Exposure.curve.scale -1.15 -> -1.12 (diffed against the stock dat; the
// rest of his dat is formatting/comments). Those values are fetched once
// into VSObj+0x5EC (fetch func 0x1471E54, joaat immediate @0x1471F04) and a
// plain global (exposure fetch 0x7D85AC @0x7D85CE -> 0x4592F38). Instead of
// replacing the game data file, poll-write the same values at runtime:
// if the game re-fetches (settings reload), the next poll re-applies.
unsigned char* g_skyGameBase = nullptr;
bool g_skyMoonApplied = false;
bool g_skyExpoApplied = false;
float g_skyMoonTarget = 0.01f;   // INI NightSkyMoonIntensity (Seki default)
float g_skyExpoTarget = -1.12f;  // INI NightSkyExposureScale (Seki default)

DWORD WINAPI NightSkyThread(LPVOID /*param*/) {
    LogPrintf("NIGHT_SKY: value thread entered (cached night + moon=%.4f exposure=%.4f targets)",
              g_skyMoonTarget, g_skyExpoTarget);
    if (!g_nightCachePtr && !g_skyValuesEnabled) {
        LogPrintf("NIGHT_SKY: nothing to maintain (accuracy hook absent, sky disabled), thread exiting");
        return 0;
    }
    const float kMoonTarget = g_skyMoonTarget;
    const float kExpoTarget = g_skyExpoTarget;
    uint32_t moonBits = 0;
    uint32_t expoBits = 0;
    memcpy(&moonBits, &kMoonTarget, 4);
    memcpy(&expoBits, &kExpoTarget, 4);
    DWORD sleepMs = 1000;
    for (;;) {
        Sleep(sleepMs);
        unsigned char* base = g_skyGameBase;
        if (!base) continue;
        // Maintains the NightAccuracy stub's cached night byte (change-only
        // writes), so the per-shot stub never re-reads the clock itself.
        if (g_nightCachePtr) {
            const int hour = *reinterpret_cast<const int*>(base + kClockHoursRva);
            const unsigned char want =
                (hour >= g_nightStartHour || hour < g_nightEndHour) ? 1 : 0;
            if (*g_nightCachePtr != want) *g_nightCachePtr = want;
        }
        if (!g_skyValuesEnabled) {
            sleepMs = g_nightCachePtr ? 1000 : 5000;
            continue;
        }
        float* moonSlot = reinterpret_cast<float*>(base + kVsObjRva + kMoonIntensityFieldOff);
        float* expoSlot = reinterpret_cast<float*>(base + kExposureScaleGlobalRva);
        uint32_t cur = 0;
        memcpy(&cur, moonSlot, 4);
        if (cur != moonBits) {
            float oldMoon = 0.0f;
            memcpy(&oldMoon, moonSlot, 4);
            memcpy(moonSlot, &kMoonTarget, 4);
            if (!g_skyMoonApplied) {
                g_skyMoonApplied = true;
                LogPrintf("NIGHT_SKY: sky.MoonIntensity set to %.4f (was %.4f)", kMoonTarget, oldMoon);
            }
        }
        memcpy(&cur, expoSlot, 4);
        if (cur != expoBits) {
            float oldExpo = 0.0f;
            memcpy(&oldExpo, expoSlot, 4);
            memcpy(expoSlot, &kExpoTarget, 4);
            if (!g_skyExpoApplied) {
                g_skyExpoApplied = true;
                LogPrintf("NIGHT_SKY: Exposure.curve.scale set to %.4f (was %.4f)", kExpoTarget, oldExpo);
            }
        }
        // Back off once both values are applied and no cache consumer needs
        // 1 Hz freshness; stays at 1 Hz while either is pending.
        sleepMs = (g_nightCachePtr || !g_skyMoonApplied || !g_skyExpoApplied) ? 1000 : 5000;
    }
}

DWORD WINAPI WorkerMain(LPVOID param) {
    g_workerStartTick = GetTickCount64();
    HMODULE self = static_cast<HMODULE>(param);
    if (!InitLog(self)) return 0;
    EnsureInstallLock();  // before any installer thread exists
    LogPrintf("RDR2TAI loaded (pid=%lu)", GetCurrentProcessId());

    const bool enabled = ReadIniToggle(self, "Enabled", 1);
    const bool s1Enabled = ReadIniToggle(self, "NetworkReadyWait", 1);
    const bool telemetryEnabled = ReadIniToggle(self, "Telemetry", 1);
    const bool crashUploadEnabled = ReadIniToggle(self, "CrashUpload", 1);
    const bool suppressHelperEnabled = ReadIniToggle(self, "SuppressHelper", 0);
    const bool dataFileChecksEnabled = ReadIniToggle(self, "DataFileChecks", 1);
    const bool textBuilderGuardEnabled = ReadIniToggle(self, "TextBuilderGuard", 1);
    const bool safeTextParsingEnabled = ReadIniToggle(self, "SafeTextParsing", 1);
    const bool nightAccuracyEnabled = ReadIniToggle(self, "NightAccuracy", 1);
    const bool nightSkyEnabled = ReadIniToggle(self, "NightSky", 1);
    const bool perfSpinEnabled = ReadIniToggle(self, "PerfSpinYield", 0);
    const bool threadPriorityEnabled = ReadIniToggle(self, "ThreadPriorityFix", 0);
    const bool sh2GuardEnabled = ReadIniToggleAlias(self, "UnknownNativeGuard", "SH2NativeGuard", 0);
    const bool sh2SchedEnabled = ReadIniToggleAlias(self, "SchedulerOptimizer", "SH2SchedAmortize", 0);
    int sh2SchedStride = ReadIniValueAlias(self, "SchedulerStride", "SH2SchedStride", 16);
    if (sh2SchedStride < 1 || sh2SchedStride > 64 ||
        (sh2SchedStride & (sh2SchedStride - 1)) != 0) {
        sh2SchedStride = 16;
    }
    g_sh2SchedStride = sh2SchedStride;
    int nightAccuracyScale = ReadIniValue(self, "NightAccuracyScale", 50);
    if (nightAccuracyScale < 0 || nightAccuracyScale > 100) nightAccuracyScale = 50;
    float skyMoonTarget = ReadIniFloat(self, "NightSkyMoonIntensity", 0.01f);
    if (!(skyMoonTarget >= 0.0f && skyMoonTarget <= 100.0f)) skyMoonTarget = 0.01f;
    float skyExpoTarget = ReadIniFloat(self, "NightSkyExposureScale", -1.12f);
    if (!(skyExpoTarget >= -10.0f && skyExpoTarget <= 10.0f)) skyExpoTarget = -1.12f;
    g_skyMoonTarget = skyMoonTarget;
    g_skyExpoTarget = skyExpoTarget;
    int nightStart = ReadIniValue(self, "NightStartHour", 20);
    int nightEnd = ReadIniValue(self, "NightEndHour", 6);
    if (nightStart < 0 || nightStart > 24) nightStart = 20;
    if (nightEnd < 0 || nightEnd > 24) nightEnd = 6;
    g_nightStartHour = nightStart;
    g_nightEndHour = nightEnd;
    g_skyValuesEnabled = nightSkyEnabled;
    LogPrintf("ini: [RDR2TAI] Enabled=%d NetworkReadyWait=%d Telemetry=%d CrashUpload=%d SuppressHelper=%d DataFileChecks=%d TextBuilderGuard=%d SafeTextParsing=%d NightAccuracy=%d NightHours=%d to %d",
              enabled ? 1 : 0, s1Enabled ? 1 : 0, telemetryEnabled ? 1 : 0,
              crashUploadEnabled ? 1 : 0, suppressHelperEnabled ? 1 : 0,
              dataFileChecksEnabled ? 1 : 0, textBuilderGuardEnabled ? 1 : 0,
              safeTextParsingEnabled ? 1 : 0, nightAccuracyEnabled ? 1 : 0,
              nightStart, nightEnd);
    LogPrintf("ini: NightSky=%d NightAccuracyScale=%d%% NightSkyMoonIntensity=%.4f NightSkyExposureScale=%.4f PerfSpinYield=%d ThreadPriorityFix=%d",
              nightSkyEnabled ? 1 : 0, nightAccuracyScale, skyMoonTarget, skyExpoTarget,
              perfSpinEnabled ? 1 : 0, threadPriorityEnabled ? 1 : 0);
    LogPrintf("COMPAT: BettermentImprovements=%d ScriptHookRDR2=%d",
              GetModuleHandleW(L"BettermentImprovements.asi") ? 1 : 0,
              GetModuleHandleW(L"ScriptHookRDR2.dll") ? 1 : 0);
    if (!enabled) {
        LogPrintf("RDR2TAI: Enabled=0, no patches at all (vanilla game)");
        LogShutdown();
        return 0;
    }

    HANDLE suppressHandle = nullptr;
    if (suppressHelperEnabled) {
        // Stub install first: beats the renderer load race (ASI injects at
        // process start, socialclub.dll loads the renderer later in init).
        InstallStubRenderer();
        suppressHandle = CreateThread(nullptr, 0, SuppressHelperThread, nullptr, 0, nullptr);
        LogPrintf("SUPPRESS_HELPER: thread handle=%llX err=%lu",
                  static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(suppressHandle)),
                  suppressHandle ? 0ul : GetLastError());
    } else {
        LogPrintf("SUPPRESS_HELPER: disabled via INI (SuppressHelper=0)");
    }

    HMODULE mainModule = GetModuleHandleA(nullptr);
    if (!mainModule) {
        LogPrintf("main module handle missing, REFUSED (no patches)");
        LogShutdown();
        return 0;
    }

    if (!CheckPePin(mainModule)) {
        LogShutdown();
        return 0;
    }

    struct Site {
        const char* name;
        const char* iniKey;
        bool enabled;
        const unsigned char* pattern;
        uint32_t patternLen;
        uint32_t expectedRva;
        uint32_t patchOffset;
        const unsigned char* expected;
        const unsigned char* replacement;
        uint32_t patchLen;
        const char* note;
    };
    const Site sites[] = {
        {"S1_NETWORK_READY", "NetworkReadyWait", s1Enabled, kS1Prologue,
         static_cast<uint32_t>(sizeof(kS1Prologue)), kS1ExpectedRva, kS1PatchOffset,
         kS1PatchExpected, kS1PatchReplacement, static_cast<uint32_t>(sizeof(kS1PatchExpected)),
         "instant timed_out expiry"},
        {"TELEMETRY", "Telemetry", telemetryEnabled, kTelemetryPrologue,
         static_cast<uint32_t>(sizeof(kTelemetryPrologue)), kTelemetryExpectedRva, kTelemetryPatchOffset,
         kTelemetryPatchExpected, kTelemetryPatchReplacement,
         static_cast<uint32_t>(sizeof(kTelemetryPatchExpected)), "force telemetry disabled path"},
        {"CRASH_UPLOAD", "CrashUpload", crashUploadEnabled, kCrashUploadPrologue,
         static_cast<uint32_t>(sizeof(kCrashUploadPrologue)), kCrashUploadExpectedRva, kCrashUploadPatchOffset,
         kCrashUploadPatchExpected, kCrashUploadPatchReplacement,
         static_cast<uint32_t>(sizeof(kCrashUploadPatchExpected)), "disable crash upload registration"},
    };

    uint32_t patchesApplied = 0;
    for (const Site& site : sites) {
        if (!site.enabled) {
            LogPrintf("%s: disabled via INI (%s=0), no patch applied", site.name, site.iniKey);
            continue;
        }
        const ScanResult scan = PollPattern(mainModule, site.pattern, site.patternLen,
                                            kPollTimeoutMs, kPollIntervalMs);
        if (scan.count != 1) {
            LogPrintf("%s: pattern count=%u after poll (scanned %llu bytes), REFUSED for this site",
                      site.name, scan.count, static_cast<unsigned long long>(scan.bytesScanned));
            continue;
        }
        LogPrintf("%s: pattern matched exactly once at RVA 0x%X (expected 0x%X, delta=%ld)",
                  site.name, scan.firstRva, site.expectedRva,
                  static_cast<long>(scan.firstRva) - static_cast<long>(site.expectedRva));
        if (scan.firstRva != site.expectedRva) {
            LogPrintf("%s: match RVA differs from pin, REFUSED (no patch)", site.name);
            continue;
        }
        unsigned char* target = reinterpret_cast<unsigned char*>(mainModule) + scan.firstRva + site.patchOffset;
        const bool ok = ApplyBytePatch(target, site.expected, site.replacement, site.patchLen);
        if (ok) {
            ++patchesApplied;
            LogPrintf("%s: patch AV 0x%X len=%u (%s)", site.name, scan.firstRva + site.patchOffset,
                      site.patchLen, site.note);
            for (uint32_t i = 0; i < site.patchLen; ++i) {
                LogPrintf("%s: byte[%u] %02X -> %02X", site.name, i, site.expected[i], site.replacement[i]);
            }
        } else {
            LogPrintf("%s: patch REFUSED, no patch applied", site.name);
        }
    }
    unsigned char* const gameBase = reinterpret_cast<unsigned char*>(mainModule);
    if (threadPriorityEnabled) {
        // Post-poll (code unpacked) but before graphics-init thread
        // creation completes: creation-site immediates must flip before
        // the wrapper applies them. Readback thread verdicts live.
        const uint32_t prioInstalled = InstallThreadPriorities(gameBase);
        patchesApplied += prioInstalled;
        if (prioInstalled > 0) {
            HANDLE rbHandle = CreateThread(nullptr, 0, PrioReadbackThread, nullptr, 0, nullptr);
            LogPrintf("PRIO_READBACK: thread handle=%llX err=%lu",
                      static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(rbHandle)),
                      rbHandle ? 0ul : GetLastError());
            if (rbHandle) CloseHandle(rbHandle);
        }
    } else {
        LogPrintf("PERF_PRIO: disabled via INI (ThreadPriorityFix=0), vanilla below normal priorities kept");
    }
    if (dataFileChecksEnabled) {
        if (PollFuncOnce(mainModule, "BUG_LOADER", kLoaderPrologue,
                         static_cast<uint32_t>(sizeof(kLoaderPrologue)), kLoaderExpectedRva)) {
            patchesApplied += InstallLoaderChecks(gameBase);
        }
    } else {
        LogPrintf("BUG_LOADER: disabled via INI (DataFileChecks=0), no patch applied");
    }
    if (textBuilderGuardEnabled) {
        if (PollFuncOnce(mainModule, "BUG_APPEND", kAppendPrologue,
                         static_cast<uint32_t>(sizeof(kAppendPrologue)), kAppendExpectedRva)) {
            patchesApplied += InstallAppendGuards(gameBase);
        }
    } else {
        LogPrintf("BUG_APPEND: disabled via INI (TextBuilderGuard=0), no patch applied");
    }
    if (sh2GuardEnabled) {
        HANDLE sh2Thread = CreateThread(nullptr, 0, SH2NativeGuardThread, nullptr, 0, nullptr);
        LogPrintf("SH2GUARD: thread handle=%llX err=%lu",
                  static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(sh2Thread)),
                  sh2Thread ? 0ul : GetLastError());
        if (sh2Thread) CloseHandle(sh2Thread);
    } else {
        LogPrintf("SH2GUARD: disabled via INI (UnknownNativeGuard=0), V2 unknown native path armed unchanged");
    }
    if (sh2SchedEnabled) {
        HANDLE schedThread = CreateThread(nullptr, 0, SH2SchedThread, nullptr, 0, nullptr);
        LogPrintf("SH2SCHED: thread handle=%llX err=%lu stride=%d",
                  static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(schedThread)),
                  schedThread ? 0ul : GetLastError(), sh2SchedStride);
        if (schedThread) CloseHandle(schedThread);
    } else {
        LogPrintf("SH2SCHED: disabled via INI (SchedulerOptimizer=0), per tick IS_THREAD_ACTIVE kept");
    }
    if (safeTextParsingEnabled) {
        // Poll BEFORE freezing. Each pattern search can wait up to 120 s
        // (kPollTimeoutMs); done inside the freeze that meant every game
        // thread stayed suspended for up to ~4 minutes on a build whose
        // pattern is missing -- indistinguishable from a hang. The freeze now
        // wraps only the writes, as InstallTrampoline already does.
        const bool versionSiteOk = PollFuncOnce(mainModule, "BUG_SCANF", kVersionPrologue,
                                                static_cast<uint32_t>(sizeof(kVersionPrologue)),
                                                kVersionExpectedRva);
        const bool p4aSiteOk = PollFuncOnce(mainModule, "BUG_SCANF_P4A", kP4aPrologue,
                                            static_cast<uint32_t>(sizeof(kP4aPrologue)),
                                            kP4aExpectedRva);
        InstallLockGuard installLock;
        FrozenThreads& frozen = g_frozenThreads;
        const bool frozenOk = FreezeAllThreads(frozen);
        if (!frozenOk) {
            LogPrintf("BUG_SCANF: thread freeze failed, REFUSED (no writes)");
        } else {
            if (versionSiteOk) {
                if (ApplyBytePatch(gameBase + kScanf31StrRva, kScanf31Expected, kScanf31Replacement,
                                   static_cast<uint32_t>(sizeof(kScanf31Expected)))) {
                    LogPrintf("BUG_SCANF: %%31s string written at RVA 0x%X", kScanf31StrRva);
                    ++patchesApplied;
                    if (ApplyBytePatch(gameBase + kVersionLea1Rva, kVersionLea1Expected, kVersionLea1Replacement,
                                       static_cast<uint32_t>(sizeof(kVersionLea1Expected)))) {
                        ++patchesApplied;
                    } else {
                        LogPrintf("BUG_SCANF: lea1 patch REFUSED");
                    }
                    if (ApplyBytePatch(gameBase + kVersionLea2Rva, kVersionLea2Expected, kVersionLea2Replacement,
                                       static_cast<uint32_t>(sizeof(kVersionLea2Expected)))) {
                        ++patchesApplied;
                    } else {
                        LogPrintf("BUG_SCANF: lea2 patch REFUSED");
                    }
                    if (ApplyBytePatch(gameBase + kVersionLea3Rva, kVersionLea3Expected, kVersionLea3Replacement,
                                       static_cast<uint32_t>(sizeof(kVersionLea3Expected)))) {
                        ++patchesApplied;
                    } else {
                        LogPrintf("BUG_SCANF: lea3 patch REFUSED");
                    }
                } else {
                    LogPrintf("BUG_SCANF: %%31s string patch REFUSED, lea patches skipped");
                }
            }
            // B2 (TS HTTP-date) reverted 2026-12-14: boot-crash bisect proved
            // the cave writes alone crash (gap @0x3312D08 is live data).
            if (ApplyBytePatch(gameBase + kU63sStrRva, kU63sExpected, kU63sReplacement,
                               static_cast<uint32_t>(sizeof(kU63sExpected)))) {
                LogPrintf("BUG_SCANF_U63: %%u=%%63s string written at RVA 0x%X", kU63sStrRva);
                ++patchesApplied;
                if (ApplyBytePatch(gameBase + kUeqLeaRva, kUeqLeaExpected, kUeqLeaReplacement,
                                   static_cast<uint32_t>(sizeof(kUeqLeaExpected)))) {
                    ++patchesApplied;
                } else {
                    LogPrintf("BUG_SCANF_U63: lea patch REFUSED");
                }
            } else {
                LogPrintf("BUG_SCANF_U63: string patch REFUSED, lea patch skipped");
            }
            if (p4aSiteOk) {
                if (ApplyBytePatch(gameBase + kP4aFmtRva, kP4aFmtExpected, kP4aFmtReplacement,
                                   static_cast<uint32_t>(sizeof(kP4aFmtExpected)))) {
                    LogPrintf("BUG_SCANF_P4A: format widened to %%31s at RVA 0x%X", kP4aFmtRva);
                    ++patchesApplied;
                } else {
                    LogPrintf("BUG_SCANF_P4A: format patch REFUSED");
                }
            }
            ResumeAllThreads(frozen);
        }
    } else {
        LogPrintf("BUG_SCANF: disabled via INI (SafeTextParsing=0), no patch applied");
    }
    if (nightAccuracyEnabled) {
        if (PollFuncOnce(mainModule, "NIGHT_ACCURACY", kNightPrologue,
                         static_cast<uint32_t>(sizeof(kNightPrologue)), kNightExpectedRva)) {
            if (InstallNightAccuracy(gameBase, nightAccuracyScale)) {
                ++patchesApplied;
            }
        }
    } else {
        LogPrintf("NIGHT_ACCURACY: disabled via INI (NightAccuracy=0), no patch applied");
    }
    if (perfSpinEnabled) {
        patchesApplied += InstallSpinYieldFixes(gameBase);
    } else {
        LogPrintf("PERF_SPIN: disabled via INI (PerfSpinYield=0), vanilla Sleep(0) waits kept");
    }
    if (nightSkyEnabled || nightAccuracyEnabled) {
        // One poll thread serves both features: sky values (when enabled)
        // and the NightAccuracy cached night byte (when that hook installed).
        g_skyGameBase = gameBase;
        HANDLE skyHandle = CreateThread(nullptr, 0, NightSkyThread, nullptr, 0, nullptr);
        LogPrintf("NIGHT_SKY: value thread handle=%llX err=%lu",
                  static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(skyHandle)),
                  skyHandle ? 0ul : GetLastError());
        if (skyHandle) CloseHandle(skyHandle);
    }
    if (!nightSkyEnabled) {
        LogPrintf("NIGHT_SKY: disabled via INI (NightSky=0), vanilla values kept");
    }
    LogPrintf("patches applied: %u", patchesApplied);
    // The install pass is done, but the background threads keep running for
    // the whole session (helper-kill sweep, night-value maintenance, the
    // long-session samplers) and must still be able to log. The previous code
    // waited a fixed 300 s on a thread that never signals and then shut the
    // log down, which silently discarded every line written afterwards --
    // SUPPRESS_HELPER kill events, SH2SCHEDSTAT, CMP_UAV_DROPS, PRIO_READBACK.
    // The OS closes the handle at process exit, so no shutdown is needed here.
    LogPrintf("install pass complete; log stays live for the session");
    if (suppressHandle) CloseHandle(suppressHandle);
    return 0;
}

}  // namespace

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID /*reserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        HANDLE thread = CreateThread(nullptr, 0, WorkerMain, module, 0, nullptr);
        if (thread) CloseHandle(thread);
    }
    return TRUE;
}
