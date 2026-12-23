#include "log.h"

#include "strutil.h"

namespace rdop {
namespace {

CRITICAL_SECTION g_logLock;
HANDLE g_logFile = INVALID_HANDLE_VALUE;
volatile LONG g_lockReady = 0;
// Set once at shutdown so in-flight writers stop touching the handle.
volatile LONG g_logStopping = 0;
// Lines dropped because the log lock was unavailable (owner suspended by a
// patch installer, or a slow flush). Reported on the next successful write so
// a gap in the log is self-evident instead of invisible.
volatile LONG g_logDropped = 0;
constexpr uint64_t kLockBudgetMs = 50;

void WriteTimestamped(const char* text) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    char line[2048];
    Format(line, sizeof(line), "[%02u:%02u:%02u.%03u] %s\r\n",
           static_cast<unsigned>(st.wHour), static_cast<unsigned>(st.wMinute),
           static_cast<unsigned>(st.wSecond), static_cast<unsigned>(st.wMilliseconds), text);
    DWORD written = 0;
    WriteFile(g_logFile, line, static_cast<DWORD>(StrLenA(line)), &written, nullptr);
}

// Time-bounded lock acquisition. Patch installers suspend every other process
// thread; a thread frozen while holding this lock would otherwise wedge the
// logger forever (and the freezer itself logs). log.h promises that logging
// must never affect behaviour, so a contended line is dropped rather than
// waited on. The bound is wall-clock, not an iteration count, so a slow flush
// (antivirus, network path) cannot silently shorten the grace period.
bool LockLog() {
    const uint64_t start = GetTickCount64();
    for (;;) {
        if (TryEnterCriticalSection(&g_logLock)) return true;
        if (GetTickCount64() - start >= kLockBudgetMs) return false;
        Sleep(0);
    }
}

}  // namespace

bool InitLog(HMODULE selfModule) {
    char path[MAX_PATH];
    const DWORD len = GetModuleFileNameA(selfModule, path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return false;
    char* slash = nullptr;
    for (char* p = path; *p; ++p) {
        if (*p == '\\' || *p == '/') slash = p;
    }
    if (!slash) return false;
    if (!CopyBounded(slash + 1, MAX_PATH - static_cast<size_t>(slash + 1 - path), "RDR2TAI.log"))
        return false;

    InitializeCriticalSection(&g_logLock);
    // Publish the handle BEFORE the ready flag: a writer that sees "ready"
    // must also see a real handle, never the zero-initialised NULL.
    g_logFile = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (g_logFile == INVALID_HANDLE_VALUE) return false;
    InterlockedExchange(&g_lockReady, 1);
    return true;
}

// Stop accepting new lines and flush what is pending (best effort: a writer
// that already holds the lock is given kLockBudgetMs to finish). Deliberately does NOT
// CloseHandle/DeleteCriticalSection: background threads (helper-kill sweep,
// night-value maintenance, long-session samplers) keep running after the
// install pass, so a writer can be inside WriteFile right now -- and Windows
// recycles handle values, which would turn a pending log line into a write
// into an unrelated kernel object. Process exit reclaims both.
// The normal install path no longer calls this at all: suppressing the log
// mid-session silently discarded every diagnostic written afterwards
// (SUPPRESS_HELPER kill events, SH2SCHEDSTAT, CMP_UAV_DROPS, PRIO_READBACK).
void LogShutdown() {
    if (g_logFile == INVALID_HANDLE_VALUE || !g_lockReady) return;
    InterlockedExchange(&g_logStopping, 1);  // in-flight writers bail at the next check
    if (LockLog()) {                         // wait out a writer that already passed the check
        if (g_logFile != INVALID_HANDLE_VALUE) FlushFileBuffers(g_logFile);
        LeaveCriticalSection(&g_logLock);
    }
}

void LogPrintf(const char* fmt, ...) {
    if (g_logFile == INVALID_HANDLE_VALUE || !g_lockReady || g_logStopping) return;
    char buf[1792];
    va_list args;
    va_start(args, fmt);
    FormatV(buf, sizeof(buf), fmt, args);
    va_end(args);
    if (!LockLog()) {  // contended by a frozen thread: drop, never block
        InterlockedIncrement(&g_logDropped);
        return;
    }
    if (g_logStopping) {
        LeaveCriticalSection(&g_logLock);
        return;
    }
    const LONG dropped = InterlockedExchange(&g_logDropped, 0);
    if (dropped > 0) {
        char note[96];
        Format(note, sizeof(note), "log: dropped %ld line(s) while the log lock was busy", dropped);
        WriteTimestamped(note);
    }
    WriteTimestamped(buf);
    FlushFileBuffers(g_logFile);
    LeaveCriticalSection(&g_logLock);
}

}  // namespace rdop
