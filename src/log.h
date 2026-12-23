#pragma once

#include <windows.h>

// RDR2TAI.log beside the ASI. All logging is fire-and-forget:
// a logging failure must never affect patch-gate decisions.
namespace rdop {

bool InitLog(HMODULE selfModule);
void LogShutdown();
void LogPrintf(const char* fmt, ...);

}  // namespace rdop
