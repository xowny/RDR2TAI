#pragma once

#include <cstdint>
#include <windows.h>

namespace rdop {

// Result of one full scan pass over code sections of the main module.
struct ScanResult {
    uint32_t count = 0;      // total matches (fail-closed unless exactly 1)
    uint32_t firstRva = 0;   // RVA of first match (valid when count >= 1)
    uint64_t bytesScanned = 0;
};

// One pass: count AOB occurrences in every executable CODE section.
// Pattern bytes are exact (no wildcards in v1 patterns - see patterns.h).
ScanResult ScanPatternOnce(HMODULE mainModule, const unsigned char* pattern, uint32_t patternLen);

// Poll until the pattern appears at least once or the timeout expires.
// Returns the final full-pass result. Caller must require count == 1
// (fail-closed) before applying anything.
ScanResult PollPattern(HMODULE mainModule, const unsigned char* pattern, uint32_t patternLen,
                       uint32_t timeoutMs, uint32_t intervalMs);

// Fail-closed byte patch: verifies expected bytes are present before writing,
// flips protection only around the write, restores it, flushes instruction
// cache, and verifies readback. Returns false (writing nothing) on any
// mismatch or OS failure.
bool ApplyBytePatch(unsigned char* target, const unsigned char* expected,
                    const unsigned char* replacement, uint32_t len);

}  // namespace rdop
