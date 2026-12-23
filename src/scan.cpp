#include "scan.h"

#include "log.h"
#include "strutil.h"

namespace rdop {
namespace {

// Minimal section view over the in-memory PE headers.
struct SectionView {
    uint32_t rva;
    uint32_t virtualSize;
    uint32_t characteristics;
};

bool ReadSections(const unsigned char* base, SectionView* out, uint32_t maxSections, uint32_t* outCount) {
    const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const IMAGE_NT_HEADERS64* nt =
        reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    const uint32_t n = nt->FileHeader.NumberOfSections;
    if (n == 0 || n > maxSections) return false;
    const IMAGE_SECTION_HEADER* sec =
        reinterpret_cast<const IMAGE_SECTION_HEADER*>(base + dos->e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER) +
                                                      nt->FileHeader.SizeOfOptionalHeader);
    for (uint32_t i = 0; i < n; ++i) {
        out[i].rva = sec[i].VirtualAddress;
        out[i].virtualSize = sec[i].Misc.VirtualSize;
        out[i].characteristics = sec[i].Characteristics;
    }
    *outCount = n;
    return true;
}

}  // namespace

ScanResult ScanPatternOnce(HMODULE mainModule, const unsigned char* pattern, uint32_t patternLen) {
    ScanResult result;
    if (!mainModule || !pattern || patternLen == 0) return result;
    const unsigned char* base = reinterpret_cast<const unsigned char*>(mainModule);

    SectionView sections[32];
    uint32_t sectionCount = 0;
    if (!ReadSections(base, sections, 32, &sectionCount)) {
        LogPrintf("scan: PE section parse failed");
        return result;
    }

    for (uint32_t s = 0; s < sectionCount; ++s) {
        const SectionView& sec = sections[s];
        // Code sections only.
        if ((sec.characteristics & IMAGE_SCN_CNT_CODE) == 0) continue;
        if (sec.virtualSize < patternLen) continue;
        const unsigned char* begin = base + sec.rva;
        const unsigned char* end = begin + sec.virtualSize - patternLen + 1;
        result.bytesScanned += sec.virtualSize;

        const unsigned char* cursor = begin;
        while (cursor < end) {
            cursor = MemChrBytes(cursor, static_cast<size_t>(end - cursor), pattern[0]);
            if (!cursor) break;
            if (MemEq(cursor, pattern, patternLen)) {
                const uint32_t rva = static_cast<uint32_t>(cursor - base);
                if (result.count == 0) result.firstRva = rva;
                ++result.count;
                if (result.count > 8) {
                    // Enough to fail closed; avoid scanning the whole image for a bad pattern.
                    LogPrintf("scan: early exit, more than 8 matches (pattern not unique)");
                    return result;
                }
            }
            ++cursor;
        }
    }
    return result;
}

bool ApplyBytePatch(unsigned char* target, const unsigned char* expected,
                    const unsigned char* replacement, uint32_t len) {
    if (!target || !expected || !replacement || len == 0) return false;
    if (!MemEq(target, expected, len)) {
        LogPrintf("patch: expected bytes mismatch at 0x%llX, REFUSED (no write)",
                  static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target)));
        return false;
    }
    DWORD oldProtect = 0;
    if (!VirtualProtect(target, len, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        LogPrintf("patch: VirtualProtect(RW) failed at 0x%llX, REFUSED (no write)",
                  static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target)));
        return false;
    }
    for (uint32_t i = 0; i < len; ++i) target[i] = replacement[i];
    DWORD ignored = 0;
    VirtualProtect(target, len, oldProtect, &ignored);
    FlushInstructionCache(GetCurrentProcess(), target, len);
    if (!MemEq(target, replacement, len)) {
        LogPrintf("patch: readback mismatch at 0x%llX after write",
                  static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target)));
        return false;
    }
    return true;
}

ScanResult PollPattern(HMODULE mainModule, const unsigned char* pattern, uint32_t patternLen,
                       uint32_t timeoutMs, uint32_t intervalMs) {
    const uint64_t startTick = GetTickCount64();
    ScanResult last;
    for (;;) {
        last = ScanPatternOnce(mainModule, pattern, patternLen);
        if (last.count >= 1) return last;
        const uint64_t elapsed = GetTickCount64() - startTick;
        if (elapsed >= timeoutMs) return last;
        const uint64_t remaining = timeoutMs - elapsed;
        Sleep(remaining < intervalMs ? static_cast<DWORD>(remaining) : intervalMs);
    }
}

}  // namespace rdop
