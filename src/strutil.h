#pragma once

#include <cstdarg>
#include <cstddef>
#include <cstdint>

// Freestanding string/format helpers (no CRT imports: this machine has no
// MSVC CRT libs, and the ASI must link clean with /ENTRY:DllMain).
namespace rdop {

inline size_t StrLenA(const char* s) {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}

// Bounded copy. Returns false if src did not fit (dst still NUL-terminated).
inline bool CopyBounded(char* dst, size_t dstSize, const char* src) {
    if (!dst || dstSize == 0) return false;
    size_t i = 0;
    if (src) {
        for (; i + 1 < dstSize && src[i]; ++i) dst[i] = src[i];
    }
    dst[i] = '\0';
    return src && src[i] == '\0';
}

inline const unsigned char* MemChrBytes(const unsigned char* data, size_t size, unsigned char value) {
    for (size_t i = 0; i < size; ++i) {
        if (data[i] == value) return data + i;
    }
    return nullptr;
}

inline bool MemEq(const unsigned char* a, const unsigned char* b, size_t size) {
    for (size_t i = 0; i < size; ++i) {
        if (a[i] != b[i]) return false;
    }
    return true;
}

namespace detail {

inline void AppendChar(char* out, size_t cap, size_t* pos, char c) {
    if (*pos + 1 < cap) {
        out[*pos] = c;
        ++(*pos);
    }
}

inline void AppendStr(char* out, size_t cap, size_t* pos, const char* s) {
    if (!s) s = "(null)";
    while (*s) AppendChar(out, cap, pos, *s++);
}

// Appends unsigned magnitude in base, zero/space padded to minWidth.
inline void AppendUInt(char* out, size_t cap, size_t* pos, uint64_t value, unsigned base, bool upper,
                       int minWidth, bool zeroPad) {
    char tmp[32];
    int n = 0;
    if (value == 0) tmp[n++] = '0';
    while (value) {
        const unsigned digit = static_cast<unsigned>(value % base);
        tmp[n++] = static_cast<char>(digit < 10 ? ('0' + digit)
                                                 : ((upper ? 'A' : 'a') + (digit - 10)));
        value /= base;
    }
    const int pad = minWidth - n;
    for (int i = 0; i < pad; ++i) AppendChar(out, cap, pos, zeroPad ? '0' : ' ');
    for (int i = n - 1; i >= 0; --i) AppendChar(out, cap, pos, tmp[i]);
}

// Appends a double in fixed-point with the given precision (width ignored).
// Freestanding: scale by 10^prec (prec<=9), round half up on the magnitude.
inline void AppendDouble(char* out, size_t cap, size_t* pos, double value, int prec) {
    if (prec < 0) prec = 6;
    if (prec > 9) prec = 9;
    uint64_t scale = 1;
    for (int i = 0; i < prec; ++i) scale *= 10;
    double mag = value < 0 ? -value : value;
    const uint64_t scaled = static_cast<uint64_t>(mag * static_cast<double>(scale) + 0.5);
    if (value < 0) AppendChar(out, cap, pos, '-');
    AppendUInt(out, cap, pos, scaled / scale, 10, false, 0, false);
    if (prec > 0) {
        AppendChar(out, cap, pos, '.');
        uint64_t frac = scaled % scale;
        char digits[9];
        for (int i = prec - 1; i >= 0; --i) {
            digits[i] = static_cast<char>('0' + (frac % 10));
            frac /= 10;
        }
        for (int i = 0; i < prec; ++i) AppendChar(out, cap, pos, digits[i]);
    }
}

}  // namespace detail

// Minimal printf: %s %c %d %i %u %x %X %f with optional 0-pad/width, precision for %f, and l/ll.
inline void FormatV(char* out, size_t cap, const char* fmt, va_list ap) {
    size_t pos = 0;
    if (cap == 0) return;
    for (const char* p = fmt; *p; ++p) {
        if (*p != '%') {
            detail::AppendChar(out, cap, &pos, *p);
            continue;
        }
        ++p;
        if (*p == '%') {
            detail::AppendChar(out, cap, &pos, '%');
            continue;
        }
        bool zeroPad = false;
        if (*p == '0') {
            zeroPad = true;
            ++p;
        }
        int width = 0;
        while (*p >= '0' && *p <= '9') {
            width = width * 10 + (*p - '0');
            ++p;
        }
        int prec = -1;
        if (*p == '.') {
            ++p;
            prec = 0;
            while (*p >= '0' && *p <= '9') {
                prec = prec * 10 + (*p - '0');
                ++p;
            }
        }
        int lenMod = 0;  // 0=int, 1=long, 2=long long
        if (*p == 'l') {
            ++p;
            if (*p == 'l') {
                lenMod = 2;
                ++p;
            } else {
                lenMod = 1;
            }
        }
        switch (*p) {
            case 's': {
                const char* s = va_arg(ap, const char*);
                const size_t sl = StrLenA(s ? s : "(null)");
                for (int i = static_cast<int>(sl); i < width; ++i)
                    detail::AppendChar(out, cap, &pos, ' ');
                detail::AppendStr(out, cap, &pos, s);
                break;
            }
            case 'c': {
                const int c = va_arg(ap, int);
                detail::AppendChar(out, cap, &pos, static_cast<char>(c));
                break;
            }
            case 'd':
            case 'i': {
                int64_t v = 0;
                if (lenMod == 2) v = va_arg(ap, int64_t);
                else if (lenMod == 1) v = va_arg(ap, long);
                else v = va_arg(ap, int);
                if (v < 0) {
                    detail::AppendChar(out, cap, &pos, '-');
                    detail::AppendUInt(out, cap, &pos, static_cast<uint64_t>(-(v + 1)) + 1, 10, false,
                                       width > 0 ? width - 1 : 0, zeroPad);
                } else {
                    detail::AppendUInt(out, cap, &pos, static_cast<uint64_t>(v), 10, false, width, zeroPad);
                }
                break;
            }
            case 'u':
            case 'x':
            case 'X': {
                uint64_t v = 0;
                if (lenMod == 2) v = va_arg(ap, uint64_t);
                else if (lenMod == 1) v = va_arg(ap, unsigned long);
                else v = va_arg(ap, unsigned int);
                detail::AppendUInt(out, cap, &pos, v, (*p == 'u' ? 10u : 16u), *p == 'X', width, zeroPad);
                break;
            }
            case 'f': {
                const double v = va_arg(ap, double);
                detail::AppendDouble(out, cap, &pos, v, prec);
                break;
            }
            default:
                detail::AppendChar(out, cap, &pos, '%');
                if (*p) detail::AppendChar(out, cap, &pos, *p);
                break;
        }
        if (!*p) break;
    }
    out[pos] = '\0';
}

inline void Format(char* out, size_t cap, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    FormatV(out, cap, fmt, ap);
    va_end(ap);
}

}  // namespace rdop
