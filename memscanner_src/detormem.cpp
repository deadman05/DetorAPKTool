#include <jni.h>
#include <android/log.h>
#include <link.h>
#include <elf.h>
#include <time.h>
#include <sys/time.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cmath>
#include <string>
#include <vector>
#include <map>
#include <mutex>
#include <thread>
#include <atomic>
#include <fstream>
#include <sstream>
#include <unistd.h>
#include <sys/mman.h>

#define LOG_TAG "DetorMem"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

namespace {

enum ValueType : int {
    TYPE_INT32  = 0,
    TYPE_FLOAT  = 1,
    TYPE_INT64  = 2,
    TYPE_DOUBLE = 3
};

struct MemRegion {
    uintptr_t start;
    uintptr_t end;
    bool readable;
    bool writable;
    bool executable;
    std::string name;
};

struct ScanHit {
    uintptr_t addr;
    uint64_t lastRaw;
};

struct FreezeEntry {
    uintptr_t addr;
    int type;
    uint64_t rawVal;
};

struct PhdrSearchCtx {
    std::string targetShort;
    uintptr_t foundBias;
    bool found;
};

struct PhdrListCtx {
    std::vector<std::string> libs;
};

struct GotHookRecord {
    uintptr_t slotAddr;
    void* origFn;
};

std::mutex gScanMutex;
std::mutex gPipeMutex;
std::mutex gFreezeMutex;
std::mutex gPatchMutex;
std::mutex gSpeedMutex;

int gPipeFd[2] = {-1, -1};
int gCurrentType = TYPE_INT32;
std::vector<ScanHit> gHits;
std::vector<FreezeEntry> gFreezes;
std::map<uintptr_t, std::vector<uint8_t>> gSavedOrigBytes;
std::atomic<bool> gFreezeThreadRunning(false);

// SpeedHack state (smooth monotonic scaling with zero negative jumps)
std::atomic<double> gSpeedMult(1.0);
bool gSpeedHooksInstalled = false;
std::vector<GotHookRecord> gGotHooks;

// Per-clock anchor for clock_gettime
std::map<int, int64_t> gClockRealBase;
std::map<int, int64_t> gClockVirtBase;
int64_t gTodRealBaseUs = 0;
int64_t gTodVirtBaseUs = 0;

void ensurePipe() {
    if (gPipeFd[0] == -1) {
        if (pipe(gPipeFd) != 0) {
            gPipeFd[0] = -1;
            gPipeFd[1] = -1;
        }
    }
}

bool safeRead(uintptr_t addr, void* dst, size_t len) {
    if (len == 0 || addr < 0x10000) return false;
    std::lock_guard<std::mutex> lock(gPipeMutex);
    ensurePipe();
    if (gPipeFd[0] < 0) return false;

    uint8_t* out = reinterpret_cast<uint8_t*>(dst);
    size_t done = 0;
    while (done < len) {
        size_t chunk = len - done;
        if (chunk > 4096) chunk = 4096;
        ssize_t w = write(gPipeFd[1], reinterpret_cast<const void*>(addr + done), chunk);
        if (w <= 0) return false;
        size_t got = 0;
        while (got < static_cast<size_t>(w)) {
            ssize_t r = read(gPipeFd[0], out + done + got, static_cast<size_t>(w) - got);
            if (r <= 0) return false;
            got += static_cast<size_t>(r);
        }
        if (static_cast<size_t>(w) < chunk) return false;
        done += chunk;
    }
    return true;
}

bool safeWrite(uintptr_t addr, const void* src, size_t len) {
    if (len == 0 || addr < 0x10000) return false;
    uint8_t probe[16];
    size_t checkLen = len < sizeof(probe) ? len : sizeof(probe);
    if (!safeRead(addr, probe, checkLen)) return false;
    std::memcpy(reinterpret_cast<void*>(addr), src, len);
    return true;
}

std::string shortLibName(const std::string& p) {
    size_t slash = p.find_last_of('/');
    return (slash != std::string::npos) ? p.substr(slash + 1) : p;
}

int phdrFindCallback(struct dl_phdr_info* info, size_t, void* data) {
    if (!info || !info->dlpi_name || info->dlpi_name[0] == '\0') return 0;
    PhdrSearchCtx* ctx = reinterpret_cast<PhdrSearchCtx*>(data);
    std::string full(info->dlpi_name);
    if (shortLibName(full) == ctx->targetShort || full.find(ctx->targetShort) != std::string::npos) {
        ctx->foundBias = static_cast<uintptr_t>(info->dlpi_addr);
        ctx->found = true;
        return 1;
    }
    return 0;
}

int phdrListCallback(struct dl_phdr_info* info, size_t, void* data) {
    if (!info || !info->dlpi_name || info->dlpi_name[0] == '\0') return 0;
    std::string full(info->dlpi_name);
    if (full.find(".so") == std::string::npos) return 0;
    if (full.find("/system/") == 0 || full.find("/apex/") == 0 || full.find("/vendor/") == 0) return 0;
    PhdrListCtx* ctx = reinterpret_cast<PhdrListCtx*>(data);
    char line[192];
    std::snprintf(line, sizeof(line), "0x%llX | %s",
                  static_cast<unsigned long long>(info->dlpi_addr), shortLibName(full).c_str());
    ctx->libs.push_back(std::string(line));
    return 0;
}

std::vector<MemRegion> parseSelfMaps() {
    std::vector<MemRegion> regions;
    std::ifstream f("/proc/self/maps");
    std::string line;
    while (std::getline(f, line)) {
        unsigned long long s = 0, e = 0;
        char perms[8] = {0};
        int consumed = 0;
        if (std::sscanf(line.c_str(), "%llx-%llx %7s %*x %*x:%*x %*u %n", &s, &e, perms, &consumed) >= 3) {
            MemRegion r;
            r.start = static_cast<uintptr_t>(s);
            r.end = static_cast<uintptr_t>(e);
            r.readable = (perms[0] == 'r');
            r.writable = (perms[1] == 'w');
            r.executable = (perms[2] == 'x');
            if (consumed > 0 && static_cast<size_t>(consumed) < line.size()) {
                r.name = line.substr(consumed);
                while (!r.name.empty() && (r.name[0] == ' ' || r.name[0] == '\t')) r.name.erase(0, 1);
            }
            regions.push_back(r);
        }
    }
    return regions;
}

uintptr_t findLibraryLoadBias(const std::string& libName) {
    PhdrSearchCtx ctx;
    ctx.targetShort = shortLibName(libName);
    ctx.foundBias = 0;
    ctx.found = false;
    dl_iterate_phdr(phdrFindCallback, &ctx);
    if (ctx.found && ctx.foundBias != 0) return ctx.foundBias;
    std::vector<MemRegion> maps = parseSelfMaps();
    for (const auto& r : maps) {
        if (!r.name.empty() && r.name.find(ctx.targetShort) != std::string::npos) return r.start;
    }
    return 0;
}

int getOriginalPageProt(uintptr_t addr) {
    std::vector<MemRegion> maps = parseSelfMaps();
    for (const auto& r : maps) {
        if (addr >= r.start && addr < r.end) {
            int p = 0;
            if (r.readable) p |= PROT_READ;
            if (r.writable) p |= PROT_WRITE;
            if (r.executable) p |= PROT_EXEC;
            return p != 0 ? p : (PROT_READ | PROT_EXEC);
        }
    }
    return PROT_READ | PROT_EXEC;
}

bool mprotectWriteBytes(uintptr_t targetAddr, const uint8_t* data, size_t len) {
    if (targetAddr < 0x10000 || !data || len == 0) return false;
    long pageSize = sysconf(_SC_PAGESIZE);
    if (pageSize <= 0) pageSize = 4096;
    uintptr_t mask = static_cast<uintptr_t>(pageSize - 1);
    uintptr_t pageStart = targetAddr & ~mask;
    uintptr_t endAddr = targetAddr + len;
    size_t protLen = ((endAddr - pageStart + static_cast<size_t>(pageSize) - 1) / static_cast<size_t>(pageSize))
                     * static_cast<size_t>(pageSize);

    int origProt = getOriginalPageProt(targetAddr);
    if (mprotect(reinterpret_cast<void*>(pageStart), protLen, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        if (mprotect(reinterpret_cast<void*>(pageStart), protLen, PROT_READ | PROT_WRITE) != 0) {
            return false;
        }
    }
    std::memcpy(reinterpret_cast<void*>(targetAddr), data, len);
    __builtin___clear_cache(reinterpret_cast<char*>(targetAddr), reinterpret_cast<char*>(targetAddr + len));
    mprotect(reinterpret_cast<void*>(pageStart), protLen, origProt);
    return true;
}

// ==================== v7.2 LIVE SPEEDHACK (GOT/PLT HOOK ON GAME LIBS) ====================

int hooked_clock_gettime(clockid_t clk_id, struct timespec* tp) {
    int ret = clock_gettime(clk_id, tp);
    if (ret != 0 || !tp) return ret;
    double mult = gSpeedMult.load(std::memory_order_relaxed);
    if (std::fabs(mult - 1.0) < 0.001) return ret;

    int64_t realNs = static_cast<int64_t>(tp->tv_sec) * 1000000000LL + static_cast<int64_t>(tp->tv_nsec);
    std::lock_guard<std::mutex> lock(gSpeedMutex);
    auto it = gClockRealBase.find(static_cast<int>(clk_id));
    if (it == gClockRealBase.end()) {
        gClockRealBase[static_cast<int>(clk_id)] = realNs;
        gClockVirtBase[static_cast<int>(clk_id)] = realNs;
        return ret;
    }
    int64_t delta = realNs - it->second;
    if (delta < 0) delta = 0;
    int64_t virtNs = gClockVirtBase[static_cast<int>(clk_id)] + static_cast<int64_t>(static_cast<double>(delta) * mult);
    tp->tv_sec = static_cast<time_t>(virtNs / 1000000000LL);
    tp->tv_nsec = static_cast<long>(virtNs % 1000000000LL);
    return ret;
}

int hooked_gettimeofday(struct timeval* tv, void* tz) {
    int ret = gettimeofday(tv, reinterpret_cast<struct timezone*>(tz));
    if (ret != 0 || !tv) return ret;
    double mult = gSpeedMult.load(std::memory_order_relaxed);
    if (std::fabs(mult - 1.0) < 0.001) return ret;

    int64_t realUs = static_cast<int64_t>(tv->tv_sec) * 1000000LL + static_cast<int64_t>(tv->tv_usec);
    std::lock_guard<std::mutex> lock(gSpeedMutex);
    if (gTodRealBaseUs == 0) {
        gTodRealBaseUs = realUs;
        gTodVirtBaseUs = realUs;
        return ret;
    }
    int64_t delta = realUs - gTodRealBaseUs;
    if (delta < 0) delta = 0;
    int64_t virtUs = gTodVirtBaseUs + static_cast<int64_t>(static_cast<double>(delta) * mult);
    tv->tv_sec = static_cast<time_t>(virtUs / 1000000LL);
    tv->tv_usec = static_cast<suseconds_t>(virtUs % 1000000LL);
    return ret;
}

void patchGotTableForSym(uintptr_t loadBias, const Elf64_Rela* relas, size_t count,
                         const Elf64_Sym* symtab, const char* strtab, size_t strsz,
                         int& hookedCount) {
    if (!relas || !symtab || !strtab || count == 0) return;
    for (size_t i = 0; i < count; i++) {
        uint32_t rtype = ELF64_R_TYPE(relas[i].r_info);
        if (rtype != R_AARCH64_JUMP_SLOT && rtype != R_AARCH64_GLOB_DAT) continue;
        uint32_t symIdx = ELF64_R_SYM(relas[i].r_info);
        uint32_t nameOff = symtab[symIdx].st_name;
        if (strsz > 0 && nameOff >= strsz) continue;
        const char* symName = strtab + nameOff;
        void* replacement = nullptr;
        if (std::strcmp(symName, "clock_gettime") == 0) {
            replacement = reinterpret_cast<void*>(&hooked_clock_gettime);
        } else if (std::strcmp(symName, "gettimeofday") == 0) {
            replacement = reinterpret_cast<void*>(&hooked_gettimeofday);
        }
        if (!replacement) continue;

        uintptr_t slotAddr = loadBias + static_cast<uintptr_t>(relas[i].r_offset);
        void* origPtr = nullptr;
        if (!safeRead(slotAddr, &origPtr, sizeof(origPtr))) continue;
        if (origPtr == replacement) continue;

        if (mprotectWriteBytes(slotAddr, reinterpret_cast<const uint8_t*>(&replacement), sizeof(replacement))) {
            gGotHooks.push_back({slotAddr, origPtr});
            hookedCount++;
        }
    }
}

int speedPhdrCallback(struct dl_phdr_info* info, size_t, void* data) {
    if (!info || !info->dlpi_name || info->dlpi_name[0] == '\0') return 0;
    std::string full(info->dlpi_name);
    if (full.find(".so") == std::string::npos) return 0;
    if (full.find("/system/") == 0 || full.find("/apex/") == 0 || full.find("/vendor/") == 0) return 0;
    if (full.find("libdetormem") != std::string::npos) return 0;

    uintptr_t bias = static_cast<uintptr_t>(info->dlpi_addr);
    const Elf64_Dyn* dyn = nullptr;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = reinterpret_cast<const Elf64_Dyn*>(bias + info->dlpi_phdr[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return 0;

    const Elf64_Sym* symtab = nullptr;
    const char* strtab = nullptr;
    size_t strsz = 0;
    const Elf64_Rela* jmprel = nullptr;
    size_t pltrelsz = 0;
    const Elf64_Rela* rela = nullptr;
    size_t relasz = 0;

    for (const Elf64_Dyn* d = dyn; d->d_tag != DT_NULL; ++d) {
        if (d->d_tag == DT_SYMTAB) symtab = reinterpret_cast<const Elf64_Sym*>(d->d_un.d_ptr);
        else if (d->d_tag == DT_STRTAB) strtab = reinterpret_cast<const char*>(d->d_un.d_ptr);
        else if (d->d_tag == DT_STRSZ) strsz = static_cast<size_t>(d->d_un.d_val);
        else if (d->d_tag == DT_JMPREL) jmprel = reinterpret_cast<const Elf64_Rela*>(d->d_un.d_ptr);
        else if (d->d_tag == DT_PLTRELSZ) pltrelsz = static_cast<size_t>(d->d_un.d_val);
        else if (d->d_tag == DT_RELA) rela = reinterpret_cast<const Elf64_Rela*>(d->d_un.d_ptr);
        else if (d->d_tag == DT_RELASZ) relasz = static_cast<size_t>(d->d_un.d_val);
    }

    int* hookedCount = reinterpret_cast<int*>(data);
    if (jmprel && pltrelsz >= sizeof(Elf64_Rela)) {
        patchGotTableForSym(bias, jmprel, pltrelsz / sizeof(Elf64_Rela), symtab, strtab, strsz, *hookedCount);
    }
    if (rela && relasz >= sizeof(Elf64_Rela)) {
        patchGotTableForSym(bias, rela, relasz / sizeof(Elf64_Rela), symtab, strtab, strsz, *hookedCount);
    }
    return 0;
}

void reanchorClocks(double oldMult) {
    // Freeze virtual clock at current timestamp before changing speed multiplier
    struct timespec ts;
    for (auto& kv : gClockRealBase) {
        if (clock_gettime(static_cast<clockid_t>(kv.first), &ts) == 0) {
            int64_t nowNs = static_cast<int64_t>(ts.tv_sec) * 1000000000LL + static_cast<int64_t>(ts.tv_nsec);
            int64_t delta = nowNs - kv.second;
            if (delta < 0) delta = 0;
            gClockVirtBase[kv.first] += static_cast<int64_t>(static_cast<double>(delta) * oldMult);
            kv.second = nowNs;
        }
    }
    struct timeval tv;
    if (gTodRealBaseUs != 0 && gettimeofday(&tv, nullptr) == 0) {
        int64_t nowUs = static_cast<int64_t>(tv.tv_sec) * 1000000LL + static_cast<int64_t>(tv.tv_usec);
        int64_t delta = nowUs - gTodRealBaseUs;
        if (delta < 0) delta = 0;
        gTodVirtBaseUs += static_cast<int64_t>(static_cast<double>(delta) * oldMult);
        gTodRealBaseUs = nowUs;
    }
}

std::vector<uint8_t> parseHexString(const std::string& hex) {
    std::vector<uint8_t> out;
    std::string clean;
    clean.reserve(hex.size());
    for (char c : hex) {
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
            clean.push_back(c);
        }
    }
    if (clean.size() < 2 || (clean.size() % 2) != 0) return out;
    for (size_t i = 0; i < clean.size(); i += 2) {
        unsigned int b = 0;
        std::sscanf(clean.c_str() + i, "%2x", &b);
        out.push_back(static_cast<uint8_t>(b & 0xFF));
    }
    return out;
}

std::string bytesToHexStr(const uint8_t* data, size_t len) {
    std::string out;
    char tmp[4];
    for (size_t i = 0; i < len; i++) {
        if (i > 0) out.push_back(' ');
        std::snprintf(tmp, sizeof(tmp), "%02X", data[i]);
        out += tmp;
    }
    return out;
}

bool isScannableRegion(const MemRegion& r) {
    if (!r.readable || !r.writable) return false;
    if (r.end <= r.start) return false;
    size_t sz = r.end - r.start;
    if (sz > 64 * 1024 * 1024) return false;
    if (r.name.find("libdetormem") != std::string::npos) return false;
    if (r.name.find("/dev/") == 0) return false;
    if (r.name.find("[vvar]") != std::string::npos || r.name.find("[vdso]") != std::string::npos) return false;
    if (r.name.find(".dex") != std::string::npos || r.name.find(".oat") != std::string::npos) return false;
    if (r.name.find(".art") != std::string::npos || r.name.find("/system/") == 0) return false;
    if (r.name.find("/apex/") == 0 || r.name.find("/vendor/") == 0) return false;
    return true;
}

size_t typeSize(int type) {
    return (type == TYPE_INT64 || type == TYPE_DOUBLE) ? 8 : 4;
}

bool parseValueRaw(int type, const std::string& str, uint64_t& outRaw) {
    outRaw = 0;
    try {
        if (type == TYPE_INT32) {
            int32_t v = static_cast<int32_t>(std::stoll(str));
            uint32_t u = 0;
            std::memcpy(&u, &v, 4);
            outRaw = u;
            return true;
        } else if (type == TYPE_FLOAT) {
            float v = std::stof(str);
            uint32_t u = 0;
            std::memcpy(&u, &v, 4);
            outRaw = u;
            return true;
        } else if (type == TYPE_INT64) {
            int64_t v = std::stoll(str);
            std::memcpy(&outRaw, &v, 8);
            return true;
        } else if (type == TYPE_DOUBLE) {
            double v = std::stod(str);
            std::memcpy(&outRaw, &v, 8);
            return true;
        }
    } catch (...) {
        return false;
    }
    return false;
}

bool matchExact(int type, uint64_t curRaw, uint64_t targetRaw) {
    if (type == TYPE_INT32) return static_cast<uint32_t>(curRaw) == static_cast<uint32_t>(targetRaw);
    if (type == TYPE_INT64) return curRaw == targetRaw;
    if (type == TYPE_FLOAT) {
        float a = 0.0f, b = 0.0f;
        uint32_t ua = static_cast<uint32_t>(curRaw), ub = static_cast<uint32_t>(targetRaw);
        std::memcpy(&a, &ua, 4); std::memcpy(&b, &ub, 4);
        if (std::isnan(a) || std::isinf(a)) return false;
        return std::fabs(a - b) <= 0.05f;
    }
    if (type == TYPE_DOUBLE) {
        double a = 0.0, b = 0.0;
        std::memcpy(&a, &curRaw, 8); std::memcpy(&b, &targetRaw, 8);
        if (std::isnan(a) || std::isinf(a)) return false;
        return std::fabs(a - b) <= 0.05;
    }
    return false;
}

int compareValues(int type, uint64_t curRaw, uint64_t prevRaw) {
    if (type == TYPE_INT32) {
        int32_t a = 0, b = 0;
        uint32_t ua = static_cast<uint32_t>(curRaw), ub = static_cast<uint32_t>(prevRaw);
        std::memcpy(&a, &ua, 4); std::memcpy(&b, &ub, 4);
        return (a > b) ? 1 : ((a < b) ? -1 : 0);
    } else if (type == TYPE_INT64) {
        int64_t a = 0, b = 0;
        std::memcpy(&a, &curRaw, 8); std::memcpy(&b, &prevRaw, 8);
        return (a > b) ? 1 : ((a < b) ? -1 : 0);
    } else if (type == TYPE_FLOAT) {
        float a = 0.0f, b = 0.0f;
        uint32_t ua = static_cast<uint32_t>(curRaw), ub = static_cast<uint32_t>(prevRaw);
        std::memcpy(&a, &ua, 4); std::memcpy(&b, &ub, 4);
        if (std::isnan(a) || std::isnan(b)) return 0;
        if (a > b + 0.0001f) return 1;
        if (a < b - 0.0001f) return -1;
        return 0;
    } else {
        double a = 0.0, b = 0.0;
        std::memcpy(&a, &curRaw, 8); std::memcpy(&b, &prevRaw, 8);
        if (std::isnan(a) || std::isnan(b)) return 0;
        if (a > b + 0.0001) return 1;
        if (a < b - 0.0001) return -1;
        return 0;
    }
}

std::string formatRawValue(int type, uint64_t raw) {
    char buf[64];
    if (type == TYPE_INT32) {
        int32_t v = 0; uint32_t u = static_cast<uint32_t>(raw);
        std::memcpy(&v, &u, 4);
        std::snprintf(buf, sizeof(buf), "%d", v);
    } else if (type == TYPE_FLOAT) {
        float v = 0.0f; uint32_t u = static_cast<uint32_t>(raw);
        std::memcpy(&v, &u, 4);
        std::snprintf(buf, sizeof(buf), "%.3f", v);
    } else if (type == TYPE_INT64) {
        int64_t v = 0; std::memcpy(&v, &raw, 8);
        std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(v));
    } else {
        double v = 0.0; std::memcpy(&v, &raw, 8);
        std::snprintf(buf, sizeof(buf), "%.3f", v);
    }
    return std::string(buf);
}

std::string resolveModuleOffset(uintptr_t addr, const std::vector<MemRegion>& maps) {
    for (size_t i = 0; i < maps.size(); i++) {
        if (addr >= maps[i].start && addr < maps[i].end) {
            std::string label = maps[i].name;
            uintptr_t base = maps[i].start;
            if (!label.empty() && label[0] == '/') {
                for (size_t j = 0; j <= i; j++) {
                    if (maps[j].name == label) { base = maps[j].start; break; }
                }
                label = shortLibName(label);
            } else if (label.empty()) {
                label = "anon";
            }
            char buf[128];
            std::snprintf(buf, sizeof(buf), "%s+0x%llX",
                          label.c_str(), static_cast<unsigned long long>(addr - base));
            return std::string(buf);
        }
    }
    return "heap";
}

void startFreezeThreadIfNeeded() {
    bool expected = false;
    if (gFreezeThreadRunning.compare_exchange_strong(expected, true)) {
        std::thread([]() {
            while (gFreezeThreadRunning.load()) {
                {
                    std::lock_guard<std::mutex> lock(gFreezeMutex);
                    for (const auto& fe : gFreezes) {
                        size_t sz = typeSize(fe.type);
                        safeWrite(fe.addr, &fe.rawVal, sz);
                    }
                }
                usleep(60000);
            }
        }).detach();
    }
}

std::string jstrToStd(JNIEnv* env, jstring js) {
    if (!js) return "";
    const char* c = env->GetStringUTFChars(js, nullptr);
    std::string out(c ? c : "");
    if (c) env->ReleaseStringUTFChars(js, c);
    return out;
}

} // namespace

extern "C" {

// ==================== v6.1/v7.2 LIVE MOD MENU + SPEEDHACK ENGINE ====================

JNIEXPORT jboolean JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeIsLibLoaded(JNIEnv* env, jclass, jstring libName) {
    return (findLibraryLoadBias(jstrToStd(env, libName)) != 0) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeReadBytesHex(JNIEnv* env, jclass, jstring libName, jlong vaddrOffset, jint len) {
    uintptr_t bias = findLibraryLoadBias(jstrToStd(env, libName));
    if (bias == 0) return env->NewStringUTF("");
    int safeLen = (len < 1) ? 4 : ((len > 64) ? 64 : len);
    std::vector<uint8_t> buf(static_cast<size_t>(safeLen), 0);
    if (!safeRead(bias + static_cast<uintptr_t>(vaddrOffset), buf.data(), buf.size())) {
        return env->NewStringUTF("");
    }
    return env->NewStringUTF(bytesToHexStr(buf.data(), buf.size()).c_str());
}

JNIEXPORT jstring JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeTogglePatch(
        JNIEnv* env, jclass, jstring jLibName, jlong vaddrOffset, jstring jPatchHex, jstring jOrigHex, jboolean enable
) {
    std::lock_guard<std::mutex> lock(gPatchMutex);
    std::string libName = jstrToStd(env, jLibName);
    uintptr_t bias = findLibraryLoadBias(libName);
    if (bias == 0) return env->NewStringUTF(("ERR|Library not loaded yet: " + libName).c_str());

    uintptr_t targetAddr = bias + static_cast<uintptr_t>(vaddrOffset);
    std::vector<uint8_t> patchBytes = parseHexString(jstrToStd(env, jPatchHex));
    if (patchBytes.empty()) return env->NewStringUTF("ERR|Invalid patch hex bytes");

    std::vector<uint8_t> liveBytes(patchBytes.size(), 0);
    if (!safeRead(targetAddr, liveBytes.data(), liveBytes.size())) {
        return env->NewStringUTF("ERR|Target offset unreadable in RAM");
    }

    if (enable) {
        if (gSavedOrigBytes.find(targetAddr) == gSavedOrigBytes.end()) {
            gSavedOrigBytes[targetAddr] = liveBytes;
        }
        if (!mprotectWriteBytes(targetAddr, patchBytes.data(), patchBytes.size())) {
            return env->NewStringUTF("ERR|mprotect failed (SELinux/W^X)");
        }
        char msg[160];
        std::snprintf(msg, sizeof(msg), "OK|ON @ 0x%llX (%s)",
                      static_cast<unsigned long long>(vaddrOffset),
                      bytesToHexStr(patchBytes.data(), patchBytes.size()).c_str());
        return env->NewStringUTF(msg);
    } else {
        std::vector<uint8_t> restore;
        auto it = gSavedOrigBytes.find(targetAddr);
        if (it != gSavedOrigBytes.end() && it->second.size() == patchBytes.size()) {
            restore = it->second;
        } else {
            restore = parseHexString(jstrToStd(env, jOrigHex));
        }
        if (restore.empty()) return env->NewStringUTF("ERR|Original bytes unavailable to restore");
        if (!mprotectWriteBytes(targetAddr, restore.data(), restore.size())) {
            return env->NewStringUTF("ERR|mprotect restore failed");
        }
        char msg[160];
        std::snprintf(msg, sizeof(msg), "OK|OFF Restored @ 0x%llX (%s)",
                      static_cast<unsigned long long>(vaddrOffset),
                      bytesToHexStr(restore.data(), restore.size()).c_str());
        return env->NewStringUTF(msg);
    }
}

JNIEXPORT jstring JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeSetSpeedHack(JNIEnv* env, jclass, jfloat mult) {
    double clamped = static_cast<double>(mult);
    if (clamped < 0.25) clamped = 0.25;
    if (clamped > 10.0) clamped = 10.0;

    std::lock_guard<std::mutex> lock(gSpeedMutex);
    int newlyHooked = 0;
    if (!gSpeedHooksInstalled && std::fabs(clamped - 1.0) >= 0.001) {
        dl_iterate_phdr(speedPhdrCallback, &newlyHooked);
        gSpeedHooksInstalled = true;
    }
    double oldMult = gSpeedMult.load(std::memory_order_relaxed);
    reanchorClocks(oldMult);
    gSpeedMult.store(clamped, std::memory_order_relaxed);

    char msg[128];
    std::snprintf(msg, sizeof(msg), "OK|Speed %.2fx (hooks=%zu)", clamped, gGotHooks.size());
    return env->NewStringUTF(msg);
}

// ==================== v7.2 PRO RAM SCANNER, XOR SCANNER, STRUCT & .SO DUMPER ====================

JNIEXPORT jint JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeScanExact(JNIEnv* env, jclass, jint type, jstring valStr) {
    std::string s = jstrToStd(env, valStr);
    uint64_t targetRaw = 0;
    if (!parseValueRaw(type, s, targetRaw)) return -1;

    std::lock_guard<std::mutex> lock(gScanMutex);
    gHits.clear();
    gCurrentType = type;

    const size_t sz = typeSize(type);
    const size_t MAX_HITS = 200000;
    std::vector<MemRegion> maps = parseSelfMaps();
    std::vector<uint8_t> pageBuf(4096);

    for (const auto& reg : maps) {
        if (!isScannableRegion(reg)) continue;
        for (uintptr_t page = reg.start; page < reg.end; page += 4096) {
            size_t toRead = (reg.end - page < 4096) ? (reg.end - page) : 4096;
            if (toRead < sz) continue;
            if (!safeRead(page, pageBuf.data(), toRead)) continue;
            for (size_t off = 0; off + sz <= toRead; off += 4) {
                uint64_t curRaw = 0;
                std::memcpy(&curRaw, pageBuf.data() + off, sz);
                if (matchExact(type, curRaw, targetRaw)) {
                    gHits.push_back({page + off, curRaw});
                    if (gHits.size() >= MAX_HITS) return static_cast<jint>(gHits.size());
                }
            }
        }
    }
    return static_cast<jint>(gHits.size());
}

// Unity ACTk ObscuredInt XOR Scanner: finds adjacent (key, hiddenValue) where key != 0 && (key ^ hiddenValue) == target!
JNIEXPORT jint JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeScanXorInt(JNIEnv*, jclass, jint targetVal) {
    std::lock_guard<std::mutex> lock(gScanMutex);
    gHits.clear();
    gCurrentType = TYPE_INT32;

    uint32_t want = static_cast<uint32_t>(targetVal);
    const size_t MAX_HITS = 120000;
    std::vector<MemRegion> maps = parseSelfMaps();
    std::vector<uint8_t> pageBuf(4096);

    for (const auto& reg : maps) {
        if (!isScannableRegion(reg)) continue;
        for (uintptr_t page = reg.start; page < reg.end; page += 4096) {
            size_t toRead = (reg.end - page < 4096) ? (reg.end - page) : 4096;
            if (toRead < 8) continue;
            if (!safeRead(page, pageBuf.data(), toRead)) continue;
            for (size_t off = 0; off + 8 <= toRead; off += 4) {
                uint32_t key = 0, hidden = 0;
                std::memcpy(&key, pageBuf.data() + off, 4);
                std::memcpy(&hidden, pageBuf.data() + off + 4, 4);
                if (key > 1000 && key < 0x7FFFFFFF && (key ^ hidden) == want) {
                    // Store address of hiddenValue (key sits at addr - 4)
                    gHits.push_back({page + off + 4, static_cast<uint64_t>(hidden)});
                    if (gHits.size() >= MAX_HITS) return static_cast<jint>(gHits.size());
                }
            }
        }
    }
    return static_cast<jint>(gHits.size());
}

JNIEXPORT jint JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeScanUnknownInit(JNIEnv*, jclass, jint type) {
    std::lock_guard<std::mutex> lock(gScanMutex);
    gHits.clear();
    gCurrentType = type;

    const size_t sz = typeSize(type);
    const size_t MAX_HITS = 250000;
    std::vector<MemRegion> maps = parseSelfMaps();
    std::vector<uint8_t> pageBuf(4096);

    for (const auto& reg : maps) {
        if (!isScannableRegion(reg)) continue;
        bool isGameSo = (reg.name.find(".so") != std::string::npos);
        bool isHeap = reg.name.empty() || reg.name.find("malloc") != std::string::npos || reg.name.find("[heap]") != std::string::npos;
        if (!isGameSo && !isHeap) continue;

        for (uintptr_t page = reg.start; page < reg.end; page += 4096) {
            size_t toRead = (reg.end - page < 4096) ? (reg.end - page) : 4096;
            if (toRead < sz) continue;
            if (!safeRead(page, pageBuf.data(), toRead)) continue;
            for (size_t off = 0; off + sz <= toRead; off += 4) {
                uint64_t curRaw = 0;
                std::memcpy(&curRaw, pageBuf.data() + off, sz);
                if (curRaw == 0) continue;
                if (type == TYPE_FLOAT) {
                    float f = 0.0f; uint32_t u = static_cast<uint32_t>(curRaw);
                    std::memcpy(&f, &u, 4);
                    if (std::isnan(f) || std::isinf(f) || std::fabs(f) < 0.001f || std::fabs(f) > 1e7f) continue;
                }
                gHits.push_back({page + off, curRaw});
                if (gHits.size() >= MAX_HITS) return static_cast<jint>(gHits.size());
            }
        }
    }
    return static_cast<jint>(gHits.size());
}

JNIEXPORT jint JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeRefine(JNIEnv* env, jclass, jint mode, jstring valStr) {
    std::string s = jstrToStd(env, valStr);
    uint64_t targetRaw = 0;
    if (mode == 0 && !parseValueRaw(gCurrentType, s, targetRaw)) return -1;

    std::lock_guard<std::mutex> lock(gScanMutex);
    const size_t sz = typeSize(gCurrentType);
    std::vector<ScanHit> nextHits;
    nextHits.reserve(gHits.size() / 4 + 16);

    for (const auto& hit : gHits) {
        uint64_t curRaw = 0;
        if (!safeRead(hit.addr, &curRaw, sz)) continue;
        bool keep = false;
        if (mode == 0) {
            keep = matchExact(gCurrentType, curRaw, targetRaw);
        } else if (mode == 5) {
            // XOR refine: check (prevKey ^ curHidden) == targetInt
            uint32_t key = 0;
            if (hit.addr >= 4 && safeRead(hit.addr - 4, &key, 4)) {
                int32_t want = static_cast<int32_t>(std::strtoll(s.c_str(), nullptr, 10));
                keep = ((key ^ static_cast<uint32_t>(curRaw)) == static_cast<uint32_t>(want));
            }
        } else {
            int cmp = compareValues(gCurrentType, curRaw, hit.lastRaw);
            if (mode == 1) keep = (cmp > 0);
            else if (mode == 2) keep = (cmp < 0);
            else if (mode == 3) keep = (cmp != 0);
            else if (mode == 4) keep = (cmp == 0);
        }
        if (keep) nextHits.push_back({hit.addr, curRaw});
    }
    gHits.swap(nextHits);
    return static_cast<jint>(gHits.size());
}

JNIEXPORT jobjectArray JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeGetResults(JNIEnv* env, jclass, jint maxCount) {
    std::lock_guard<std::mutex> lock(gScanMutex);
    size_t count = gHits.size();
    if (maxCount > 0 && count > static_cast<size_t>(maxCount)) count = static_cast<size_t>(maxCount);

    std::vector<MemRegion> maps = parseSelfMaps();
    const size_t sz = typeSize(gCurrentType);

    jclass strCls = env->FindClass("java/lang/String");
    jobjectArray arr = env->NewObjectArray(static_cast<jsize>(count), strCls, nullptr);
    for (size_t i = 0; i < count; i++) {
        uint64_t curRaw = gHits[i].lastRaw;
        safeRead(gHits[i].addr, &curRaw, sz);
        std::string val = formatRawValue(gCurrentType, curRaw);
        std::string mod = resolveModuleOffset(gHits[i].addr, maps);
        char line[256];
        std::snprintf(line, sizeof(line), "0x%llX|%s|%s",
                      static_cast<unsigned long long>(gHits[i].addr), val.c_str(), mod.c_str());
        env->SetObjectArrayElement(arr, static_cast<jsize>(i), env->NewStringUTF(line));
    }
    return arr;
}

JNIEXPORT jboolean JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeWriteValue(JNIEnv* env, jclass, jlong addr, jint type, jstring valStr) {
    uint64_t raw = 0;
    if (!parseValueRaw(type, jstrToStd(env, valStr), raw)) return JNI_FALSE;
    return safeWrite(static_cast<uintptr_t>(addr), &raw, typeSize(type)) ? JNI_TRUE : JNI_FALSE;
}

// Writes XOR-encrypted value to ObscuredInt hidden slot using adjacent key at (addr - 4)!
JNIEXPORT jboolean JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeWriteXorInt(JNIEnv*, jclass, jlong addr, jint newVal) {
    uintptr_t a = static_cast<uintptr_t>(addr);
    if (a < 0x10004) return JNI_FALSE;
    uint32_t key = 0;
    if (!safeRead(a - 4, &key, 4)) return JNI_FALSE;
    uint32_t encoded = key ^ static_cast<uint32_t>(newVal);
    return safeWrite(a, &encoded, 4) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jint JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeWriteAllResults(JNIEnv* env, jclass, jstring valStr, jint maxApply) {
    uint64_t raw = 0;
    std::lock_guard<std::mutex> lock(gScanMutex);
    if (!parseValueRaw(gCurrentType, jstrToStd(env, valStr), raw)) return 0;
    size_t sz = typeSize(gCurrentType);
    int limit = (maxApply > 0) ? maxApply : 50;
    int written = 0;
    for (size_t i = 0; i < gHits.size() && written < limit; i++) {
        if (safeWrite(gHits[i].addr, &raw, sz)) written++;
    }
    return written;
}

JNIEXPORT jint JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeFreezeAllResults(JNIEnv* env, jclass, jstring valStr, jint maxApply) {
    uint64_t raw = 0;
    std::vector<uintptr_t> addrs;
    int curType = TYPE_INT32;
    {
        std::lock_guard<std::mutex> lock(gScanMutex);
        curType = gCurrentType;
        if (!parseValueRaw(curType, jstrToStd(env, valStr), raw)) return 0;
        int limit = (maxApply > 0) ? maxApply : 30;
        for (size_t i = 0; i < gHits.size() && static_cast<int>(addrs.size()) < limit; i++) {
            addrs.push_back(gHits[i].addr);
        }
    }
    std::lock_guard<std::mutex> fl(gFreezeMutex);
    size_t sz = typeSize(curType);
    for (uintptr_t target : addrs) {
        for (auto it = gFreezes.begin(); it != gFreezes.end(); ) {
            if (it->addr == target) it = gFreezes.erase(it);
            else ++it;
        }
        safeWrite(target, &raw, sz);
        gFreezes.push_back({target, curType, raw});
    }
    if (!gFreezes.empty()) startFreezeThreadIfNeeded();
    return static_cast<jint>(addrs.size());
}

JNIEXPORT jint JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeSetFreeze(JNIEnv* env, jclass, jlong addr, jint type, jstring valStr, jboolean freeze) {
    std::lock_guard<std::mutex> lock(gFreezeMutex);
    uintptr_t target = static_cast<uintptr_t>(addr);
    for (auto it = gFreezes.begin(); it != gFreezes.end(); ) {
        if (it->addr == target) it = gFreezes.erase(it);
        else ++it;
    }
    if (freeze) {
        uint64_t raw = 0;
        if (parseValueRaw(type, jstrToStd(env, valStr), raw)) {
            safeWrite(target, &raw, typeSize(type));
            gFreezes.push_back({target, type, raw});
            startFreezeThreadIfNeeded();
        }
    }
    return static_cast<jint>(gFreezes.size());
}

JNIEXPORT jstring JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeStructInspect(JNIEnv* env, jclass, jlong baseAddr, jint slotCount) {
    int count = (slotCount < 8) ? 8 : ((slotCount > 64) ? 64 : slotCount);
    uintptr_t base = static_cast<uintptr_t>(baseAddr) & ~3ULL;
    std::vector<uint8_t> buf(static_cast<size_t>(count) * 4, 0);
    if (!safeRead(base, buf.data(), buf.size())) {
        return env->NewStringUTF("Cannot read nearby struct memory");
    }
    std::ostringstream oss;
    char line[128];
    oss << "Struct Explorer @ 0x" << std::hex << static_cast<unsigned long long>(base) << std::dec << "\n";
    oss << "OFF   | INT32       | FLOAT\n";
    oss << "------+-------------+--------------\n";
    for (int i = 0; i < count; i++) {
        int32_t iv = 0;
        float fv = 0.0f;
        std::memcpy(&iv, buf.data() + i * 4, 4);
        std::memcpy(&fv, buf.data() + i * 4, 4);
        if (std::isnan(fv) || std::isinf(fv) || std::fabs(fv) > 1e9f) {
            std::snprintf(line, sizeof(line), "+0x%02X | %-11d | (non-float)\n", i * 4, iv);
        } else {
            std::snprintf(line, sizeof(line), "+0x%02X | %-11d | %.3f\n", i * 4, iv, fv);
        }
        oss << line;
    }
    return env->NewStringUTF(oss.str().c_str());
}

JNIEXPORT jstring JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeDumpLibToFile(JNIEnv* env, jclass, jstring jLibName, jstring jOutPath) {
    std::string shortName = shortLibName(jstrToStd(env, jLibName));
    std::string outPath = jstrToStd(env, jOutPath);
    if (shortName.empty() || outPath.empty()) return env->NewStringUTF("ERR|Invalid args");

    std::vector<MemRegion> maps = parseSelfMaps();
    uintptr_t minStart = ~static_cast<uintptr_t>(0);
    uintptr_t maxEnd = 0;
    for (const auto& r : maps) {
        if (!r.name.empty() && r.name.find(shortName) != std::string::npos && r.readable) {
            if (r.start < minStart) minStart = r.start;
            if (r.end > maxEnd) maxEnd = r.end;
        }
    }
    if (maxEnd <= minStart || (maxEnd - minStart) > 200ULL * 1024ULL * 1024ULL) {
        return env->NewStringUTF("ERR|Library mapping not found or > 200MB");
    }

    FILE* fp = std::fopen(outPath.c_str(), "wb");
    if (!fp) return env->NewStringUTF(("ERR|Cannot open output: " + outPath).c_str());

    size_t totalBytes = static_cast<size_t>(maxEnd - minStart);
    std::vector<uint8_t> pageBuf(4096);
    std::vector<uint8_t> zeroBuf(4096, 0);
    size_t written = 0;
    for (uintptr_t p = minStart; p < maxEnd; p += 4096) {
        size_t chunk = (maxEnd - p < 4096) ? static_cast<size_t>(maxEnd - p) : 4096;
        if (safeRead(p, pageBuf.data(), chunk)) {
            std::fwrite(pageBuf.data(), 1, chunk, fp);
        } else {
            std::fwrite(zeroBuf.data(), 1, chunk, fp);
        }
        written += chunk;
    }
    std::fclose(fp);

    char msg[256];
    std::snprintf(msg, sizeof(msg), "OK|Dumped %s (%zu KB) -> %s",
                  shortName.c_str(), totalBytes / 1024, outPath.c_str());
    return env->NewStringUTF(msg);
}

JNIEXPORT jstring JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeHexDump(JNIEnv* env, jclass, jlong addr, jint length) {
    int len = (length < 16) ? 16 : ((length > 256) ? 256 : length);
    std::vector<uint8_t> buf(static_cast<size_t>(len), 0);
    if (!safeRead(static_cast<uintptr_t>(addr), buf.data(), buf.size())) {
        return env->NewStringUTF("Cannot read memory at address");
    }
    std::ostringstream oss;
    char tmp[64];
    for (int i = 0; i < len; i += 8) {
        std::snprintf(tmp, sizeof(tmp), "%08llX: ", static_cast<unsigned long long>(addr + i));
        oss << tmp;
        for (int j = 0; j < 8 && i + j < len; j++) {
            std::snprintf(tmp, sizeof(tmp), "%02X ", buf[i + j]);
            oss << tmp;
        }
        oss << "| ";
        for (int j = 0; j < 8 && i + j < len; j++) {
            uint8_t c = buf[i + j];
            oss << ((c >= 32 && c < 127) ? static_cast<char>(c) : '.');
        }
        oss << "\n";
    }
    return env->NewStringUTF(oss.str().c_str());
}

JNIEXPORT jobjectArray JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeGetLoadedLibs(JNIEnv* env, jclass) {
    PhdrListCtx listCtx;
    dl_iterate_phdr(phdrListCallback, &listCtx);
    jclass strCls = env->FindClass("java/lang/String");
    jobjectArray arr = env->NewObjectArray(static_cast<jsize>(listCtx.libs.size()), strCls, nullptr);
    for (size_t i = 0; i < listCtx.libs.size(); i++) {
        env->SetObjectArrayElement(arr, static_cast<jsize>(i), env->NewStringUTF(listCtx.libs[i].c_str()));
    }
    return arr;
}

JNIEXPORT void JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeReset(JNIEnv*, jclass) {
    std::lock_guard<std::mutex> lock(gScanMutex);
    gHits.clear();
}

JNIEXPORT void JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeClearFreezes(JNIEnv*, jclass) {
    std::lock_guard<std::mutex> lock(gFreezeMutex);
    gFreezes.clear();
}

} // extern "C"
