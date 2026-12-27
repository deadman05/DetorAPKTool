#include <jni.h>
#include <android/log.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cmath>
#include <string>
#include <vector>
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

std::mutex gScanMutex;
std::mutex gPipeMutex;
std::mutex gFreezeMutex;

int gPipeFd[2] = {-1, -1};
int gCurrentType = TYPE_INT32;
std::vector<ScanHit> gHits;
std::vector<FreezeEntry> gFreezes;
std::atomic<bool> gFreezeThreadRunning(false);

void ensurePipe() {
    if (gPipeFd[0] == -1) {
        if (pipe(gPipeFd) != 0) {
            gPipeFd[0] = -1;
            gPipeFd[1] = -1;
        }
    }
}

// 100% SIGSEGV-safe in-process memory read via kernel pipe copy_from_user.
// Never crashes even if a page becomes unmapped mid-scan; chunked <= 4096 bytes so pipe never blocks.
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
        if (w <= 0) {
            return false;
        }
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
            if (consumed > 0 && static_cast<size_t>(consumed) < line.size()) {
                r.name = line.substr(consumed);
                while (!r.name.empty() && (r.name[0] == ' ' || r.name[0] == '\t')) r.name.erase(0, 1);
            }
            regions.push_back(r);
        }
    }
    return regions;
}

bool isScannableRegion(const MemRegion& r) {
    if (!r.readable || !r.writable) return false;
    if (r.end <= r.start) return false;
    size_t sz = r.end - r.start;
    if (sz > 64 * 1024 * 1024) return false; // skip huge GPU/ART 64MB+ maps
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
    if (type == TYPE_INT32) {
        return static_cast<uint32_t>(curRaw) == static_cast<uint32_t>(targetRaw);
    } else if (type == TYPE_INT64) {
        return curRaw == targetRaw;
    } else if (type == TYPE_FLOAT) {
        float a = 0.0f, b = 0.0f;
        uint32_t ua = static_cast<uint32_t>(curRaw);
        uint32_t ub = static_cast<uint32_t>(targetRaw);
        std::memcpy(&a, &ua, 4);
        std::memcpy(&b, &ub, 4);
        if (std::isnan(a) || std::isinf(a)) return false;
        return std::fabs(a - b) <= 0.05f;
    } else if (type == TYPE_DOUBLE) {
        double a = 0.0, b = 0.0;
        std::memcpy(&a, &curRaw, 8);
        std::memcpy(&b, &targetRaw, 8);
        if (std::isnan(a) || std::isinf(a)) return false;
        return std::fabs(a - b) <= 0.05;
    }
    return false;
}

int compareValues(int type, uint64_t curRaw, uint64_t prevRaw) {
    if (type == TYPE_INT32) {
        int32_t a = 0, b = 0;
        uint32_t ua = static_cast<uint32_t>(curRaw), ub = static_cast<uint32_t>(prevRaw);
        std::memcpy(&a, &ua, 4);
        std::memcpy(&b, &ub, 4);
        return (a > b) ? 1 : ((a < b) ? -1 : 0);
    } else if (type == TYPE_INT64) {
        int64_t a = 0, b = 0;
        std::memcpy(&a, &curRaw, 8);
        std::memcpy(&b, &prevRaw, 8);
        return (a > b) ? 1 : ((a < b) ? -1 : 0);
    } else if (type == TYPE_FLOAT) {
        float a = 0.0f, b = 0.0f;
        uint32_t ua = static_cast<uint32_t>(curRaw), ub = static_cast<uint32_t>(prevRaw);
        std::memcpy(&a, &ua, 4);
        std::memcpy(&b, &ub, 4);
        if (std::isnan(a) || std::isnan(b)) return 0;
        if (a > b + 0.0001f) return 1;
        if (a < b - 0.0001f) return -1;
        return 0;
    } else {
        double a = 0.0, b = 0.0;
        std::memcpy(&a, &curRaw, 8);
        std::memcpy(&b, &prevRaw, 8);
        if (std::isnan(a) || std::isnan(b)) return 0;
        if (a > b + 0.0001) return 1;
        if (a < b - 0.0001) return -1;
        return 0;
    }
}

std::string formatRawValue(int type, uint64_t raw) {
    char buf[64];
    if (type == TYPE_INT32) {
        int32_t v = 0;
        uint32_t u = static_cast<uint32_t>(raw);
        std::memcpy(&v, &u, 4);
        std::snprintf(buf, sizeof(buf), "%d", v);
    } else if (type == TYPE_FLOAT) {
        float v = 0.0f;
        uint32_t u = static_cast<uint32_t>(raw);
        std::memcpy(&v, &u, 4);
        std::snprintf(buf, sizeof(buf), "%.3f", v);
    } else if (type == TYPE_INT64) {
        int64_t v = 0;
        std::memcpy(&v, &raw, 8);
        std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(v));
    } else {
        double v = 0.0;
        std::memcpy(&v, &raw, 8);
        std::snprintf(buf, sizeof(buf), "%.3f", v);
    }
    return std::string(buf);
}

std::string resolveModuleOffset(uintptr_t addr, const std::vector<MemRegion>& maps) {
    // Find first region belonging to the same named .so to get true module base!
    for (size_t i = 0; i < maps.size(); i++) {
        if (addr >= maps[i].start && addr < maps[i].end) {
            std::string label = maps[i].name;
            uintptr_t base = maps[i].start;
            if (!label.empty() && label[0] == '/') {
                for (size_t j = 0; j <= i; j++) {
                    if (maps[j].name == label) {
                        base = maps[j].start;
                        break;
                    }
                }
                size_t slash = label.find_last_of('/');
                if (slash != std::string::npos) label = label.substr(slash + 1);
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
                usleep(60000); // 60ms refresh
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

JNIEXPORT jint JNICALL
Java_com_detorlab_sigkill_DetorMemNative_nativeScanExact(JNIEnv* env, jclass, jint type, jstring valStr) {
    std::string s = jstrToStd(env, valStr);
    uint64_t targetRaw = 0;
    if (!parseValueRaw(type, s, targetRaw)) return -1;

    std::lock_guard<std::mutex> lock(gScanMutex);
    gHits.clear();
    gCurrentType = type;

    const size_t sz = typeSize(type);
    const size_t step = 4;
    const size_t MAX_HITS = 200000;
    std::vector<MemRegion> maps = parseSelfMaps();
    std::vector<uint8_t> pageBuf(4096);

    for (const auto& reg : maps) {
        if (!isScannableRegion(reg)) continue;
        for (uintptr_t page = reg.start; page < reg.end; page += 4096) {
            size_t toRead = (reg.end - page < 4096) ? (reg.end - page) : 4096;
            if (toRead < sz) continue;
            if (!safeRead(page, pageBuf.data(), toRead)) continue;
            for (size_t off = 0; off + sz <= toRead; off += step) {
                uint64_t curRaw = 0;
                std::memcpy(&curRaw, pageBuf.data() + off, sz);
                if (matchExact(type, curRaw, targetRaw)) {
                    gHits.push_back({page + off, curRaw});
                    if (gHits.size() >= MAX_HITS) {
                        return static_cast<jint>(gHits.size());
                    }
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

    // Prioritize game .so .data/.bss & anonymous heap allocations with non-zero plausible values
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
                    float f = 0.0f;
                    uint32_t u = static_cast<uint32_t>(curRaw);
                    std::memcpy(&f, &u, 4);
                    if (std::isnan(f) || std::isinf(f) || std::fabs(f) < 0.001f || std::fabs(f) > 1e7f) continue;
                }
                gHits.push_back({page + off, curRaw});
                if (gHits.size() >= MAX_HITS) {
                    return static_cast<jint>(gHits.size());
                }
            }
        }
    }
    return static_cast<jint>(gHits.size());
}

// mode: 0=Exact, 1=Increased, 2=Decreased, 3=Changed, 4=Unchanged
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
        } else {
            int cmp = compareValues(gCurrentType, curRaw, hit.lastRaw);
            if (mode == 1) keep = (cmp > 0);
            else if (mode == 2) keep = (cmp < 0);
            else if (mode == 3) keep = (cmp != 0);
            else if (mode == 4) keep = (cmp == 0);
        }
        if (keep) {
            nextHits.push_back({hit.addr, curRaw});
        }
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
Java_com_detorlab_sigkill_DetorMemNative_nativeHexDump(JNIEnv* env, jclass, jlong addr, jint length) {
    int len = (length < 16) ? 16 : ((length > 256) ? 256 : length);
    std::vector<uint8_t> buf(len, 0);
    if (!safeRead(static_cast<uintptr_t>(addr), buf.data(), len)) {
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
    std::vector<MemRegion> maps = parseSelfMaps();
    std::vector<std::string> libs;
    std::vector<std::string> seen;
    for (const auto& r : maps) {
        if (r.name.find(".so") == std::string::npos) continue;
        if (r.name.find("/system/") == 0 || r.name.find("/apex/") == 0 || r.name.find("/vendor/") == 0) continue;
        bool dup = false;
        for (const auto& s : seen) if (s == r.name) { dup = true; break; }
        if (dup) continue;
        seen.push_back(r.name);
        size_t slash = r.name.find_last_of('/');
        std::string shortName = (slash != std::string::npos) ? r.name.substr(slash + 1) : r.name;
        char line[192];
        std::snprintf(line, sizeof(line), "0x%llX | %s",
                      static_cast<unsigned long long>(r.start), shortName.c_str());
        libs.push_back(line);
    }
    jclass strCls = env->FindClass("java/lang/String");
    jobjectArray arr = env->NewObjectArray(static_cast<jsize>(libs.size()), strCls, nullptr);
    for (size_t i = 0; i < libs.size(); i++) {
        env->SetObjectArrayElement(arr, static_cast<jsize>(i), env->NewStringUTF(libs[i].c_str()));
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
