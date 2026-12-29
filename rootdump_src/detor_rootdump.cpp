#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cmath>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <fstream>
#include <sstream>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/uio.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#ifndef __NR_process_vm_readv
#define __NR_process_vm_readv 270
#endif
#ifndef __NR_process_vm_writev
#define __NR_process_vm_writev 271
#endif

namespace {

struct MapRegion {
    uintptr_t start;
    uintptr_t end;
    bool r;
    bool w;
    bool x;
    uint64_t offset;
    std::string path;
};

struct LibSpan {
    std::string shortName;
    std::string fullPath;
    uintptr_t base;
    uintptr_t end;
};

std::string getShortName(const std::string& p) {
    size_t sl = p.find_last_of('/');
    return (sl != std::string::npos) ? p.substr(sl + 1) : p;
}

bool isSystemPath(const std::string& p) {
    return p.find("/system/") == 0 || p.find("/apex/") == 0 || p.find("/vendor/") == 0
        || p.find("/product/") == 0 || p.find("/system_ext/") == 0;
}

std::string readProcCmdline(pid_t pid) {
    char pbuf[64];
    std::snprintf(pbuf, sizeof(pbuf), "/proc/%d/cmdline", static_cast<int>(pid));
    std::ifstream f(pbuf, std::ios::binary);
    if (!f.is_open()) return "";
    std::string cmd;
    std::getline(f, cmd, '\0');
    return cmd;
}

std::vector<MapRegion> parseMaps(pid_t pid) {
    std::vector<MapRegion> out;
    char pbuf[64];
    std::snprintf(pbuf, sizeof(pbuf), "/proc/%d/maps", static_cast<int>(pid));
    std::ifstream f(pbuf);
    std::string line;
    while (std::getline(f, line)) {
        unsigned long long s = 0, e = 0, off = 0;
        char perms[8] = {0};
        int consumed = 0;
        if (std::sscanf(line.c_str(), "%llx-%llx %7s %llx %*x:%*x %*u %n", &s, &e, perms, &off, &consumed) >= 4) {
            MapRegion mr;
            mr.start = static_cast<uintptr_t>(s);
            mr.end = static_cast<uintptr_t>(e);
            mr.r = (perms[0] == 'r');
            mr.w = (perms[1] == 'w');
            mr.x = (perms[2] == 'x');
            mr.offset = static_cast<uint64_t>(off);
            if (consumed > 0 && static_cast<size_t>(consumed) < line.size()) {
                mr.path = line.substr(consumed);
                while (!mr.path.empty() && (mr.path[0] == ' ' || mr.path[0] == '\t')) mr.path.erase(0, 1);
            }
            out.push_back(mr);
        }
    }
    return out;
}

std::vector<LibSpan> collectAppLibs(const std::vector<MapRegion>& maps) {
    std::map<std::string, LibSpan> byPath;
    for (const auto& m : maps) {
        if (m.path.empty() || m.path[0] != '/') continue;
        if (m.path.find(".so") == std::string::npos) continue;
        if (isSystemPath(m.path)) continue;
        auto it = byPath.find(m.path);
        if (it == byPath.end()) {
            LibSpan ls;
            ls.fullPath = m.path;
            ls.shortName = getShortName(m.path);
            ls.base = m.start;
            ls.end = m.end;
            byPath[m.path] = ls;
        } else {
            if (m.start < it->second.base) it->second.base = m.start;
            if (m.end > it->second.end) it->second.end = m.end;
        }
    }
    std::vector<LibSpan> list;
    for (const auto& kv : byPath) list.push_back(kv.second);
    std::sort(list.begin(), list.end(), [](const LibSpan& a, const LibSpan& b) {
        return (a.end - a.base) > (b.end - b.base);
    });
    return list;
}

std::string pickTopLibName(const std::vector<LibSpan>& libs) {
    if (libs.empty()) return "none";
    static const char* priority[] = {
        "libUE4.so", "libil2cpp.so", "libanogs.so", "libgame.so",
        "libUnreal.so", "libunity.so", "libgodot_android.so", "libmain.so"
    };
    for (const char* p : priority) {
        for (const auto& l : libs) {
            if (l.shortName == p) return l.shortName;
        }
    }
    return libs[0].shortName;
}

bool procMapsContain(pid_t pid, const std::string& needle) {
    char pbuf[64];
    std::snprintf(pbuf, sizeof(pbuf), "/proc/%d/maps", static_cast<int>(pid));
    std::ifstream f(pbuf);
    if (!f.is_open()) return false;
    std::string line;
    while (std::getline(f, line)) {
        if (line.find(needle) != std::string::npos) return true;
    }
    return false;
}

pid_t findPidByPackage(const std::string& pkg) {
    if (pkg.empty()) return -1;
    // 1. Direct numeric PID
    bool allDigits = true;
    for (char c : pkg) if (c < '0' || c > '9') { allDigits = false; break; }
    if (allDigits) return static_cast<pid_t>(std::atoi(pkg.c_str()));

    pid_t selfPid = getpid();
    pid_t parentPid = getppid();

    DIR* dir = opendir("/proc");
    if (!dir) return -1;

    pid_t exactPid = -1;
    pid_t subPid = -1;
    pid_t mapsPid = -1;
    struct dirent* ent;
    while ((ent = readdir(dir)) != nullptr) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        pid_t pid = static_cast<pid_t>(std::atoi(ent->d_name));
        if (pid <= 1 || pid == selfPid || pid == parentPid) continue;

        std::string cmd = readProcCmdline(pid);
        if (cmd.empty()) continue;
        if (cmd.find("detor_rootdump") != std::string::npos) continue;

        if (cmd == pkg) {
            exactPid = pid;
            break;
        }
        if (subPid < 0 && cmd.find(pkg) != std::string::npos) {
            subPid = pid;
        }
        // Virtual Space fallback: cmdline may be com.dualspace:p0 while maps has /com.tencent.iglite/
        if (mapsPid < 0 && procMapsContain(pid, pkg)) {
            mapsPid = pid;
        }
    }
    closedir(dir);

    if (exactPid > 0) return exactPid;
    if (subPid > 0) return subPid;
    return mapsPid;
}

ssize_t readRemoteMem(pid_t pid, int memFd, uintptr_t addr, void* buf, size_t len) {
    struct iovec local_iov{ buf, len };
    struct iovec remote_iov{ reinterpret_cast<void*>(addr), len };
    ssize_t n = static_cast<ssize_t>(syscall(__NR_process_vm_readv, pid, &local_iov, 1UL, &remote_iov, 1UL, 0UL));
    if (n > 0) return n;
    if (memFd >= 0) {
        return pread64(memFd, buf, len, static_cast<off64_t>(addr));
    }
    return -1;
}

ssize_t writeRemoteMem(pid_t pid, int memFd, uintptr_t addr, const void* buf, size_t len) {
    struct iovec local_iov{ const_cast<void*>(buf), len };
    struct iovec remote_iov{ reinterpret_cast<void*>(addr), len };
    ssize_t n = static_cast<ssize_t>(syscall(__NR_process_vm_writev, pid, &local_iov, 1UL, &remote_iov, 1UL, 0UL));
    if (n > 0) return n;
    if (memFd >= 0) {
        return pwrite64(memFd, buf, len, static_cast<off64_t>(addr));
    }
    return -1;
}

// Fixes ELF64 Program Headers in a memory-dumped .so so p_offset matches memory layout & strips broken section table
void fixDumpedElf64Header(std::vector<uint8_t>& buf) {
    if (buf.size() < 64) return;
    if (buf[0] != 0x7F || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F') return;
    if (buf[4] != 2) return; // ELF64 only

    uint64_t ePhoff = 0;
    uint16_t ePhentsize = 0, ePhnum = 0;
    std::memcpy(&ePhoff, buf.data() + 32, 8);
    std::memcpy(&ePhentsize, buf.data() + 54, 2);
    std::memcpy(&ePhnum, buf.data() + 56, 2);

    uint64_t zero64 = 0;
    uint16_t zero16 = 0;
    std::memcpy(buf.data() + 40, &zero64, 8); // e_shoff = 0
    std::memcpy(buf.data() + 60, &zero16, 2); // e_shnum = 0
    std::memcpy(buf.data() + 62, &zero16, 2); // e_shstrndx = 0

    if (ePhoff == 0 || ePhentsize < 56 || ePhnum == 0) return;

    uint64_t minLoadVaddr = ~0ULL;
    for (uint16_t i = 0; i < ePhnum; i++) {
        size_t pos = static_cast<size_t>(ePhoff + static_cast<uint64_t>(i) * ePhentsize);
        if (pos + 56 > buf.size()) break;
        uint32_t pType = 0;
        std::memcpy(&pType, buf.data() + pos, 4);
        if (pType == 1) { // PT_LOAD
            uint64_t pVaddr = 0;
            std::memcpy(&pVaddr, buf.data() + pos + 16, 8);
            if (pVaddr < minLoadVaddr) minLoadVaddr = pVaddr;
        }
    }
    if (minLoadVaddr == ~0ULL) minLoadVaddr = 0;

    for (uint16_t i = 0; i < ePhnum; i++) {
        size_t pos = static_cast<size_t>(ePhoff + static_cast<uint64_t>(i) * ePhentsize);
        if (pos + 56 > buf.size()) break;
        uint32_t pType = 0;
        std::memcpy(&pType, buf.data() + pos, 4);
        if (pType == 1 || pType == 2) { // PT_LOAD or PT_DYNAMIC
            uint64_t pVaddr = 0, pMemsz = 0;
            std::memcpy(&pVaddr, buf.data() + pos + 16, 8);
            std::memcpy(&pMemsz, buf.data() + pos + 40, 8);
            uint64_t newOff = (pVaddr >= minLoadVaddr) ? (pVaddr - minLoadVaddr) : pVaddr;
            if (newOff < buf.size()) {
                uint64_t maxAvail = buf.size() - newOff;
                uint64_t newFilesz = (pMemsz <= maxAvail) ? pMemsz : maxAvail;
                std::memcpy(buf.data() + pos + 8, &newOff, 8);     // p_offset
                std::memcpy(buf.data() + pos + 32, &newFilesz, 8); // p_filesz
            }
        }
    }
}

struct ProcEntry {
    pid_t pid;
    std::string cmdline;
    std::string topLib;
    size_t libCount;
};

int cmdProcs() {
    pid_t selfPid = getpid();
    pid_t parentPid = getppid();
    DIR* dir = opendir("/proc");
    if (!dir) {
        std::printf("ERR|Cannot open /proc\n");
        return 1;
    }
    std::vector<ProcEntry> list;
    struct dirent* ent;
    while ((ent = readdir(dir)) != nullptr) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        pid_t pid = static_cast<pid_t>(std::atoi(ent->d_name));
        if (pid <= 1 || pid == selfPid || pid == parentPid) continue;

        std::string cmd = readProcCmdline(pid);
        if (cmd.empty()) continue;
        if (cmd.find("detor_rootdump") != std::string::npos) continue;
        if (cmd.find("com.detorlab.apktool") != std::string::npos) continue;

        auto maps = parseMaps(pid);
        if (maps.empty()) continue; // Not readable by our UID
        auto libs = collectAppLibs(maps);
        if (getuid() == 0 && libs.empty()) continue; // Under Root, filter out kernel/system daemons with 0 app .so libs

        ProcEntry pe;
        pe.pid = pid;
        pe.cmdline = cmd;
        pe.topLib = pickTopLibName(libs);
        pe.libCount = libs.size();
        list.push_back(pe);
    }
    closedir(dir);

    std::sort(list.begin(), list.end(), [](const ProcEntry& a, const ProcEntry& b) {
        return a.libCount > b.libCount;
    });

    for (const auto& pe : list) {
        std::printf("PROC|%d|%s|%s|%zu\n",
                    static_cast<int>(pe.pid),
                    pe.cmdline.c_str(),
                    pe.topLib.c_str(),
                    pe.libCount);
    }
    std::printf("DONE|%zu\n", list.size());
    return 0;
}

int cmdLibs(const std::string& pkg) {
    pid_t pid = findPidByPackage(pkg);
    if (pid <= 0) {
        std::printf("ERR|Game process not running or hidden from UID %d: %s\n", static_cast<int>(getuid()), pkg.c_str());
        return 1;
    }
    auto maps = parseMaps(pid);
    if (maps.empty()) {
        std::printf("ERR|Cannot read /proc/%d/maps (different UID or blocked)\n", static_cast<int>(pid));
        return 1;
    }
    auto libs = collectAppLibs(maps);
    std::printf("PID|%d\n", static_cast<int>(pid));
    for (const auto& l : libs) {
        std::printf("LIB|0x%llX|0x%llX|%llu|%s|%s\n",
                    static_cast<unsigned long long>(l.base),
                    static_cast<unsigned long long>(l.end),
                    static_cast<unsigned long long>(l.end - l.base),
                    l.shortName.c_str(),
                    l.fullPath.c_str());
    }
    return 0;
}

int cmdDumpSo(const std::string& pkg, const std::string& libQuery, const std::string& outPath) {
    pid_t pid = findPidByPackage(pkg);
    if (pid <= 0) {
        std::printf("ERR|Game process not running: %s\n", pkg.c_str());
        return 1;
    }
    auto maps = parseMaps(pid);
    auto libs = collectAppLibs(maps);

    LibSpan target{};
    bool found = false;
    for (const auto& l : libs) {
        if (l.shortName == libQuery || l.fullPath.find(libQuery) != std::string::npos) {
            target = l;
            found = true;
            break;
        }
    }
    if (!found || target.end <= target.base) {
        std::printf("ERR|Library not loaded in PID %d: %s\n", static_cast<int>(pid), libQuery.c_str());
        return 1;
    }

    size_t totalSize = static_cast<size_t>(target.end - target.base);
    if (totalSize > 260UL * 1024UL * 1024UL) {
        std::printf("ERR|Span too large (%zu MB)\n", totalSize / (1024 * 1024));
        return 1;
    }

    char memPath[64];
    std::snprintf(memPath, sizeof(memPath), "/proc/%d/mem", static_cast<int>(pid));
    int memFd = open(memPath, O_RDONLY);

    std::vector<uint8_t> dumpBuf(totalSize, 0);
    size_t bytesReadTotal = 0;

    for (const auto& m : maps) {
        if (!m.r) continue;
        if (m.end <= target.base || m.start >= target.end) continue;
        uintptr_t s = std::max(m.start, target.base);
        uintptr_t e = std::min(m.end, target.end);
        for (uintptr_t page = s; page < e; page += 4096) {
            size_t chunk = (e - page < 4096) ? static_cast<size_t>(e - page) : 4096;
            size_t dstOff = static_cast<size_t>(page - target.base);
            if (dstOff + chunk > dumpBuf.size()) break;
            ssize_t n = readRemoteMem(pid, memFd, page, dumpBuf.data() + dstOff, chunk);
            if (n > 0) bytesReadTotal += static_cast<size_t>(n);
        }
    }
    if (memFd >= 0) close(memFd);

    if (bytesReadTotal < 64) {
        std::printf("ERR|Failed to read remote RAM (bytes=%zu)\n", bytesReadTotal);
        return 1;
    }

    fixDumpedElf64Header(dumpBuf);

    FILE* outF = std::fopen(outPath.c_str(), "wb");
    if (!outF) {
        std::printf("ERR|Cannot create output file: %s\n", outPath.c_str());
        return 1;
    }
    std::fwrite(dumpBuf.data(), 1, dumpBuf.size(), outF);
    std::fclose(outF);
    chmod(outPath.c_str(), 0666);

    std::printf("OK|DUMPED|%zu|%s|BASE=0x%llX|READ=%zu\n",
                dumpBuf.size(), outPath.c_str(),
                static_cast<unsigned long long>(target.base), bytesReadTotal);
    return 0;
}

int cmdDumpMeta(const std::string& pkg, const std::string& outPath) {
    pid_t pid = findPidByPackage(pkg);
    if (pid <= 0) {
        std::printf("ERR|Game process not running: %s\n", pkg.c_str());
        return 1;
    }
    auto maps = parseMaps(pid);
    char memPath[64];
    std::snprintf(memPath, sizeof(memPath), "/proc/%d/mem", static_cast<int>(pid));
    int memFd = open(memPath, O_RDONLY);

    uintptr_t foundAddr = 0;
    size_t foundSize = 0;
    int foundVer = 0;

    std::vector<uint8_t> pageBuf(4096);
    for (const auto& m : maps) {
        if (!m.r || m.x) continue;
        if (isSystemPath(m.path)) continue;
        size_t regSz = static_cast<size_t>(m.end - m.start);
        if (regSz < 4096 || regSz > 128UL * 1024UL * 1024UL) continue;

        for (uintptr_t page = m.start; page < m.end; page += 4096) {
            ssize_t n = readRemoteMem(pid, memFd, page, pageBuf.data(), 64);
            if (n < 64) continue;
            uint32_t magic = 0;
            int32_t ver = 0;
            std::memcpy(&magic, pageBuf.data(), 4);
            std::memcpy(&ver, pageBuf.data() + 4, 4);
            if (magic == 0xFAB11BAFU && ver >= 20 && ver <= 35) {
                int32_t maxEnd = 0;
                uint8_t hdr[256] = {0};
                if (readRemoteMem(pid, memFd, page, hdr, sizeof(hdr)) >= 200) {
                    for (int off = 8; off <= 240; off += 8) {
                        int32_t tOff = 0, tSz = 0;
                        std::memcpy(&tOff, hdr + off, 4);
                        std::memcpy(&tSz, hdr + off + 4, 4);
                        if (tOff > 0 && tSz >= 0 && tOff + tSz <= static_cast<int32_t>(m.end - page)) {
                            if (tOff + tSz > maxEnd) maxEnd = tOff + tSz;
                        }
                    }
                }
                foundAddr = page;
                foundVer = ver;
                foundSize = (maxEnd >= 4096) ? static_cast<size_t>(maxEnd) : static_cast<size_t>(m.end - page);
                break;
            }
        }
        if (foundAddr != 0) break;
    }

    if (foundAddr == 0 || foundSize == 0) {
        if (memFd >= 0) close(memFd);
        std::printf("ERR|Unity global-metadata.dat (0xFAB11BAF) not found in RAM\n");
        return 1;
    }

    std::vector<uint8_t> metaBuf(foundSize, 0);
    for (size_t off = 0; off < foundSize; off += 4096) {
        size_t chunk = (foundSize - off < 4096) ? (foundSize - off) : 4096;
        readRemoteMem(pid, memFd, foundAddr + off, metaBuf.data() + off, chunk);
    }
    if (memFd >= 0) close(memFd);

    FILE* outF = std::fopen(outPath.c_str(), "wb");
    if (!outF) {
        std::printf("ERR|Cannot create output file: %s\n", outPath.c_str());
        return 1;
    }
    std::fwrite(metaBuf.data(), 1, metaBuf.size(), outF);
    std::fclose(outF);
    chmod(outPath.c_str(), 0666);

    std::printf("OK|META|v%d|%zu|%s|ADDR=0x%llX\n",
                foundVer, metaBuf.size(), outPath.c_str(),
                static_cast<unsigned long long>(foundAddr));
    return 0;
}

int parseTypeStr(const std::string& ts) {
    if (ts == "flt" || ts == "float" || ts == "1") return 1;
    if (ts == "i64" || ts == "2") return 2;
    if (ts == "dbl" || ts == "double" || ts == "3") return 3;
    return 0;
}

bool parseVal(int type, const std::string& valStr, uint64_t& rawOut) {
    rawOut = 0;
    try {
        if (type == 0) { int32_t v = static_cast<int32_t>(std::stoll(valStr)); uint32_t u = 0; std::memcpy(&u, &v, 4); rawOut = u; return true; }
        if (type == 1) { float v = std::stof(valStr); uint32_t u = 0; std::memcpy(&u, &v, 4); rawOut = u; return true; }
        if (type == 2) { int64_t v = std::stoll(valStr); std::memcpy(&rawOut, &v, 8); return true; }
        if (type == 3) { double v = std::stod(valStr); std::memcpy(&rawOut, &v, 8); return true; }
    } catch (...) {}
    return false;
}

int cmdScan(const std::string& pkg, const std::string& typeStr, const std::string& valStr) {
    pid_t pid = findPidByPackage(pkg);
    if (pid <= 0) { std::printf("ERR|Game process not running: %s\n", pkg.c_str()); return 1; }
    int type = parseTypeStr(typeStr);
    uint64_t targetRaw = 0;
    if (!parseVal(type, valStr, targetRaw)) { std::printf("ERR|Invalid numeric value\n"); return 1; }
    size_t sz = (type == 2 || type == 3) ? 8 : 4;

    auto maps = parseMaps(pid);
    auto libs = collectAppLibs(maps);
    char memPath[64];
    std::snprintf(memPath, sizeof(memPath), "/proc/%d/mem", static_cast<int>(pid));
    int memFd = open(memPath, O_RDONLY);

    std::vector<uint8_t> pageBuf(4096);
    int hits = 0;
    const int MAX_PRINT = 60;

    for (const auto& m : maps) {
        if (!m.r || !m.w) continue;
        if (isSystemPath(m.path)) continue;
        if (m.path.find("/dev/") == 0 || m.path.find(".dex") != std::string::npos || m.path.find(".oat") != std::string::npos) continue;
        if (m.end - m.start > 64UL * 1024UL * 1024UL) continue;

        for (uintptr_t page = m.start; page < m.end; page += 4096) {
            size_t chunk = (m.end - page < 4096) ? static_cast<size_t>(m.end - page) : 4096;
            if (chunk < sz) continue;
            if (readRemoteMem(pid, memFd, page, pageBuf.data(), chunk) < static_cast<ssize_t>(sz)) continue;

            for (size_t off = 0; off + sz <= chunk; off += 4) {
                uint64_t cur = 0;
                std::memcpy(&cur, pageBuf.data() + off, sz);
                bool match = false;
                if (type == 0) match = (static_cast<uint32_t>(cur) == static_cast<uint32_t>(targetRaw));
                else if (type == 2) match = (cur == targetRaw);
                else if (type == 1) {
                    float a = 0, b = 0; uint32_t ua = static_cast<uint32_t>(cur), ub = static_cast<uint32_t>(targetRaw);
                    std::memcpy(&a, &ua, 4); std::memcpy(&b, &ub, 4);
                    match = (!std::isnan(a) && std::fabs(a - b) <= 0.05f);
                } else {
                    double a = 0, b = 0; std::memcpy(&a, &cur, 8); std::memcpy(&b, &targetRaw, 8);
                    match = (!std::isnan(a) && std::fabs(a - b) <= 0.05);
                }
                if (match) {
                    uintptr_t hitAddr = page + off;
                    std::string tag = m.path.empty() ? "anon" : getShortName(m.path);
                    for (const auto& l : libs) {
                        if (hitAddr >= l.base && hitAddr < l.end) {
                            char tb[128];
                            std::snprintf(tb, sizeof(tb), "%s+0x%llX", l.shortName.c_str(),
                                          static_cast<unsigned long long>(hitAddr - l.base));
                            tag = tb;
                            break;
                        }
                    }
                    std::printf("HIT|0x%llX|%s|%s\n",
                                static_cast<unsigned long long>(hitAddr), valStr.c_str(), tag.c_str());
                    if (++hits >= MAX_PRINT) {
                        if (memFd >= 0) close(memFd);
                        std::printf("DONE|%d\n", hits);
                        return 0;
                    }
                }
            }
        }
    }
    if (memFd >= 0) close(memFd);
    std::printf("DONE|%d\n", hits);
    return 0;
}

int cmdWrite(const std::string& pkg, const std::string& addrHex, const std::string& typeStr, const std::string& valStr) {
    pid_t pid = findPidByPackage(pkg);
    if (pid <= 0) { std::printf("ERR|Game process not running: %s\n", pkg.c_str()); return 1; }
    int type = parseTypeStr(typeStr);
    uint64_t raw = 0;
    if (!parseVal(type, valStr, raw)) { std::printf("ERR|Invalid value\n"); return 1; }
    uintptr_t addr = static_cast<uintptr_t>(std::strtoull(addrHex.c_str(), nullptr, 16));
    size_t sz = (type == 2 || type == 3) ? 8 : 4;

    char memPath[64];
    std::snprintf(memPath, sizeof(memPath), "/proc/%d/mem", static_cast<int>(pid));
    int memFd = open(memPath, O_RDWR);
    ssize_t w = writeRemoteMem(pid, memFd, addr, &raw, sz);
    if (memFd >= 0) close(memFd);
    if (w == static_cast<ssize_t>(sz)) {
        std::printf("OK|WRITTEN|0x%llX|%s\n", static_cast<unsigned long long>(addr), valStr.c_str());
        return 0;
    }
    std::printf("ERR|Write failed at 0x%llX\n", static_cast<unsigned long long>(addr));
    return 1;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::printf("ERR|Usage: detor_rootdump <check|procs|libs|dumpso|dumpmeta|scan|write> ...\n");
        return 1;
    }
    std::string cmd = argv[1];
    if (cmd == "check") {
        uid_t u = getuid();
        std::printf("OK|UID=%d|PID=%d|MODE=%s\n",
                    static_cast<int>(u), static_cast<int>(getpid()),
                    (u == 0) ? "ROOT" : "SAME_UID");
        return 0;
    }
    if (cmd == "procs") return cmdProcs();
    if (cmd == "libs" && argc >= 3) return cmdLibs(argv[2]);
    if (cmd == "dumpso" && argc >= 5) return cmdDumpSo(argv[2], argv[3], argv[4]);
    if (cmd == "dumpmeta" && argc >= 4) return cmdDumpMeta(argv[2], argv[3]);
    if (cmd == "scan" && argc >= 5) return cmdScan(argv[2], argv[3], argv[4]);
    if (cmd == "write" && argc >= 6) return cmdWrite(argv[2], argv[3], argv[4], argv[5]);
    std::printf("ERR|Invalid arguments for %s\n", cmd.c_str());
    return 1;
}
