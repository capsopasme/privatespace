// Host stand-in for bionic: every property lives in $FAKESYS/props/<name>.
#pragma once
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct prop_info { char path[256]; };

inline uint32_t shim_serial(const prop_info* pi) {
    struct stat st{};
    stat(pi->path, &st);
    return static_cast<uint32_t>(st.st_ino * 31 + st.st_mtim.tv_nsec);
}
inline const prop_info* __system_property_find(const char* name) {
    static prop_info pi;
    snprintf(pi.path, sizeof(pi.path), "%s/props/%s", getenv("FAKESYS"), name);
    return access(pi.path, F_OK) == 0 ? &pi : nullptr;
}
inline void __system_property_read_callback(const prop_info* pi,
        void (*cb)(void*, const char*, const char*, uint32_t), void* cookie) {
    char v[92]{};
    const uint32_t serial = shim_serial(pi);
    if (FILE* f = fopen(pi->path, "r")) {
        if (!fgets(v, sizeof(v), f)) v[0] = '\0';
        fclose(f);
    }
    cb(cookie, "", v, serial);
}
inline bool __system_property_wait(const prop_info* pi, uint32_t old, uint32_t* now, const timespec*) {
    while ((*now = shim_serial(pi)) == old) usleep(10000);
    return true;
}
