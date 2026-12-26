// Sends /sys/power/wake_lock and wake_unlock to $FAKESYS/wakelocks, which the tests read back.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

int open(const char* path, int flags, ...) {
    static int (*real)(const char*, int, ...);
    if (!real) real = dlsym(RTLD_NEXT, "open");
    va_list ap;
    va_start(ap, flags);
    const mode_t mode = (flags & O_CREAT) ? va_arg(ap, mode_t) : 0;
    va_end(ap);
    if (strncmp(path, "/sys/power/wake_", 16) == 0) {
        char to[256];
        snprintf(to, sizeof(to), "%s/%s", getenv("FAKESYS"), path + 11);
        return real(to, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    }
    return real(path, flags, mode);
}
