#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <initializer_list>
#include <linux/input.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/timerfd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef KEY_SLEEP
#define KEY_SLEEP 142
#endif
#ifndef SYN_DROPPED
#define SYN_DROPPED 3
#endif

namespace {

constexpr const char* kPidPath = "/dev/privwatch.pid";
constexpr const char* kCtlLockPath = "/dev/privctl.lock";
constexpr const char* kActiveMarkPath = "/dev/.priv_active";
constexpr const char* kCfgPath = "/data/adb/privspace/config.conf";
constexpr const char* kModDir = "/data/adb/modules/privspace";
constexpr const char* kCtlPath = "/data/adb/modules/privspace/bin/privctl";
// Written by DisplayPowerController on every panel state change (android.view.Display.STATE_*).
constexpr const char* kScreenStateProp = "debug.tracing.screen_state";

constexpr int kChordHoldMs = 650;
// SessionGuardService owns screen-off locking. privwatch only steps in when the session is still
// active this long after the moment the service should have locked it.
constexpr int kGuardGraceMs = 2500;
constexpr int kBusyRetryMs = 2000;
constexpr int kMaxBusyRounds = 15; // privctl bounds its own runtime, 30 s is longer than any lock
// privctl reports success with SIGUSR2. Without it, look again and retry: three times right away with
// the SoC kept awake, then a few more times far apart, so a slot that will not lock costs nothing.
constexpr int kVerifyMs = 5000;
constexpr int kFastAttempts = 3;
constexpr int kSlowRetryMs = 600000;
constexpr int kMaxAttempts = 9;
constexpr int kDumpTimeoutMs = 4000;
constexpr int kMaxSleepFds = 4;

int g_wake_pipe[2] = {-1, -1};

// Wake-pipe tags, consumed strictly in order by the main loop.
constexpr char kTagStop = 'q';
constexpr char kTagArm = '1';    // SIGUSR1: session unlocked
constexpr char kTagDisarm = '2'; // SIGUSR2: session locked
constexpr char kTagReload = 'h'; // SIGHUP: config changed
constexpr char kTagScreen = 's'; // panel state changed

void notify_wake(char tag) {
    int fd = __atomic_load_n(&g_wake_pipe[1], __ATOMIC_ACQUIRE);
    if (fd >= 0) {
        int saved = errno;
        ssize_t r = write(fd, &tag, 1);
        (void)r;
        errno = saved;
    }
}

void handle_sig(int sig) {
    switch (sig) {
        case SIGUSR1: notify_wake(kTagArm); break;
        case SIGUSR2: notify_wake(kTagDisarm); break;
        case SIGHUP: notify_wake(kTagReload); break;
        default: notify_wake(kTagStop); break;
    }
}

void install_signal(int sig) {
    struct sigaction sa{};
    sa.sa_handler = handle_sig;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    sigaction(sig, &sa, nullptr);
}

bool test_bit(const unsigned long* bits, int bit) {
    constexpr int kBitsPerWord = static_cast<int>(8 * sizeof(unsigned long));
    return ((bits[bit / kBitsPerWord] >> (bit % kBitsPerWord)) & 1UL) != 0;
}

bool str_contains_ci(const char* haystack, const char* needle) {
    if (!haystack || !needle || !*needle) return false;
    size_t nlen = strlen(needle);
    for (const char* p = haystack; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower(static_cast<unsigned char>(p[i])) ==
                   tolower(static_cast<unsigned char>(needle[i]))) {
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

bool is_physical_key_device(int fd) {
    struct input_id id{};
    if (ioctl(fd, EVIOCGID, &id) == 0 &&
        (id.bustype == BUS_VIRTUAL || id.bustype == BUS_USB || id.bustype == BUS_BLUETOOTH)) {
        return false; // only the phone's own keys count; removable HID devices come and go
    }
    char name[128]{};
    if (ioctl(fd, EVIOCGNAME(sizeof(name) - 1), name) < 0 || name[0] == '\0') {
        return false;
    }
    static constexpr const char* kExcluded[] = {
        "uinput", "goodix", "bark", "fingerprint", "fpc", "silead",
        "touch", "fts", "headset", "jack", "haptic", "vibrator",
        "hall", "sleep"
    };
    for (const char* pat : kExcluded) {
        if (str_contains_ci(name, pat)) return false;
    }
    return true;
}

bool is_trusted_sleep_key_device(int fd) {
    if (is_physical_key_device(fd)) return true;
    char name[128]{};
    if (ioctl(fd, EVIOCGNAME(sizeof(name) - 1), name) < 0 || name[0] == '\0') {
        return false;
    }
    static constexpr const char* kNeverSleep[] = {
        "goodix", "bark", "fingerprint", "fpc", "silead",
        "touch", "fts", "headset", "jack", "haptic", "vibrator", "hall"
    };
    for (const char* pat : kNeverSleep) {
        if (str_contains_ci(name, pat)) return false;
    }
    return str_contains_ci(name, "sleep-key") || str_contains_ci(name, "sbdt2s");
}

bool has_key(int fd, int key_code) {
    constexpr int kBitsPerWord = static_cast<int>(8 * sizeof(unsigned long));
    unsigned long ev_bits[(EV_MAX / kBitsPerWord) + 2]{};
    if (ioctl(fd, EVIOCGBIT(0, sizeof(ev_bits)), ev_bits) < 0) return false;
    if (!test_bit(ev_bits, EV_KEY)) return false;

    unsigned long key_bits[(KEY_MAX / kBitsPerWord) + 2]{};
    if (ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(key_bits)), key_bits) < 0) return false;
    return test_bit(key_bits, key_code);
}

bool query_key_down(int fd, int key_code, bool fallback) {
    if (fd < 0) return false;
    constexpr int kBitsPerWord = static_cast<int>(8 * sizeof(unsigned long));
    unsigned long key_bits[(KEY_MAX / kBitsPerWord) + 2]{};
    if (ioctl(fd, EVIOCGKEY(sizeof(key_bits)), key_bits) < 0) {
        return fallback;
    }
    return test_bit(key_bits, key_code);
}

int open_evdev_for_key(int key_code) {
    for (int i = 0; i < 32; ++i) {
        char path[48];
        snprintf(path, sizeof(path), "/dev/input/event%d", i);
        int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) continue;
        if (is_physical_key_device(fd) && has_key(fd, key_code)) return fd;
        close(fd);
    }
    return -1;
}

int open_sleep_fds(int* out_fds, int max_fds) {
    int count = 0;
    for (int i = 0; i < 32 && count < max_fds; ++i) {
        char path[48];
        snprintf(path, sizeof(path), "/dev/input/event%d", i);
        int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) continue;
        bool want = (is_physical_key_device(fd) && has_key(fd, KEY_POWER)) ||
                    (is_trusted_sleep_key_device(fd) && has_key(fd, KEY_SLEEP));
        if (want) {
            out_fds[count++] = fd;
        } else {
            close(fd);
        }
    }
    return count;
}

struct PropRead {
    int state = 0;
    uint32_t serial = 0;
};

PropRead read_screen_prop(const prop_info* pi) {
    PropRead r;
    if (!pi) return r;
    __system_property_read_callback(
        pi,
        [](void* cookie, const char*, const char* value, uint32_t serial) {
            auto* out = static_cast<PropRead*>(cookie);
            out->state = atoi(value);
            out->serial = serial;
        },
        &r);
    return r;
}

// Display.STATE_ON / STATE_VR / STATE_ON_SUSPEND. OFF(1), DOZE(3) and DOZE_SUSPEND(4) are "off".
bool is_panel_on(int state) { return state == 2 || state == 5 || state == 6; }

// Blocks on the property's futex, so it costs nothing until the panel actually changes state.
// Parked on a condvar while no session is active.
struct ScreenWaiter {
    const prop_info* pi = nullptr;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    bool active = false;
    bool started = false;
};
ScreenWaiter g_screen;

void* screen_waiter_main(void*) {
    for (;;) {
        pthread_mutex_lock(&g_screen.mu);
        while (!g_screen.active) pthread_cond_wait(&g_screen.cv, &g_screen.mu);
        pthread_mutex_unlock(&g_screen.mu);

        // Snapshot the serial before notifying: a change after this point is caught by the wait.
        const uint32_t serial = read_screen_prop(g_screen.pi).serial;
        notify_wake(kTagScreen);
        uint32_t next = 0;
        __system_property_wait(g_screen.pi, serial, &next, nullptr);
    }
    return nullptr;
}

// Returns false when the property is unavailable, i.e. the caller must fall back to power keys.
bool screen_waiter_enable() {
    if (!g_screen.pi) g_screen.pi = __system_property_find(kScreenStateProp);
    if (!g_screen.pi || read_screen_prop(g_screen.pi).state <= 0) return false;
    if (!g_screen.started) {
        sigset_t all, old;
        sigfillset(&all);
        pthread_sigmask(SIG_SETMASK, &all, &old); // signals stay on the main thread
        pthread_t th;
        const int rc = pthread_create(&th, nullptr, screen_waiter_main, nullptr);
        pthread_sigmask(SIG_SETMASK, &old, nullptr);
        if (rc != 0) return false;
        pthread_detach(th);
        g_screen.started = true;
    }
    pthread_mutex_lock(&g_screen.mu);
    g_screen.active = true;
    pthread_cond_signal(&g_screen.cv);
    pthread_mutex_unlock(&g_screen.mu);
    return true;
}

void screen_waiter_disable() {
    pthread_mutex_lock(&g_screen.mu);
    g_screen.active = false;
    pthread_mutex_unlock(&g_screen.mu);
}

int64_t now_ms() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

// Authoritative but expensive (forks dumpsys). A dark panel alone does not mean the device is
// asleep: the proximity sensor blanks it during calls while mWakefulness stays Awake.
enum class Awake { kNo, kYes, kUnknown };
Awake query_awake() {
    int pfd[2]{-1, -1};
    if (pipe2(pfd, O_CLOEXEC) != 0) return Awake::kUnknown;

    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        int null_fd = open("/dev/null", O_RDWR);
        if (null_fd >= 0) {
            dup2(null_fd, STDIN_FILENO);
            dup2(null_fd, STDERR_FILENO);
            if (null_fd > 2) close(null_fd);
        }
        if (pfd[1] > 2) close(pfd[1]);
        const char* argv[] = {"/system/bin/dumpsys", "-t", "3", "power", nullptr};
        execve("/system/bin/dumpsys", const_cast<char* const*>(argv), environ);
        _exit(127);
    }
    close(pfd[1]);
    if (pid < 0) {
        close(pfd[0]);
        return Awake::kUnknown;
    }

    char buf[8192]{};
    size_t len = 0;
    Awake awake = Awake::kUnknown;
    const int64_t deadline = now_ms() + kDumpTimeoutMs;
    while (awake == Awake::kUnknown) {
        // This is the only event loop: a system_server that does not answer must not stop it.
        const int64_t left = deadline - now_ms();
        struct pollfd pfd_out = {pfd[0], POLLIN, 0};
        const int rc = (left > 0) ? poll(&pfd_out, 1, static_cast<int>(left)) : 0;
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) break;
        if (len >= sizeof(buf) - 1) {
            constexpr size_t kOverlap = 256;
            memmove(buf, buf + len - kOverlap, kOverlap);
            len = kOverlap;
        }
        ssize_t n = read(pfd[0], buf + len, sizeof(buf) - 1 - len);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        len += static_cast<size_t>(n);
        buf[len] = '\0';
        const char* p = strstr(buf, "mWakefulness=");
        if (p) {
            const char* v = p + 13;
            const char* end = v;
            while (*end && *end != '\n' && *end != '\r' && *end != ' ' && *end != '\t') ++end;
            if (*end != '\0' && end > v) {
                size_t tok_len = static_cast<size_t>(end - v);
                awake = (tok_len == 5 && strncmp(v, "Awake", 5) == 0) ? Awake::kYes : Awake::kNo;
            }
        }
    }
    close(pfd[0]);
    kill(pid, SIGKILL); // either it said what we need or it never will
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return awake;
}

struct WatchCfg {
    char vault_pkg[128] = "io.syscal.helper";
    bool vol_chord = true;
    bool lock_screen_off = true;
    int lock_delay_sec = 0;
};

WatchCfg read_cfg() {
    WatchCfg c;
    FILE* fp = fopen(kCfgPath, "r");
    if (!fp) return c;
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        char* nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        char* cr = strchr(line, '\r');
        if (cr) *cr = '\0';
        if (strncmp(line, "vault_pkg=", 10) == 0 && line[10] != '\0') {
            snprintf(c.vault_pkg, sizeof(c.vault_pkg), "%s", line + 10);
        } else if (strncmp(line, "vol_chord=", 10) == 0) {
            c.vol_chord = (atoi(line + 10) != 0);
        } else if (strncmp(line, "lock_screen_off=", 16) == 0) {
            c.lock_screen_off = (atoi(line + 16) != 0);
        } else if (strncmp(line, "lock_delay_sec=", 15) == 0) {
            int d = atoi(line + 15);
            if (d < 0) d = 0;
            if (d > 3600) d = 3600;
            c.lock_delay_sec = d;
        }
    }
    fclose(fp);
    return c;
}

void spawn_detached(const char* bin, const char* const* argv) {
    pid_t pid = fork();
    if (pid == 0) {
        pid_t inner = fork();
        if (inner == 0) {
            int null_fd = open("/dev/null", O_RDWR);
            if (null_fd >= 0) {
                dup2(null_fd, STDIN_FILENO);
                dup2(null_fd, STDOUT_FILENO);
                dup2(null_fd, STDERR_FILENO);
                if (null_fd > 2) close(null_fd);
            }
            execve(bin, const_cast<char* const*>(argv), environ);
            _exit(127);
        }
        _exit(0);
    }
    if (pid > 0) {
        while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
    }
}

void launch_vault_unlock() {
    WatchCfg c = read_cfg();
    char comp[192]{};
    snprintf(comp, sizeof(comp), "%s/.UnlockActivity", c.vault_pkg);
    const char* argv[] = {
        "/system/bin/am",
        "start",
        "-n",
        comp,
        "--user",
        "0",
        "-f",
        "0x14000000",
        "--ez",
        "from_chord",
        "true",
        nullptr,
    };
    spawn_detached("/system/bin/am", argv);
}

// Prefer the privctl next to this binary, so a daemon started from modules_update (first install)
// or from a replaced module directory never talks to a missing or mismatched privctl.
void trigger_lock() {
    char path[256]{};
    ssize_t n = readlink("/proc/self/exe", path, sizeof(path) - 1);
    char* slash = (n > 0) ? strrchr(path, '/') : nullptr;
    if (slash && static_cast<size_t>(slash - path) + sizeof("/privctl") <= sizeof(path)) {
        strcpy(slash, "/privctl");
    }
    const char* bin = (slash && access(path, X_OK) == 0) ? path : kCtlPath;
    const char* argv[] = {bin, "lock", nullptr};
    spawn_detached(bin, argv);
}

bool is_ctl_busy() {
    int fd = open(kCtlLockPath, O_RDWR | O_CLOEXEC);
    if (fd < 0) return false;
    const bool busy = (flock(fd, LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK);
    close(fd);
    return busy;
}

bool is_module_disabled() {
    char path[96];
    snprintf(path, sizeof(path), "%s/disable", kModDir);
    if (access(path, F_OK) == 0) return true;
    snprintf(path, sizeof(path), "%s/remove", kModDir);
    return access(path, F_OK) == 0;
}

// Kernel wakelock with a built-in timeout: the SoC may otherwise suspend between the panel going
// dark and the check below, leaving the CE key in memory until the next wakeup.
bool g_wakelock_held = false;

void wakelock_hold(int ms) {
    int fd = open("/sys/power/wake_lock", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return;
    if (dprintf(fd, "privwatch %lld", static_cast<long long>(ms) * 1000000LL) > 0) {
        g_wakelock_held = true;
    }
    close(fd);
}

void wakelock_release() {
    if (!g_wakelock_held) return;
    g_wakelock_held = false;
    int fd = open("/sys/power/wake_unlock", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t r = write(fd, "privwatch", 9);
    (void)r;
    close(fd);
}

void set_timer_ms(int tfd, int64_t ms) {
    struct itimerspec its{};
    if (ms > 0) {
        its.it_value.tv_sec = ms / 1000;
        its.it_value.tv_nsec = (ms % 1000) * 1000000L;
    }
    timerfd_settime(tfd, 0, &its, nullptr);
}

void drain_timer(int tfd) {
    uint64_t exp = 0;
    while (read(tfd, &exp, sizeof(exp)) > 0) {}
}

} // namespace

int main() {
    if (pipe2(g_wake_pipe, O_NONBLOCK | O_CLOEXEC) != 0) return 1;

    for (int sig : {SIGTERM, SIGINT, SIGUSR1, SIGUSR2, SIGHUP}) install_signal(sig);

    int pid_fd = open(kPidPath, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (pid_fd < 0) return 1;
    if (flock(pid_fd, LOCK_EX | LOCK_NB) != 0) return 0; // another instance is running
    ftruncate(pid_fd, 0);
    dprintf(pid_fd, "%d\n", static_cast<int>(getpid()));

    int tfd_chord = timerfd_create(CLOCK_BOOTTIME, TFD_NONBLOCK | TFD_CLOEXEC);
    // Only ever armed while a session is active; wakes the SoC for lock_delay_sec > 0.
    int tfd_lock = timerfd_create(CLOCK_BOOTTIME_ALARM, TFD_NONBLOCK | TFD_CLOEXEC);
    if (tfd_lock < 0) tfd_lock = timerfd_create(CLOCK_BOOTTIME, TFD_NONBLOCK | TFD_CLOEXEC);
    if (tfd_chord < 0 || tfd_lock < 0) return 3;

    int fd_up = -1;
    int fd_dn = -1;
    bool up_down = false;
    bool dn_down = false;
    bool chord_armed = false;
    bool chord_fired = false;

    bool armed = false;          // a session is active and lock_screen_off is on
    bool lock_pending = false;   // tfd_lock is counting down to a fallback check
    bool key_mode = false;       // no screen-state property: watch power/sleep keys instead
    bool key_delay_done = false; // key mode only: lock_delay_sec has already been waited out
    int lock_attempts = 0;       // privctl runs since the panel went dark
    int busy_rounds = 0;
    int sleep_fds[kMaxSleepFds]{-1, -1, -1, -1};

    auto close_fd = [](int& fd) {
        if (fd >= 0) close(fd);
        fd = -1;
    };

    auto close_volume = [&]() {
        if (fd_dn == fd_up) fd_dn = -1;
        close_fd(fd_up);
        close_fd(fd_dn);
        up_down = dn_down = chord_armed = chord_fired = false;
        set_timer_ms(tfd_chord, 0);
    };

    // With the chord turned off nothing listens to the volume keys at all.
    auto sync_volume = [&]() {
        if (!read_cfg().vol_chord) {
            close_volume();
            return;
        }
        if (fd_up >= 0 && fd_dn >= 0) return;
        close_volume();
        fd_up = open_evdev_for_key(KEY_VOLUMEUP);
        fd_dn = (fd_up >= 0 && has_key(fd_up, KEY_VOLUMEDOWN)) ? fd_up
                                                              : open_evdev_for_key(KEY_VOLUMEDOWN);
        if (fd_up < 0 || fd_dn < 0) close_volume();
    };

    auto cancel_lock = [&]() {
        lock_pending = false;
        key_delay_done = false;
        lock_attempts = busy_rounds = 0;
        set_timer_ms(tfd_lock, 0);
        wakelock_release();
    };

    auto disarm = [&]() {
        armed = false;
        screen_waiter_disable();
        for (int& fd : sleep_fds) close_fd(fd);
        cancel_lock();
    };

    auto arm = [&]() {
        if (!read_cfg().lock_screen_off) {
            disarm();
            return;
        }
        if (armed) return;
        armed = true;
        key_mode = !screen_waiter_enable();
        if (key_mode) open_sleep_fds(sleep_fds, kMaxSleepFds);
    };

    auto schedule_lock = [&](int64_t delay_ms) {
        lock_pending = true;
        lock_attempts = busy_rounds = 0;
        const int64_t total = delay_ms + kGuardGraceMs;
        if (delay_ms <= 0) wakelock_hold(static_cast<int>(total) + 5000);
        set_timer_ms(tfd_lock, total);
    };

    auto on_screen_change = [&]() {
        if (!armed) return;
        const int state = read_screen_prop(g_screen.pi).state;
        if (is_panel_on(state)) {
            cancel_lock();
        } else if (!lock_pending) { // DOZE -> OFF must not restart the countdown
            schedule_lock(static_cast<int64_t>(read_cfg().lock_delay_sec) * 1000LL);
        }
    };

    auto on_lock_timer = [&]() {
        if (!armed || !lock_pending) return;
        if (access(kActiveMarkPath, F_OK) != 0) { // already locked, signal was missed
            disarm();
            return;
        }
        wakelock_hold(kBusyRetryMs + 10000);
        // Somebody is locking right now (or still busy with another command), or the power service did
        // not answer: look again shortly. After 30 s of that the dark panel alone has to do.
        const bool busy = is_ctl_busy();
        const Awake awake = busy ? Awake::kUnknown : query_awake();
        if (awake == Awake::kYes) {
            cancel_lock();
            return;
        }
        if (awake == Awake::kUnknown && busy_rounds < kMaxBusyRounds) {
            ++busy_rounds;
            set_timer_ms(tfd_lock, kBusyRetryMs);
            return;
        }
        busy_rounds = 0;
        const int delay_sec = read_cfg().lock_delay_sec;
        if (key_mode && delay_sec > 0 && !key_delay_done) {
            key_delay_done = true;
            set_timer_ms(tfd_lock, static_cast<int64_t>(delay_sec) * 1000LL);
            wakelock_release();
            return;
        }
        if (lock_attempts >= kMaxAttempts) { // the next screen-off starts over
            cancel_lock();
            return;
        }
        ++lock_attempts;
        trigger_lock();
        // Success arrives as SIGUSR2, which disarms and releases the wakelock at once. Otherwise it
        // runs out by itself.
        wakelock_hold(kVerifyMs + 5000);
        set_timer_ms(tfd_lock, lock_attempts < kFastAttempts ? kVerifyMs : kSlowRetryMs);
    };

    auto on_chord_state = [&]() {
        if (up_down && dn_down) {
            if (chord_armed || chord_fired) return;
            up_down = query_key_down(fd_up, KEY_VOLUMEUP, up_down);
            dn_down = query_key_down(fd_dn, KEY_VOLUMEDOWN, dn_down);
            if (up_down && dn_down) {
                chord_armed = true;
                set_timer_ms(tfd_chord, kChordHoldMs);
            }
            return;
        }
        if (chord_armed) {
            chord_armed = false;
            set_timer_ms(tfd_chord, 0);
        }
        if (!up_down && !dn_down) chord_fired = false;
    };

    auto on_chord_timer = [&]() {
        if (!chord_armed || chord_fired) return;
        chord_armed = false;
        up_down = query_key_down(fd_up, KEY_VOLUMEUP, up_down);
        dn_down = query_key_down(fd_dn, KEY_VOLUMEDOWN, dn_down);
        if (!up_down || !dn_down) return;
        chord_fired = true;
        if (is_module_disabled()) { // e.g. disabled + soft reboot, which does not kill daemons
            notify_wake(kTagStop);
            return;
        }
        if (!g_screen.pi) g_screen.pi = __system_property_find(kScreenStateProp);
        const int state = read_screen_prop(g_screen.pi).state;
        const bool screen_on = (state > 0) ? is_panel_on(state) : (query_awake() == Awake::kYes);
        if (screen_on) launch_vault_unlock();
    };

    auto on_volume_input = [&](int fd) {
        struct input_event ev{};
        for (;;) {
            ssize_t rn = read(fd, &ev, sizeof(ev));
            if (rn < 0 && errno == EINTR) continue;
            if (rn != static_cast<ssize_t>(sizeof(ev))) break;
            if (ev.type == EV_SYN && ev.code == SYN_DROPPED) {
                up_down = query_key_down(fd_up, KEY_VOLUMEUP, false);
                dn_down = query_key_down(fd_dn, KEY_VOLUMEDOWN, false);
            } else if (ev.type == EV_KEY && ev.code == KEY_VOLUMEUP) {
                up_down = (ev.value != 0);
            } else if (ev.type == EV_KEY && ev.code == KEY_VOLUMEDOWN) {
                dn_down = (ev.value != 0);
            } else {
                continue;
            }
            on_chord_state();
        }
    };

    auto on_sleep_input = [&](int fd) {
        struct input_event ev{};
        for (;;) {
            ssize_t rn = read(fd, &ev, sizeof(ev));
            if (rn < 0 && errno == EINTR) continue;
            if (rn != static_cast<ssize_t>(sizeof(ev))) break;
            if (ev.type == EV_KEY && (ev.code == KEY_POWER || ev.code == KEY_SLEEP) && ev.value == 0) {
                key_delay_done = false;
                schedule_lock(0);
            }
        }
    };

    sync_volume();
    // Started (or restarted) while a session is already open: nobody will send SIGUSR1 again.
    if (access(kActiveMarkPath, F_OK) == 0) arm();

    // An unplugged input device reports POLLHUP|POLLERR forever and read() returns ENODEV, so a dead
    // fd that stays in the poll set would spin this loop at 100% CPU.
    constexpr short kDead = POLLERR | POLLHUP | POLLNVAL;
    bool stop = false;
    while (!stop) {
        // poll() ignores negative fds, so absent devices simply keep their slot.
        struct pollfd pfds[5 + kMaxSleepFds] = {
            {g_wake_pipe[0], POLLIN, 0},
            {tfd_chord, POLLIN, 0},
            {tfd_lock, POLLIN, 0},
            {fd_up, POLLIN, 0},
            {fd_dn == fd_up ? -1 : fd_dn, POLLIN, 0},
        };
        for (int i = 0; i < kMaxSleepFds; ++i) pfds[5 + i] = {sleep_fds[i], POLLIN, 0};

        if (poll(pfds, 5 + kMaxSleepFds, -1) < 0) {
            if (errno == EINTR) continue;
            break;
        }

        // Input first: handlers below may close these fds.
        for (int i = 3; i <= 4; ++i) {
            if (pfds[i].revents & POLLIN) on_volume_input(pfds[i].fd);
        }
        if ((pfds[3].revents | pfds[4].revents) & kDead) close_volume();
        for (int i = 0; i < kMaxSleepFds; ++i) {
            if (pfds[5 + i].revents & POLLIN) on_sleep_input(sleep_fds[i]);
            if (pfds[5 + i].revents & kDead) close_fd(sleep_fds[i]);
        }
        if (pfds[1].revents & POLLIN) {
            drain_timer(tfd_chord);
            on_chord_timer();
        }

        char tag = 0;
        while (read(g_wake_pipe[0], &tag, 1) == 1) {
            switch (tag) {
                case kTagArm: arm(); break;
                case kTagDisarm:
                    disarm();
                    // Disabled + soft reboot does not kill daemons. While a session is open the
                    // guard stays; once it has been locked there is nothing left to do.
                    if (is_module_disabled()) stop = true;
                    break;
                case kTagReload:
                    sync_volume();
                    if (!read_cfg().lock_screen_off) disarm();
                    break;
                case kTagScreen: on_screen_change(); break;
                default: stop = true; break;
            }
        }

        if (pfds[2].revents & POLLIN) {
            drain_timer(tfd_lock);
            on_lock_timer();
        }
    }

    wakelock_release();
    unlink(kPidPath);
    return 0; // the kernel closes everything else, including the pid-file lock
}
