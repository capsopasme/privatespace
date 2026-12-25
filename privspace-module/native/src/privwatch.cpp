#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef KEY_SLEEP
#define KEY_SLEEP 142
#endif
#ifndef SYN_DROPPED
#define SYN_DROPPED 3
#endif

namespace {

constexpr const char* kPidPath = "/dev/privwatch.pid";
constexpr const char* kCfgPath = "/data/adb/privspace/config.conf";
constexpr const char* kDpmsPath = "/sys/class/drm/card0-DSI-1/dpms";
constexpr const char* kCtlPath = "/data/adb/modules/privspace/bin/privctl";
constexpr int kChordHoldMs = 650;
constexpr int kPwrCheckMs = 350;
constexpr int kPwrRecheckMs = 550;
constexpr int kMaxSleepFds = 4;

int g_wake_pipe[2] = {-1, -1};
volatile sig_atomic_t g_stop = 0;
volatile sig_atomic_t g_usr_action = 0; // 1 = unlocked (arm pwr), 2 = locked (disarm pwr)

void notify_wake(char tag) {
    int fd = __atomic_load_n(&g_wake_pipe[1], __ATOMIC_ACQUIRE);
    if (fd >= 0) {
        int saved = errno;
        ssize_t r = write(fd, &tag, 1);
        (void)r;
        errno = saved;
    }
}

void handle_sig(int) {
    g_stop = 1;
    notify_wake('q');
}

void handle_usr1(int) {
    __atomic_store_n(&g_usr_action, 1, __ATOMIC_RELEASE);
    notify_wake('1');
}

void handle_usr2(int) {
    __atomic_store_n(&g_usr_action, 2, __ATOMIC_RELEASE);
    notify_wake('2');
}

void install_signal(int sig, void (*fn)(int), bool restart) {
    struct sigaction sa{};
    sa.sa_handler = fn;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = restart ? SA_RESTART : 0;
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
    if (ioctl(fd, EVIOCGID, &id) == 0 && id.bustype == BUS_VIRTUAL) {
        return false;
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

bool is_screen_on(bool default_on = true) {
    // Fast path: if DRM reports display DPMS Off, screen is definitely asleep.
    int dpms_fd = open(kDpmsPath, O_RDONLY | O_CLOEXEC);
    if (dpms_fd >= 0) {
        char dbuf[32]{};
        ssize_t dn = read(dpms_fd, dbuf, sizeof(dbuf) - 1);
        close(dpms_fd);
        if (dn > 0 && strncmp(dbuf, "Off", 3) == 0) {
            return false;
        }
    }

    // Do not trust backlight brightness alone on MIUI OLED: AOD maintains non-zero brightness
    // while mWakefulness transitions to Dozing/Asleep. Always query PowerManager mWakefulness.
    int pfd[2]{-1, -1};
    if (pipe2(pfd, O_CLOEXEC) != 0) return default_on;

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
        const char* argv[] = {"/system/bin/dumpsys", "power", nullptr};
        execve("/system/bin/dumpsys", const_cast<char* const*>(argv), environ);
        _exit(127);
    }
    close(pfd[1]);
    if (pid < 0) {
        close(pfd[0]);
        return default_on;
    }

    char buf[8192]{};
    size_t len = 0;
    bool decided = false;
    bool awake = default_on;
    while (!decided) {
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
                awake = (tok_len == 5 && strncmp(v, "Awake", 5) == 0);
                decided = true;
            }
        }
    }
    close(pfd[0]);
    if (decided) kill(pid, SIGKILL);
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

void trigger_lock() {
    const char* argv[] = {kCtlPath, "lock", nullptr};
    spawn_detached(kCtlPath, argv);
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

    install_signal(SIGTERM, handle_sig, true);
    install_signal(SIGINT, handle_sig, true);
    install_signal(SIGUSR1, handle_usr1, true);
    install_signal(SIGUSR2, handle_usr2, true);

    int pid_fd = open(kPidPath, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (pid_fd < 0) {
        close(g_wake_pipe[0]);
        close(g_wake_pipe[1]);
        return 1;
    }
    if (flock(pid_fd, LOCK_EX | LOCK_NB) != 0) {
        close(pid_fd);
        close(g_wake_pipe[0]);
        close(g_wake_pipe[1]);
        return 0;
    }
    ftruncate(pid_fd, 0);
    dprintf(pid_fd, "%d\n", static_cast<int>(getpid()));

    int fd_up = open_evdev_for_key(KEY_VOLUMEUP);
    int fd_dn = -1;
    if (fd_up >= 0 && has_key(fd_up, KEY_VOLUMEDOWN)) {
        fd_dn = fd_up;
    } else {
        fd_dn = open_evdev_for_key(KEY_VOLUMEDOWN);
    }

    if (fd_up < 0 || fd_dn < 0) {
        if (fd_up >= 0) close(fd_up);
        if (fd_dn >= 0 && fd_dn != fd_up) close(fd_dn);
        close(pid_fd);
        close(g_wake_pipe[0]);
        close(g_wake_pipe[1]);
        return 2;
    }

    int tfd_chord = timerfd_create(CLOCK_BOOTTIME, TFD_NONBLOCK | TFD_CLOEXEC);
    if (tfd_chord < 0) tfd_chord = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    int tfd_pwr = timerfd_create(CLOCK_BOOTTIME, TFD_NONBLOCK | TFD_CLOEXEC);
    if (tfd_pwr < 0) tfd_pwr = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (tfd_chord < 0 || tfd_pwr < 0) {
        if (tfd_chord >= 0) close(tfd_chord);
        if (tfd_pwr >= 0) close(tfd_pwr);
        close(fd_up);
        if (fd_dn != fd_up) close(fd_dn);
        close(pid_fd);
        close(g_wake_pipe[0]);
        close(g_wake_pipe[1]);
        return 3;
    }

    int sleep_fds[kMaxSleepFds]{-1, -1, -1, -1};
    int sleep_fd_count = 0;
    bool up_down = false;
    bool dn_down = false;
    bool chord_armed = false;
    bool chord_fired = false;

    enum PwrState : uint8_t { kPwrIdle = 0, kPwrCheck = 1, kPwrRecheck = 2, kPwrDelay = 3 };
    PwrState pwr_state = kPwrIdle;

    auto close_sleep_fds = [&]() {
        for (int i = 0; i < sleep_fd_count; ++i) {
            if (sleep_fds[i] >= 0) {
                close(sleep_fds[i]);
                sleep_fds[i] = -1;
            }
        }
        sleep_fd_count = 0;
    };

    while (!g_stop) {
        char wbuf[64];
        for (;;) {
            ssize_t wn = read(g_wake_pipe[0], wbuf, sizeof(wbuf));
            if (wn < 0 && errno == EINTR) continue;
            if (wn <= 0) break;
        }

        sig_atomic_t act = __atomic_exchange_n(&g_usr_action, 0, __ATOMIC_ACQ_REL);
        if (act == 1) {
            WatchCfg c = read_cfg();
            if (c.lock_screen_off && sleep_fd_count == 0) {
                sleep_fd_count = open_sleep_fds(sleep_fds, kMaxSleepFds);
            }
        } else if (act == 2) {
            close_sleep_fds();
            pwr_state = kPwrIdle;
            set_timer_ms(tfd_pwr, 0);
        }

        struct pollfd pfds[4 + kMaxSleepFds]{};
        nfds_t nfds = 0;
        const nfds_t idx_wake = nfds;
        pfds[nfds++] = {g_wake_pipe[0], POLLIN, 0};
        const nfds_t idx_chord = nfds;
        pfds[nfds++] = {tfd_chord, POLLIN, 0};
        const nfds_t idx_pwr_t = nfds;
        pfds[nfds++] = {tfd_pwr, POLLIN, 0};
        const nfds_t idx_up = nfds;
        pfds[nfds++] = {fd_up, POLLIN, 0};
        nfds_t idx_dn = static_cast<nfds_t>(-1);
        if (fd_dn != fd_up) {
            idx_dn = nfds;
            pfds[nfds++] = {fd_dn, POLLIN, 0};
        }
        nfds_t idx_sleep[kMaxSleepFds]{};
        for (int s = 0; s < sleep_fd_count; ++s) {
            idx_sleep[s] = nfds;
            pfds[nfds++] = {sleep_fds[s], POLLIN, 0};
        }

        int rc = poll(pfds, nfds, -1);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }

        if (pfds[idx_wake].revents & POLLIN) {
            // Will drain and apply g_usr_action at top of next loop iteration cleanly.
        }

        if (pfds[idx_chord].revents & POLLIN) {
            drain_timer(tfd_chord);
            if (chord_armed && !chord_fired) {
                up_down = query_key_down(fd_up, KEY_VOLUMEUP, up_down);
                dn_down = query_key_down(fd_dn, KEY_VOLUMEDOWN, dn_down);
                chord_armed = false;
                if (up_down && dn_down) {
                    chord_fired = true;
                    if (is_screen_on(false)) {
                        launch_vault_unlock();
                    }
                } else if (!up_down && !dn_down) {
                    chord_fired = false;
                }
            }
        }

        if (pfds[idx_pwr_t].revents & POLLIN) {
            drain_timer(tfd_pwr);
            if (pwr_state == kPwrCheck || pwr_state == kPwrRecheck) {
                if (!is_screen_on(true)) {
                    WatchCfg c = read_cfg();
                    if (!c.lock_screen_off) {
                        pwr_state = kPwrIdle;
                    } else if (c.lock_delay_sec <= 0) {
                        pwr_state = kPwrIdle;
                        trigger_lock();
                    } else {
                        pwr_state = kPwrDelay;
                        set_timer_ms(tfd_pwr, static_cast<int64_t>(c.lock_delay_sec) * 1000LL);
                    }
                } else if (pwr_state == kPwrCheck) {
                    pwr_state = kPwrRecheck;
                    set_timer_ms(tfd_pwr, kPwrRecheckMs);
                } else {
                    pwr_state = kPwrIdle;
                }
            } else if (pwr_state == kPwrDelay) {
                pwr_state = kPwrIdle;
                if (!is_screen_on(true)) {
                    trigger_lock();
                }
            }
        }

        nfds_t vol_indices[2] = {idx_up, idx_dn};
        for (nfds_t v_i = 0; v_i < 2; ++v_i) {
            nfds_t p = vol_indices[v_i];
            if (p == static_cast<nfds_t>(-1) || !(pfds[p].revents & POLLIN)) continue;
            struct input_event ev{};
            bool saw_dropped = false;
            for (;;) {
                ssize_t rn = read(pfds[p].fd, &ev, sizeof(ev));
                if (rn < 0 && errno == EINTR) continue;
                if (rn != static_cast<ssize_t>(sizeof(ev))) break;

                if (ev.type == EV_SYN && ev.code == SYN_DROPPED) {
                    saw_dropped = true;
                    continue;
                }
                if (ev.type != EV_KEY) continue;
                bool pressed = (ev.value != 0);
                if (ev.code == KEY_VOLUMEUP) up_down = pressed;
                else if (ev.code == KEY_VOLUMEDOWN) dn_down = pressed;

                if (up_down && dn_down) {
                    if (!chord_armed && !chord_fired) {
                        up_down = query_key_down(fd_up, KEY_VOLUMEUP, up_down);
                        dn_down = query_key_down(fd_dn, KEY_VOLUMEDOWN, dn_down);
                        if (up_down && dn_down) {
                            WatchCfg c = read_cfg();
                            if (c.vol_chord && is_screen_on(false)) {
                                chord_armed = true;
                                set_timer_ms(tfd_chord, kChordHoldMs);
                            }
                        }
                    }
                } else {
                    if (chord_armed) {
                        chord_armed = false;
                        set_timer_ms(tfd_chord, 0);
                    }
                    if (!up_down && !dn_down) {
                        chord_fired = false;
                    }
                }
            }
            if (saw_dropped) {
                up_down = query_key_down(fd_up, KEY_VOLUMEUP, false);
                dn_down = query_key_down(fd_dn, KEY_VOLUMEDOWN, false);
                if (!up_down || !dn_down) {
                    if (chord_armed) {
                        chord_armed = false;
                        set_timer_ms(tfd_chord, 0);
                    }
                    if (!up_down && !dn_down) {
                        chord_fired = false;
                    }
                }
            }
        }

        for (int s = 0; s < sleep_fd_count; ++s) {
            if (!(pfds[idx_sleep[s]].revents & POLLIN)) continue;
            struct input_event ev{};
            for (;;) {
                ssize_t rn = read(sleep_fds[s], &ev, sizeof(ev));
                if (rn < 0 && errno == EINTR) continue;
                if (rn != static_cast<ssize_t>(sizeof(ev))) break;
                if (ev.type == EV_KEY && (ev.code == KEY_POWER || ev.code == KEY_SLEEP) && ev.value == 0) {
                    // Key released: wait for panel/Wakefulness transition and verify in 2 stages
                    pwr_state = kPwrCheck;
                    set_timer_ms(tfd_pwr, kPwrCheckMs);
                }
            }
        }
    }

    close_sleep_fds();
    close(tfd_chord);
    close(tfd_pwr);
    close(fd_up);
    if (fd_dn != fd_up) close(fd_dn);
    unlink(kPidPath);
    close(pid_fd);
    int w0 = __atomic_exchange_n(&g_wake_pipe[0], -1, __ATOMIC_ACQ_REL);
    int w1 = __atomic_exchange_n(&g_wake_pipe[1], -1, __ATOMIC_ACQ_REL);
    if (w0 >= 0) close(w0);
    if (w1 >= 0) close(w1);
    return 0;
}
