#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_set>
#include <vector>

namespace {

constexpr const char* kDataDir = "/data/adb/privspace";
constexpr const char* kCfgPath = "/data/adb/privspace/config.conf";
constexpr const char* kModDir = "/data/adb/modules/privspace";
constexpr const char* kPidPath = "/dev/privwatch.pid";
constexpr const char* kCtlLockPath = "/dev/privctl.lock";
constexpr const char* kActiveMarkPath = "/dev/.priv_active";
constexpr const char* kRamDexPath = "/dev/.privtool.dex";
constexpr const char* kWatchBin = "/data/adb/modules/privspace/bin/privwatch";
constexpr const char* kDexPath = "/data/adb/modules/privspace/bin/privtool.dex";
constexpr const char* kNyahDisable = "/data/adb/modules/zygisksu/disable";
constexpr const char* kNyahDir = "/data/adb/modules/zygisksu";

struct Config {
    int hidden_uid = 11;
    bool cloak = true;
    bool cloak_home = true;
    bool cloak_resolver = true;
    bool cloak_installer = true;
    bool cloak_systemui = true;
    bool cloak_seccenter = true;
    bool vol_chord = true;
    bool lock_screen_off = true;
    int lock_delay_sec = 0;
    std::string secret_code = "7748";
    std::string vault_pkg = "io.syscal.helper";
};

class ScopedFileLock {
public:
    explicit ScopedFileLock(const char* path) {
        if (!path) return;
        fd_ = open(path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
        if (fd_ >= 0) {
            while (flock(fd_, LOCK_EX) != 0 && errno == EINTR) {}
        }
    }
    ~ScopedFileLock() {
        if (fd_ >= 0) {
            flock(fd_, LOCK_UN);
            close(fd_);
        }
    }
    ScopedFileLock(const ScopedFileLock&) = delete;
    ScopedFileLock& operator=(const ScopedFileLock&) = delete;
private:
    int fd_ = -1;
};

std::string json_escape(const std::string& s) {
    std::string out = "\"";
    for (unsigned char c : s) {
        switch (c) {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    out += "\"";
    return out;
}

bool is_valid_pkg(const std::string& s) {
    if (s.empty() || s.size() > 160) return false;
    for (unsigned char c : s) {
        if (!(std::isalnum(c) || c == '.' || c == '_')) return false;
    }
    return s.find('.') != std::string::npos;
}

bool is_valid_code(const std::string& s) {
    if (s.size() < 3 || s.size() > 16) return false;
    for (unsigned char c : s) {
        if (!std::isdigit(c)) return false;
    }
    return true;
}

std::string self_bin_dir() {
    char buf[512]{};
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = '\0';
        std::string p(buf);
        size_t sl = p.rfind('/');
        if (sl != std::string::npos) return p.substr(0, sl);
    }
    return std::string(kModDir) + "/bin";
}

std::string dex_path() {
    std::string local = self_bin_dir() + "/privtool.dex";
    if (access(local.c_str(), R_OK) == 0) return local;
    return kDexPath;
}

std::string watch_bin_path() {
    std::string local = self_bin_dir() + "/privwatch";
    if (access(local.c_str(), X_OK) == 0) return local;
    return kWatchBin;
}

std::string run_capture(const std::vector<const char*>& argv, int* exit_code = nullptr) {
    int pipefd[2]{};
    if (pipe2(pipefd, O_CLOEXEC) != 0) {
        if (exit_code) *exit_code = -1;
        return {};
    }

    pid_t pid = fork();
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);
        execvp(argv[0], const_cast<char* const*>(argv.data()));
        _exit(127);
    }
    close(pipefd[1]);

    std::string out;
    char buf[4096];
    ssize_t n = 0;
    while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
        out.append(buf, static_cast<size_t>(n));
    }
    close(pipefd[0]);

    int st = 0;
    if (pid > 0) waitpid(pid, &st, 0);
    if (exit_code) {
        *exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    }
    return out;
}

bool ensure_ram_dex() {
    std::string src = dex_path();
    struct stat st_src{};
    if (stat(src.c_str(), &st_src) != 0 || st_src.st_size <= 0) return false;
    struct stat st_dst{};
    if (stat(kRamDexPath, &st_dst) == 0 && st_dst.st_size == st_src.st_size &&
        st_dst.st_mtime >= st_src.st_mtime) {
        chmod(kRamDexPath, 0644);
        return true;
    }
    int in_fd = open(src.c_str(), O_RDONLY | O_CLOEXEC);
    if (in_fd < 0) return false;
    std::string tmp = std::string(kRamDexPath) + ".tmp";
    int out_fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (out_fd < 0) {
        close(in_fd);
        return false;
    }
    char buf[4096];
    ssize_t n = 0;
    bool write_ok = true;
    while ((n = read(in_fd, buf, sizeof(buf))) > 0) {
        size_t off = 0;
        while (off < static_cast<size_t>(n)) {
            ssize_t w = write(out_fd, buf + off, static_cast<size_t>(n) - off);
            if (w <= 0) {
                if (w < 0 && errno == EINTR) continue;
                write_ok = false;
                break;
            }
            off += static_cast<size_t>(w);
        }
        if (!write_ok) break;
    }
    if (n < 0) write_ok = false;
    close(in_fd);
    fchmod(out_fd, 0644);
    close(out_fd);
    if (!write_ok || std::rename(tmp.c_str(), kRamDexPath) != 0) {
        unlink(tmp.c_str());
        return false;
    }
    chmod(kRamDexPath, 0644);
    return true;
}

std::string run_privtool(const std::vector<const char*>& args, int* exit_code = nullptr,
                         bool as_system = false) {
    std::string dp = (as_system && ensure_ram_dex()) ? std::string(kRamDexPath) : dex_path();

    int pipefd[2]{};
    if (pipe2(pipefd, O_CLOEXEC) != 0) {
        if (exit_code) *exit_code = -1;
        return {};
    }

    pid_t pid = fork();
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);
        if (as_system) {
            setgid(1000);
            setuid(1000);
        }
        setenv("CLASSPATH", dp.c_str(), 1);

        std::vector<const char*> full;
        full.push_back("/system/bin/app_process");
        full.push_back("/system/bin");
        full.push_back("PrivTool");
        for (const char* a : args) full.push_back(a);
        full.push_back(nullptr);
        execv("/system/bin/app_process", const_cast<char* const*>(full.data()));
        _exit(127);
    }
    close(pipefd[1]);

    std::string out;
    char buf[1024];
    ssize_t n = 0;
    while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
        out.append(buf, static_cast<size_t>(n));
    }
    close(pipefd[0]);

    int st = 0;
    if (pid > 0) waitpid(pid, &st, 0);
    if (exit_code) {
        *exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    }
    return out;
}

int parse_kv_int(const std::string& text, const char* key, int def_val) {
    std::string pat = std::string(key) + "=";
    size_t p = text.find(pat);
    if (p == std::string::npos) return def_val;
    return std::atoi(text.c_str() + p + pat.size());
}

void ensure_data_dir() {
    mkdir(kDataDir, 0700);
    chmod(kDataDir, 0700);
}

Config load_config(bool create_if_missing) {
    Config c;
    FILE* fp = std::fopen(kCfgPath, "r");
    if (!fp) {
        if (create_if_missing) {
            ensure_data_dir();
            std::string tmp = std::string(kCfgPath) + ".tmp";
            FILE* out = std::fopen(tmp.c_str(), "w");
            if (out) {
                std::fprintf(out,
                             "hidden_uid=%d\ncloak=%d\ncloak_home=%d\ncloak_resolver=%d\n"
                             "cloak_installer=%d\ncloak_systemui=%d\ncloak_seccenter=%d\n"
                             "vol_chord=%d\nlock_screen_off=%d\nlock_delay_sec=%d\n"
                             "secret_code=%s\nvault_pkg=%s\n",
                             c.hidden_uid, c.cloak ? 1 : 0, c.cloak_home ? 1 : 0,
                             c.cloak_resolver ? 1 : 0, c.cloak_installer ? 1 : 0,
                             c.cloak_systemui ? 1 : 0, c.cloak_seccenter ? 1 : 0,
                             c.vol_chord ? 1 : 0, c.lock_screen_off ? 1 : 0, c.lock_delay_sec,
                             c.secret_code.c_str(), c.vault_pkg.c_str());
                std::fclose(out);
                chmod(tmp.c_str(), 0600);
                std::rename(tmp.c_str(), kCfgPath);
            }
        }
        return c;
    }

    char line[256];
    while (std::fgets(line, sizeof(line), fp)) {
        char* nl = std::strchr(line, '\n');
        if (nl) *nl = '\0';
        char* cr = std::strchr(line, '\r');
        if (cr) *cr = '\0';
        if (line[0] == '\0' || line[0] == '#') continue;
        char* eq = std::strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char* k = line;
        const char* v = eq + 1;

        if (std::strcmp(k, "hidden_uid") == 0) {
            int u = std::atoi(v);
            if (u > 0 && u < 10000) c.hidden_uid = u;
        } else if (std::strcmp(k, "cloak") == 0) c.cloak = (std::atoi(v) != 0);
        else if (std::strcmp(k, "cloak_home") == 0) c.cloak_home = (std::atoi(v) != 0);
        else if (std::strcmp(k, "cloak_resolver") == 0) c.cloak_resolver = (std::atoi(v) != 0);
        else if (std::strcmp(k, "cloak_installer") == 0) c.cloak_installer = (std::atoi(v) != 0);
        else if (std::strcmp(k, "cloak_systemui") == 0) c.cloak_systemui = (std::atoi(v) != 0);
        else if (std::strcmp(k, "cloak_seccenter") == 0) c.cloak_seccenter = (std::atoi(v) != 0);
        else if (std::strcmp(k, "vol_chord") == 0) c.vol_chord = (std::atoi(v) != 0);
        else if (std::strcmp(k, "lock_screen_off") == 0) c.lock_screen_off = (std::atoi(v) != 0);
        else if (std::strcmp(k, "lock_delay_sec") == 0) {
            int d = std::atoi(v);
            if (d < 0) d = 0;
            if (d > 3600) d = 3600;
            c.lock_delay_sec = d;
        } else if (std::strcmp(k, "secret_code") == 0 && is_valid_code(v)) {
            c.secret_code = v;
        } else if (std::strcmp(k, "vault_pkg") == 0 && is_valid_pkg(v)) {
            c.vault_pkg = v;
        }
    }
    std::fclose(fp);
    return c;
}

bool save_config(const Config& c) {
    ensure_data_dir();
    std::string tmp = std::string(kCfgPath) + ".tmp";
    FILE* out = std::fopen(tmp.c_str(), "w");
    if (!out) return false;
    std::fprintf(out,
                 "hidden_uid=%d\ncloak=%d\ncloak_home=%d\ncloak_resolver=%d\n"
                 "cloak_installer=%d\ncloak_systemui=%d\ncloak_seccenter=%d\n"
                 "vol_chord=%d\nlock_screen_off=%d\nlock_delay_sec=%d\n"
                 "secret_code=%s\nvault_pkg=%s\n",
                 c.hidden_uid, c.cloak ? 1 : 0, c.cloak_home ? 1 : 0,
                 c.cloak_resolver ? 1 : 0, c.cloak_installer ? 1 : 0,
                 c.cloak_systemui ? 1 : 0, c.cloak_seccenter ? 1 : 0,
                 c.vol_chord ? 1 : 0, c.lock_screen_off ? 1 : 0, c.lock_delay_sec,
                 c.secret_code.c_str(), c.vault_pkg.c_str());
    std::fflush(out);
    std::fclose(out);
    chmod(tmp.c_str(), 0600);
    return std::rename(tmp.c_str(), kCfgPath) == 0;
}

bool is_watch_running(int* out_pid = nullptr) {
    int fd = open(kPidPath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[32]{};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    bool locked = (flock(fd, LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK);
    if (!locked) {
        flock(fd, LOCK_UN);
    }
    close(fd);
    int pid = (n > 0) ? std::atoi(buf) : 0;
    if (out_pid) *out_pid = pid;
    return (locked && pid > 1);
}

bool stop_watch() {
    int pid = 0;
    if (!is_watch_running(&pid)) return true;
    if (pid > 1) {
        kill(pid, SIGTERM);
        for (int i = 0; i < 20; ++i) {
            usleep(50000);
            if (!is_watch_running()) return true;
        }
        kill(pid, SIGKILL);
    }
    return true;
}

bool start_watch() {
    if (is_watch_running()) return true;
    std::string bin = watch_bin_path();
    if (access(bin.c_str(), X_OK) != 0) return false;

    pid_t pid = fork();
    if (pid == 0) {
        setsid();
        pid_t inner = fork();
        if (inner == 0) {
            int null_fd = open("/dev/null", O_RDWR);
            if (null_fd >= 0) {
                dup2(null_fd, STDIN_FILENO);
                dup2(null_fd, STDOUT_FILENO);
                dup2(null_fd, STDERR_FILENO);
                if (null_fd > 2) close(null_fd);
            }
            const char* argv[] = {bin.c_str(), nullptr};
            execv(bin.c_str(), const_cast<char* const*>(argv));
            _exit(127);
        }
        _exit(0);
    }
    if (pid > 0) waitpid(pid, nullptr, 0);
    usleep(100000);
    return is_watch_running();
}

struct PkgEntry {
    std::string pkg;
    std::string apk;
};

std::vector<PkgEntry> list_3p_packages(int uid) {
    char ubuf[16];
    std::snprintf(ubuf, sizeof(ubuf), "%d", uid);
    std::string raw = run_capture({"pm", "list", "packages", "-3", "-f", "--user", ubuf, nullptr});
    std::vector<PkgEntry> res;

    size_t pos = 0;
    while (pos < raw.size()) {
        size_t nl = raw.find('\n', pos);
        std::string line = raw.substr(pos, nl == std::string::npos ? raw.size() - pos : nl - pos);
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (line.rfind("package:", 0) == 0) {
            std::string rest = line.substr(8);
            size_t eq = rest.rfind('=');
            if (eq != std::string::npos) {
                PkgEntry e;
                e.apk = rest.substr(0, eq);
                e.pkg = rest.substr(eq + 1);
                if (!e.pkg.empty()) res.push_back(std::move(e));
            }
        }
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    return res;
}

bool user_exists(int uid) {
    std::string raw = run_capture({"pm", "list", "users", nullptr});
    std::string pat = "UserInfo{" + std::to_string(uid) + ":";
    return raw.find(pat) != std::string::npos;
}

void notify_watch_session(bool unlocked) {
    int pid = 0;
    if (is_watch_running(&pid) && pid > 1) {
        kill(pid, unlocked ? SIGUSR1 : SIGUSR2);
    }
}

void mark_session_active(bool active) {
    if (active) {
        int fd = open(kActiveMarkPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) {
            const char v = '1';
            (void)write(fd, &v, 1);
            close(fd);
        }
    } else {
        unlink(kActiveMarkPath);
    }
}

int read_proc_uid(const char* pid_str) {
    char pbuf[64];
    std::snprintf(pbuf, sizeof(pbuf), "/proc/%s/status", pid_str);
    FILE* fp = std::fopen(pbuf, "r");
    if (!fp) return -1;
    char line[128];
    int uid = -1;
    while (std::fgets(line, sizeof(line), fp)) {
        if (std::strncmp(line, "Uid:", 4) == 0) {
            uid = std::atoi(line + 4);
            break;
        }
    }
    std::fclose(fp);
    return uid;
}

std::vector<int> find_pkg_pids(const std::string& pkg) {
    std::vector<int> pids;
    if (!is_valid_pkg(pkg)) return pids;
    DIR* dir = opendir("/proc");
    if (!dir) return pids;
    pid_t self = getpid();
    struct dirent* ent = nullptr;
    while ((ent = readdir(dir)) != nullptr) {
        const char* name = ent->d_name;
        if (!std::isdigit(static_cast<unsigned char>(name[0]))) continue;
        bool all_digit = true;
        for (const char* p = name; *p; ++p) {
            if (!std::isdigit(static_cast<unsigned char>(*p))) {
                all_digit = false;
                break;
            }
        }
        if (!all_digit) continue;
        int pid = std::atoi(name);
        if (pid <= 1 || pid == self) continue;

        char cpath[64];
        std::snprintf(cpath, sizeof(cpath), "/proc/%s/cmdline", name);
        int fd = open(cpath, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        char cmdline[256]{};
        ssize_t n = read(fd, cmdline, sizeof(cmdline) - 1);
        close(fd);
        if (n <= 0) continue;
        cmdline[n] = '\0';

        // Match exact package process or "<pkg>:<proc>" sub-process, without using
        // `am force-stop` (which sets FLAG_STOPPED and breaks SecretCodeReceiver).
        bool match = (std::strcmp(cmdline, pkg.c_str()) == 0) ||
                     (std::strncmp(cmdline, pkg.c_str(), pkg.size()) == 0 &&
                      cmdline[pkg.size()] == ':');
        if (!match) continue;

        int uid = read_proc_uid(name);
        if (uid >= 10000 && uid < 100000) {
            pids.push_back(pid);
        }
    }
    closedir(dir);
    return pids;
}

void kill_pkg_processes_no_stop_flag(const std::string& pkg) {
    auto pids = find_pkg_pids(pkg);
    if (pids.empty()) return;
    for (int pid : pids) kill(pid, SIGTERM);
    for (int i = 0; i < 4; ++i) {
        usleep(50000);
        if (find_pkg_pids(pkg).empty()) return;
    }
    for (int pid : find_pkg_pids(pkg)) kill(pid, SIGKILL);
}

void ensure_vault_permissions(const Config& c) {
    if (!is_valid_pkg(c.vault_pkg)) return;
    int rc = 0;
    std::string p = run_capture({"pm", "path", "--user", "0", c.vault_pkg.c_str(), nullptr}, &rc);
    if (rc != 0 || p.find("package:") == std::string::npos) return;

    run_capture({"pm", "grant", "--user", "0", c.vault_pkg.c_str(),
                 "android.permission.POST_NOTIFICATIONS", nullptr});
    const char* ops[] = {
        "ACCESS_RESTRICTED_SETTINGS",
        "SYSTEM_ALERT_WINDOW",
        "POST_NOTIFICATION",
        "SCHEDULE_EXACT_ALARM",
        "10021",
        "10008",
    };
    for (const char* op : ops) {
        run_capture({"cmd", "appops", "set", "--user", "0", c.vault_pkg.c_str(),
                     op, "allow", nullptr});
    }
    std::string wl = "+" + c.vault_pkg;
    run_capture({"cmd", "deviceidle", "whitelist", wl.c_str(), nullptr});
}

void sync_session_guard(const Config& c, bool running) {
    notify_watch_session(running && c.lock_screen_off);
    if (!c.lock_screen_off) {
        std::string svc = c.vault_pkg + "/.SessionGuardService";
        run_capture({"am", "stopservice", "--user", "0", "-n", svc.c_str(), nullptr});
        return;
    }
    std::string svc = c.vault_pkg + "/.SessionGuardService";
    if (running) {
        std::string delay_s = std::to_string(c.lock_delay_sec);
        run_capture({"am", "start-foreground-service", "--user", "0", "-n", svc.c_str(),
                     "--ei", "lock_delay_sec", delay_s.c_str(),
                     "--ei", "hidden_uid", std::to_string(c.hidden_uid).c_str(), nullptr});
    } else {
        run_capture({"am", "stopservice", "--user", "0", "-n", svc.c_str(), nullptr});
    }
}

int cmd_status(const Config& c) {
    std::string ubuf = std::to_string(c.hidden_uid);
    std::string st = run_privtool({"status", ubuf.c_str()});
    int running = parse_kv_int(st, "running", 0);
    int unlocked = parse_kv_int(st, "unlocked", 0);
    int quiet = parse_kv_int(st, "quiet", 1);
    int ce_unlocked = parse_kv_int(st, "ce_unlocked", 0);

    bool nya_ok = (access(kNyahDir, F_OK) == 0 && access(kNyahDisable, F_OK) != 0);
    auto vpkgs = list_3p_packages(c.hidden_uid);
    bool watch_on = is_watch_running();

    std::printf(
        "{\"ok\":true,\"hidden_uid\":%d,\"user_exists\":%s,"
        "\"running\":%s,\"unlocked\":%s,\"quiet_mode\":%s,\"ce_unlocked\":%s,"
        "\"cloak\":%s,\"cloak_home\":%s,\"cloak_resolver\":%s,\"cloak_installer\":%s,"
        "\"cloak_systemui\":%s,\"cloak_seccenter\":%s,"
        "\"vol_chord\":%s,\"lock_screen_off\":%s,\"lock_delay_sec\":%d,"
        "\"secret_code\":%s,\"vault_pkg\":%s,\"app_count\":%zu,"
        "\"watch_running\":%s,\"nyazygisk_ok\":%s}\n",
        c.hidden_uid, user_exists(c.hidden_uid) ? "true" : "false",
        running ? "true" : "false", unlocked ? "true" : "false",
        quiet ? "true" : "false", ce_unlocked ? "true" : "false",
        c.cloak ? "true" : "false", c.cloak_home ? "true" : "false",
        c.cloak_resolver ? "true" : "false", c.cloak_installer ? "true" : "false",
        c.cloak_systemui ? "true" : "false", c.cloak_seccenter ? "true" : "false",
        c.vol_chord ? "true" : "false", c.lock_screen_off ? "true" : "false",
        c.lock_delay_sec, json_escape(c.secret_code).c_str(),
        json_escape(c.vault_pkg).c_str(), vpkgs.size(),
        watch_on ? "true" : "false", nya_ok ? "true" : "false");
    return 0;
}

int cmd_unlock(const Config& c) {
    if (!user_exists(c.hidden_uid)) {
        std::printf("{\"ok\":false,\"error\":\"user_not_found\"}\n");
        return 1;
    }
    std::string ubuf = std::to_string(c.hidden_uid);
    int rc = 0;
    std::string res = run_privtool({"unlock", ubuf.c_str()}, &rc, true);
    if (rc != 0 || parse_kv_int(res, "unlocked", 0) == 0) {
        run_capture({"am", "start-user", "-w", ubuf.c_str(), nullptr});
        res = run_privtool({"status", ubuf.c_str()}, &rc);
    }
    int running = parse_kv_int(res, "running", 0);
    int unlocked = parse_kv_int(res, "unlocked", 0);
    int quiet = parse_kv_int(res, "quiet", 0);
    int ce_unlocked = parse_kv_int(res, "ce_unlocked", 0);
    bool ok = (unlocked != 0 && ce_unlocked != 0);
    if (ok) {
        mark_session_active(true);
        sync_session_guard(c, true);
    }
    std::printf(
        "{\"ok\":%s,\"hidden_uid\":%d,\"running\":%s,\"unlocked\":%s,"
        "\"quiet_mode\":%s,\"ce_unlocked\":%s,\"lock_delay_sec\":%d}\n",
        ok ? "true" : "false", c.hidden_uid,
        running ? "true" : "false", unlocked ? "true" : "false",
        quiet ? "true" : "false", ce_unlocked ? "true" : "false",
        c.lock_delay_sec);
    return ok ? 0 : 1;
}

int cmd_lock(const Config& c, bool from_vault) {
    if (!user_exists(c.hidden_uid)) {
        mark_session_active(false);
        std::printf("{\"ok\":false,\"error\":\"user_not_found\"}\n");
        return 1;
    }
    std::string ubuf = std::to_string(c.hidden_uid);
    int rc = 0;
    std::string res = run_privtool({"status", ubuf.c_str()}, &rc);
    int running = parse_kv_int(res, "running", 0);
    int unlocked = parse_kv_int(res, "unlocked", 0);
    int quiet = parse_kv_int(res, "quiet", 1);
    int ce_unlocked = parse_kv_int(res, "ce_unlocked", 0);
    int tasks_removed = 0;

    if (running != 0 || unlocked != 0 || ce_unlocked != 0 || quiet == 0) {
        res = run_privtool({"lock", ubuf.c_str()}, &rc, true);
        tasks_removed = parse_kv_int(res, "tasks_removed", 0);
        if (rc != 0 || parse_kv_int(res, "ce_unlocked", 1) != 0) {
            run_capture({"am", "stop-user", "-w", "-f", ubuf.c_str(), nullptr});
            run_privtool({"remove-tasks", ubuf.c_str()});
            res = run_privtool({"status", ubuf.c_str()}, &rc);
        }
        running = parse_kv_int(res, "running", 0);
        unlocked = parse_kv_int(res, "unlocked", 0);
        quiet = parse_kv_int(res, "quiet", 1);
        ce_unlocked = parse_kv_int(res, "ce_unlocked", 0);
    }

    mark_session_active(false);
    sync_session_guard(c, false);
    if (!from_vault) {
        kill_pkg_processes_no_stop_flag(c.vault_pkg);
    }

    bool ok = (unlocked == 0 && ce_unlocked == 0);
    std::printf(
        "{\"ok\":%s,\"hidden_uid\":%d,\"tasks_removed\":%d,"
        "\"running\":%s,\"unlocked\":%s,\"quiet_mode\":%s,\"ce_unlocked\":%s}\n",
        ok ? "true" : "false", c.hidden_uid, tasks_removed,
        running ? "true" : "false", unlocked ? "true" : "false",
        quiet ? "true" : "false", ce_unlocked ? "true" : "false");
    return ok ? 0 : 1;
}

int cmd_boot_guard(const Config& c) {
    if (!user_exists(c.hidden_uid)) {
        mark_session_active(false);
        std::printf("{\"ok\":true,\"guarded\":false}\n");
        return 0;
    }
    if (access(kActiveMarkPath, F_OK) == 0) {
        std::printf("{\"ok\":true,\"guarded\":false,\"reason\":\"active_session\"}\n");
        return 0;
    }
    std::string ubuf = std::to_string(c.hidden_uid);
    int rc = 0;
    std::string st = run_privtool({"status", ubuf.c_str()}, &rc);
    int running = parse_kv_int(st, "running", 0);
    int unlocked = parse_kv_int(st, "unlocked", 0);
    int quiet = parse_kv_int(st, "quiet", 1);
    int ce_unlocked = parse_kv_int(st, "ce_unlocked", 0);
    bool guarded = false;
    if (running != 0 || unlocked != 0 || ce_unlocked != 0 || quiet == 0) {
        guarded = true;
        run_privtool({"lock", ubuf.c_str()}, &rc, true);
        if (rc != 0 || parse_kv_int(run_privtool({"status", ubuf.c_str()}), "ce_unlocked", 1) != 0) {
            run_capture({"am", "stop-user", "-w", "-f", ubuf.c_str(), nullptr});
            run_privtool({"remove-tasks", ubuf.c_str()});
        }
    }
    std::printf("{\"ok\":true,\"guarded\":%s}\n", guarded ? "true" : "false");
    return 0;
}

int cmd_open_vault(const Config& c) {
    std::string comp = c.vault_pkg + "/.UnlockActivity";
    int rc = 0;
    std::string out = run_capture({"am", "start", "-n", comp.c_str(), "--user", "0",
                                   "-f", "0x14000000", nullptr},
                                  &rc);
    std::printf("{\"ok\":%s,\"component\":%s}\n",
                (rc == 0) ? "true" : "false", json_escape(comp).c_str());
    return rc == 0 ? 0 : 1;
}

int cmd_launch(const Config& c, const std::string& pkg) {
    if (!is_valid_pkg(pkg)) {
        std::printf("{\"ok\":false,\"error\":\"invalid_pkg\"}\n");
        return 1;
    }
    std::string ubuf = std::to_string(c.hidden_uid);
    std::string st = run_privtool({"status", ubuf.c_str()});
    if (parse_kv_int(st, "unlocked", 0) == 0 || parse_kv_int(st, "ce_unlocked", 0) == 0) {
        std::string ures = run_privtool({"unlock", ubuf.c_str()}, nullptr, true);
        if (parse_kv_int(ures, "unlocked", 0) == 0) {
            run_capture({"am", "start-user", "-w", ubuf.c_str(), nullptr});
        }
    }
    mark_session_active(true);
    sync_session_guard(c, true);

    int rc = 0;
    std::string comp = run_capture(
        {"cmd", "package", "resolve-activity", "--brief", "--components",
         "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER",
         "--user", ubuf.c_str(), pkg.c_str(), nullptr},
        &rc);
    while (!comp.empty() && (comp.back() == '\n' || comp.back() == '\r' || comp.back() == ' ')) {
        comp.pop_back();
    }

    std::string out;
    if (rc == 0 && comp.find('/') != std::string::npos && comp.find("No activity") == std::string::npos) {
        out = run_capture({"am", "start", "-n", comp.c_str(), "--user", ubuf.c_str(),
                           "-f", "0x10000000", nullptr},
                          &rc);
    } else {
        out = run_capture({"am", "start", "-a", "android.intent.action.MAIN",
                           "-c", "android.intent.category.LAUNCHER",
                           "-p", pkg.c_str(), "--user", ubuf.c_str(),
                           "-f", "0x10000000", nullptr},
                          &rc);
    }

    bool ok = (rc == 0 && out.find("Error:") == std::string::npos);
    std::printf("{\"ok\":%s,\"pkg\":%s,\"component\":%s}\n",
                ok ? "true" : "false", json_escape(pkg).c_str(), json_escape(comp).c_str());
    return ok ? 0 : 1;
}

int cmd_list_apps(const Config& c) {
    auto host = list_3p_packages(0);
    auto vault = list_3p_packages(c.hidden_uid);

    std::unordered_set<std::string> host_set;
    for (const auto& e : host) host_set.insert(e.pkg);

    std::unordered_set<std::string> vault_set;
    for (const auto& e : vault) vault_set.insert(e.pkg);

    std::string out = "{\"ok\":true,\"hidden_uid\":" + std::to_string(c.hidden_uid) + ",\"vault\":[";
    for (size_t i = 0; i < vault.size(); ++i) {
        bool in_host = (host_set.find(vault[i].pkg) != host_set.end());
        out += "{\"pkg\":" + json_escape(vault[i].pkg) +
               ",\"apk\":" + json_escape(vault[i].apk) +
               ",\"in_host\":" + (in_host ? "true" : "false") + "}";
        if (i + 1 < vault.size()) out += ",";
    }
    out += "],\"host\":[";
    bool first = true;
    for (const auto& e : host) {
        if (e.pkg == c.vault_pkg) continue; // Keep Vault itself out of migration list
        if (!first) out += ",";
        first = false;
        bool in_vault = (vault_set.find(e.pkg) != vault_set.end());
        out += "{\"pkg\":" + json_escape(e.pkg) +
               ",\"apk\":" + json_escape(e.apk) +
               ",\"in_vault\":" + (in_vault ? "true" : "false") + "}";
    }
    out += "]}\n";
    std::printf("%s", out.c_str());
    return 0;
}

int cmd_provision(const Config& c) {
    if (!user_exists(c.hidden_uid)) {
        std::printf("{\"ok\":false,\"error\":\"user_not_found\"}\n");
        return 1;
    }
    std::string ubuf = std::to_string(c.hidden_uid);
    int rc = 0;
    std::string res = run_privtool({"restrict", ubuf.c_str()}, &rc);
    if (rc != 0) {
        const char* keys[] = {
            "no_cross_profile_copy_paste",
            "no_sharing_into_profile",
            "no_cross_profile_contacts_search",
            "no_bluetooth_sharing",
            "no_wallpaper",
        };
        for (const char* k : keys) {
            run_capture({"pm", "set-user-restriction", "--user", ubuf.c_str(), k, "1", nullptr});
        }
        rc = 0;
    }
    ensure_vault_permissions(c);
    std::printf("{\"ok\":%s,\"hidden_uid\":%d}\n", rc == 0 ? "true" : "false", c.hidden_uid);
    return rc == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr,
                     "usage: privctl <init|boot-guard|status|get-config|set-config|provision|"
                     "unlock|lock|open|launch|list-apps|install-existing|install-apk|"
                     "uninstall-vault|uninstall-host|restart-home|sync-watch>\n");
        return 2;
    }

    const std::string cmd = argv[1];
    const bool need_lock =
        (cmd == "init" || cmd == "boot-guard" || cmd == "provision" || cmd == "unlock" ||
         cmd == "lock" || cmd == "launch" || cmd == "set-config" || cmd == "sync-watch");
    ScopedFileLock ctl_lock(need_lock ? kCtlLockPath : nullptr);

    Config cfg = load_config(cmd == "init");

    if (cmd == "init") {
        ensure_ram_dex();
        if (user_exists(cfg.hidden_uid)) {
            std::string ubuf = std::to_string(cfg.hidden_uid);
            run_privtool({"restrict", ubuf.c_str()});
        }
        ensure_vault_permissions(cfg);
        if (cfg.vol_chord || cfg.lock_screen_off) start_watch();
        else stop_watch();
        std::printf("{\"ok\":true}\n");
        return 0;
    }
    if (cmd == "boot-guard") {
        return cmd_boot_guard(cfg);
    }
    if (cmd == "status" || cmd == "get-config") {
        return cmd_status(cfg);
    }
    if (cmd == "provision") {
        return cmd_provision(cfg);
    }
    if (cmd == "unlock") {
        return cmd_unlock(cfg);
    }
    if (cmd == "lock") {
        bool from_vault = (argc >= 3 && std::strcmp(argv[2], "--from-vault") == 0);
        return cmd_lock(cfg, from_vault);
    }
    if (cmd == "open") {
        return cmd_open_vault(cfg);
    }
    if (cmd == "launch" && argc >= 3) {
        return cmd_launch(cfg, argv[2]);
    }
    if (cmd == "list-apps") {
        return cmd_list_apps(cfg);
    }
    if (cmd == "install-existing" && argc >= 3) {
        if (!is_valid_pkg(argv[2])) {
            std::printf("{\"ok\":false,\"error\":\"invalid_pkg\"}\n");
            return 1;
        }
        std::string ubuf = std::to_string(cfg.hidden_uid);
        int rc = 0;
        std::string out = run_capture(
            {"pm", "install-existing", "--user", ubuf.c_str(), "--wait", argv[2], nullptr}, &rc);
        std::string chk = run_capture(
            {"pm", "list", "packages", "--user", ubuf.c_str(), argv[2], nullptr});
        std::string needle = std::string("package:") + argv[2];
        bool ok = false;
        size_t pos = chk.find(needle);
        while (pos != std::string::npos) {
            char nxt = chk[pos + needle.size()];
            if (nxt == '\0' || nxt == '\n' || nxt == '\r') {
                ok = true;
                break;
            }
            pos = chk.find(needle, pos + 1);
        }
        std::printf("{\"ok\":%s,\"out\":%s}\n", ok ? "true" : "false", json_escape(out).c_str());
        return ok ? 0 : 1;
    }
    if (cmd == "install-apk" && argc >= 3) {
        if (access(argv[2], R_OK) != 0) {
            std::printf("{\"ok\":false,\"error\":\"file_not_found\"}\n");
            return 1;
        }
        std::string ubuf = std::to_string(cfg.hidden_uid);
        int rc = 0;
        std::string out = run_capture(
            {"pm", "install", "-r", "--user", ubuf.c_str(), argv[2], nullptr}, &rc);
        bool ok = (rc == 0 && out.find("Success") != std::string::npos);
        std::printf("{\"ok\":%s,\"out\":%s}\n", ok ? "true" : "false", json_escape(out).c_str());
        return ok ? 0 : 1;
    }
    if (cmd == "uninstall-vault" && argc >= 3) {
        if (!is_valid_pkg(argv[2])) {
            std::printf("{\"ok\":false,\"error\":\"invalid_pkg\"}\n");
            return 1;
        }
        std::string ubuf = std::to_string(cfg.hidden_uid);
        int rc = 0;
        std::string out = run_capture({"pm", "uninstall", "--user", ubuf.c_str(), argv[2], nullptr}, &rc);
        bool ok = (rc == 0 && out.find("Success") != std::string::npos);
        std::printf("{\"ok\":%s,\"out\":%s}\n", ok ? "true" : "false", json_escape(out).c_str());
        return ok ? 0 : 1;
    }
    if (cmd == "uninstall-host" && argc >= 3) {
        if (!is_valid_pkg(argv[2])) {
            std::printf("{\"ok\":false,\"error\":\"invalid_pkg\"}\n");
            return 1;
        }
        bool force = (argc >= 4 && std::strcmp(argv[3], "--force") == 0);
        if (!force) {
            auto vpkgs = list_3p_packages(cfg.hidden_uid);
            bool present = false;
            for (const auto& e : vpkgs) {
                if (e.pkg == argv[2]) { present = true; break; }
            }
            if (!present) {
                std::printf("{\"ok\":false,\"error\":\"not_in_vault_yet\"}\n");
                return 1;
            }
        }
        int rc = 0;
        std::string out = run_capture({"pm", "uninstall", "--user", "0", argv[2], nullptr}, &rc);
        bool ok = (rc == 0 && out.find("Success") != std::string::npos);
        std::printf("{\"ok\":%s,\"out\":%s}\n", ok ? "true" : "false", json_escape(out).c_str());
        return ok ? 0 : 1;
    }
    if (cmd == "set-config" && argc >= 3) {
        bool old_watch = (cfg.vol_chord || cfg.lock_screen_off);
        for (int i = 2; i < argc; ++i) {
            const char* arg = argv[i];
            const char* eq = std::strchr(arg, '=');
            if (!eq) continue;
            std::string k(arg, static_cast<size_t>(eq - arg));
            std::string v(eq + 1);
            if (k == "hidden_uid") {
                int u = std::atoi(v.c_str());
                if (u > 0 && u < 10000) cfg.hidden_uid = u;
            } else if (k == "cloak") cfg.cloak = (std::atoi(v.c_str()) != 0);
            else if (k == "cloak_home") cfg.cloak_home = (std::atoi(v.c_str()) != 0);
            else if (k == "cloak_resolver") cfg.cloak_resolver = (std::atoi(v.c_str()) != 0);
            else if (k == "cloak_installer") cfg.cloak_installer = (std::atoi(v.c_str()) != 0);
            else if (k == "cloak_systemui") cfg.cloak_systemui = (std::atoi(v.c_str()) != 0);
            else if (k == "cloak_seccenter") cfg.cloak_seccenter = (std::atoi(v.c_str()) != 0);
            else if (k == "vol_chord") cfg.vol_chord = (std::atoi(v.c_str()) != 0);
            else if (k == "lock_screen_off") cfg.lock_screen_off = (std::atoi(v.c_str()) != 0);
            else if (k == "lock_delay_sec") {
                int d = std::atoi(v.c_str());
                if (d < 0) d = 0;
                if (d > 3600) d = 3600;
                cfg.lock_delay_sec = d;
            } else if (k == "secret_code" && is_valid_code(v)) {
                cfg.secret_code = v;
            } else if (k == "vault_pkg" && is_valid_pkg(v)) {
                cfg.vault_pkg = v;
            }
        }
        if (!save_config(cfg)) {
            std::printf("{\"ok\":false,\"error\":\"save_failed\"}\n");
            return 1;
        }
        bool new_watch = (cfg.vol_chord || cfg.lock_screen_off);
        if (new_watch != old_watch) {
            if (new_watch) start_watch();
            else stop_watch();
        }
        std::string st = run_privtool({"status", std::to_string(cfg.hidden_uid).c_str()});
        if (parse_kv_int(st, "running", 0) != 0) {
            sync_session_guard(cfg, true);
        }
        return cmd_status(cfg);
    }
    if (cmd == "restart-home") {
        run_capture({"killall", "com.android.intentresolver", nullptr});
        run_capture({"am", "force-stop", "com.miui.home", nullptr});
        std::printf("{\"ok\":true}\n");
        return 0;
    }
    if (cmd == "sync-watch") {
        bool ok = (cfg.vol_chord || cfg.lock_screen_off) ? start_watch() : stop_watch();
        std::printf("{\"ok\":%s,\"watch_running\":%s}\n",
                    ok ? "true" : "false", is_watch_running() ? "true" : "false");
        return ok ? 0 : 1;
    }

    std::printf("{\"ok\":false,\"error\":\"unknown_command\"}\n");
    return 2;
}
