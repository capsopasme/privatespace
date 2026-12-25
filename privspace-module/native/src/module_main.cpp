#include "cloak_hook.hpp"
#include "priv_protocol.hpp"
#include "zygisk.hpp"

#include <android/log.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "PrivSpaceZygisk", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "PrivSpaceZygisk", __VA_ARGS__)

namespace {

constexpr const char* kCfgPath = "/data/adb/privspace/config.conf";

void companion_load_config(priv::CompanionConfig& out) {
    out.magic = priv::kCfgMagic;
    out.version = priv::kCfgVersion;
    out.hidden_uid = 11;
    out.flags = priv::kFlagCloakHome | priv::kFlagCloakResolver | priv::kFlagCloakInstaller |
                priv::kFlagCloakSystemUI | priv::kFlagCloakSecCenter;
    bool master_cloak = true;

    FILE* fp = fopen(kCfgPath, "r");
    if (!fp) return;

    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        char* nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        char* cr = strchr(line, '\r');
        if (cr) *cr = '\0';
        if (line[0] == '\0' || line[0] == '#') continue;

        char* eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char* k = line;
        const char* v = eq + 1;

        if (strcmp(k, "hidden_uid") == 0) {
            int uid = atoi(v);
            if (uid > 0 && uid < 10000) out.hidden_uid = uid;
        } else if (strcmp(k, "cloak") == 0) {
            master_cloak = (atoi(v) != 0);
        } else if (strcmp(k, "cloak_home") == 0) {
            if (atoi(v) == 0) out.flags &= ~priv::kFlagCloakHome;
            else out.flags |= priv::kFlagCloakHome;
        } else if (strcmp(k, "cloak_resolver") == 0) {
            if (atoi(v) == 0) out.flags &= ~priv::kFlagCloakResolver;
            else out.flags |= priv::kFlagCloakResolver;
        } else if (strcmp(k, "cloak_installer") == 0) {
            if (atoi(v) == 0) out.flags &= ~priv::kFlagCloakInstaller;
            else out.flags |= priv::kFlagCloakInstaller;
        } else if (strcmp(k, "cloak_systemui") == 0) {
            if (atoi(v) == 0) out.flags &= ~priv::kFlagCloakSystemUI;
            else out.flags |= priv::kFlagCloakSystemUI;
        } else if (strcmp(k, "cloak_seccenter") == 0) {
            if (atoi(v) == 0) out.flags &= ~priv::kFlagCloakSecCenter;
            else out.flags |= priv::kFlagCloakSecCenter;
        }
    }
    fclose(fp);
    if (!master_cloak) {
        out.flags &= ~(priv::kFlagCloakHome | priv::kFlagCloakResolver | priv::kFlagCloakInstaller |
                       priv::kFlagCloakSystemUI | priv::kFlagCloakSecCenter);
    }
}

void companion_handler(int client_fd) {
    priv::CompanionConfig cfg{};
    companion_load_config(cfg);

    const uint8_t* p = reinterpret_cast<const uint8_t*>(&cfg);
    size_t left = sizeof(cfg);
    while (left > 0) {
        ssize_t n = send(client_fd, p, left, MSG_NOSIGNAL);
        if (n <= 0) break;
        p += n;
        left -= static_cast<size_t>(n);
    }
}

bool read_companion_config(zygisk::Api* api, priv::CompanionConfig& out) {
    int fd = api->connectCompanion();
    if (fd < 0) return false;

    uint8_t* p = reinterpret_cast<uint8_t*>(&out);
    size_t got = 0;
    while (got < sizeof(out)) {
        ssize_t n = read(fd, p + got, sizeof(out) - got);
        if (n <= 0) break;
        got += static_cast<size_t>(n);
    }
    close(fd);
    return got == sizeof(out) && out.magic == priv::kCfgMagic;
}

bool match_proc(const char* proc, const char* base) {
    if (!proc || !base) return false;
    size_t n = strlen(base);
    return strcmp(proc, base) == 0 || (strncmp(proc, base, n) == 0 && proc[n] == ':');
}

class PrivSpaceModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api* api, JNIEnv* env) override {
        api_ = api;
        env_ = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs* args) override {
        if (!args || !args->nice_name || !env_ || !api_) {
            if (api_) api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        const char* proc = env_->GetStringUTFChars(args->nice_name, nullptr);
        if (!proc) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        uint32_t needed_flag = 0;
        if (match_proc(proc, "com.miui.home")) {
            needed_flag = priv::kFlagCloakHome;
        } else if (match_proc(proc, "com.android.intentresolver")) {
            needed_flag = priv::kFlagCloakResolver;
        } else if (match_proc(proc, "com.miui.packageinstaller")) {
            needed_flag = priv::kFlagCloakInstaller;
        } else if (match_proc(proc, "com.android.systemui")) {
            needed_flag = priv::kFlagCloakSystemUI;
        } else if (match_proc(proc, "com.miui.securitycenter")) {
            needed_flag = priv::kFlagCloakSecCenter;
        }

        char proc_copy[64]{};
        if (needed_flag != 0) {
            strncpy(proc_copy, proc, sizeof(proc_copy) - 1);
        }
        env_->ReleaseStringUTFChars(args->nice_name, proc);
        if (env_->ExceptionCheck()) env_->ExceptionClear();

        if (needed_flag == 0) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        priv::CompanionConfig cfg{};
        if (!read_companion_config(api_, cfg)) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        const int32_t calling_user = static_cast<int32_t>(args->uid) / 100000;
        if (cfg.hidden_uid <= 0 || calling_user == cfg.hidden_uid || (cfg.flags & needed_flag) == 0) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        if (!priv::install_cloak_hook(api_, env_, cfg)) {
            LOGE("failed to install cloak hook in %s", proc_copy);
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        LOGI("cloak active in %s (hidden_uid=%d)", proc_copy, cfg.hidden_uid);
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs*) override {
        if (api_) api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

private:
    zygisk::Api* api_ = nullptr;
    JNIEnv* env_ = nullptr;
};

} // namespace

REGISTER_ZYGISK_MODULE(PrivSpaceModule)
REGISTER_ZYGISK_COMPANION(companion_handler)
