#include "cloak_hook.hpp"

#include <android/log.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "PrivSpaceHook", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "PrivSpaceHook", __VA_ARGS__)

namespace priv {

namespace {

using TransactFn = jboolean (*)(JNIEnv*, jobject, jint, jobject, jobject, jint);

TransactFn g_orig_transact = nullptr;
CompanionConfig g_cfg{};

enum SvcKind : uint8_t {
    kSvcUnknown = 0,
    kSvcOther = 1,
    kSvcUserMgr = 2,
    kSvcLauncherApps = 3,
};

constexpr size_t kCacheBuckets = 32;
constexpr size_t kCacheWays = 4;

struct BinderSlot {
    jlong native_ptr;
    jweak weak_obj;
    SvcKind kind;
};

BinderSlot g_cache[kCacheBuckets][kCacheWays]{};
uint8_t g_cache_rr[kCacheBuckets]{};
pthread_rwlock_t g_cache_rw = PTHREAD_RWLOCK_INITIALIZER;
pthread_mutex_t g_init_mu = PTHREAD_MUTEX_INITIALIZER;
pthread_key_t g_reentry_key{};
bool g_reentry_key_ready = false;

struct JniCache {
    bool tried = false;
    bool valid = false;

    jfieldID fid_bp_native_data = nullptr;
    jmethodID mid_bp_get_desc = nullptr;

    jclass cls_system = nullptr;
    jmethodID mid_sys_id_hash = nullptr;

    jmethodID mid_parcel_data_pos = nullptr;
    jmethodID mid_parcel_set_pos = nullptr;
    jmethodID mid_parcel_set_size = nullptr;
    jmethodID mid_parcel_read_ex_code = nullptr;
    jmethodID mid_parcel_write_no_ex = nullptr;
    jmethodID mid_parcel_enforce_iface = nullptr;
    jmethodID mid_parcel_read_int = nullptr;
    jmethodID mid_parcel_write_int = nullptr;
    jmethodID mid_parcel_read_str = nullptr;
    jmethodID mid_parcel_write_str = nullptr;
    jmethodID mid_parcel_create_int_arr = nullptr;
    jmethodID mid_parcel_write_int_arr = nullptr;
    jmethodID mid_parcel_create_typed_list = nullptr;
    jmethodID mid_parcel_write_typed_list = nullptr;
    jmethodID mid_parcel_read_typed_obj = nullptr;
    jmethodID mid_parcel_write_typed_obj = nullptr;

    jclass cls_array_list = nullptr;
    jmethodID mid_list_ctor_cap = nullptr;
    jmethodID mid_list_size = nullptr;
    jmethodID mid_list_get = nullptr;
    jmethodID mid_list_add = nullptr;

    jobject obj_userinfo_creator = nullptr;
    jfieldID fid_userinfo_id = nullptr;
    jfieldID fid_userinfo_flags = nullptr;
    jfieldID fid_userinfo_pgid = nullptr;
    jfieldID fid_userinfo_type = nullptr;

    jobject obj_userhandle_creator = nullptr;
    jmethodID mid_uh_get_id = nullptr;

    jclass cls_parceled_slice = nullptr;
    jmethodID mid_slice_empty = nullptr;

    int tx_um_get_profile_ids = -1;
    int tx_um_get_profile_ids_ex = -1;
    int tx_um_get_profiles = -1;
    int tx_um_get_users = -1;
    int tx_um_get_profile_parent_id = -1;
    int tx_um_get_profile_parent = -1;
    int tx_um_is_same_profile_group = -1;
    int tx_um_get_user_info = -1;
    int tx_um_is_quiet_mode = -1;
    int tx_um_get_profile_type = -1;
    int tx_um_get_icon_badge = -1;
    int tx_um_get_badge = -1;
    int tx_um_get_statusbar_icon = -1;
    int tx_um_has_badge = -1;

    int tx_la_get_user_profiles = -1;
    int tx_la_get_launcher_activities = -1;
    int tx_la_get_launcher_user_info = -1;
    int tx_la_is_pkg_enabled = -1;

    int min_tx = 0x7fffffff;
    int max_tx = -1;
};

JniCache g_jni{};

bool clear_exc(JNIEnv* env) {
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return true;
    }
    return false;
}

jmethodID get_mid(JNIEnv* env, jclass cls, const char* name, const char* sig) {
    if (!cls) return nullptr;
    jmethodID m = env->GetMethodID(cls, name, sig);
    if (clear_exc(env)) return nullptr;
    return m;
}

jmethodID get_smid(JNIEnv* env, jclass cls, const char* name, const char* sig) {
    if (!cls) return nullptr;
    jmethodID m = env->GetStaticMethodID(cls, name, sig);
    if (clear_exc(env)) return nullptr;
    return m;
}

jfieldID get_fid(JNIEnv* env, jclass cls, const char* name, const char* sig) {
    if (!cls) return nullptr;
    jfieldID f = env->GetFieldID(cls, name, sig);
    if (clear_exc(env)) return nullptr;
    return f;
}

jclass make_global_cls(JNIEnv* env, const char* name) {
    jclass local = env->FindClass(name);
    if (clear_exc(env) || !local) {
        if (local) env->DeleteLocalRef(local);
        return nullptr;
    }
    jclass g = static_cast<jclass>(env->NewGlobalRef(local));
    env->DeleteLocalRef(local);
    return g;
}

jobject load_creator(JNIEnv* env, const char* cls_name, jclass* out_cls = nullptr) {
    jclass cls = env->FindClass(cls_name);
    if (clear_exc(env) || !cls) {
        if (cls) env->DeleteLocalRef(cls);
        return nullptr;
    }
    jfieldID fid = env->GetStaticFieldID(cls, "CREATOR", "Landroid/os/Parcelable$Creator;");
    jobject g_cr = nullptr;
    if (!clear_exc(env) && fid) {
        jobject cr = env->GetStaticObjectField(cls, fid);
        if (!clear_exc(env) && cr) {
            g_cr = env->NewGlobalRef(cr);
            env->DeleteLocalRef(cr);
        }
    }
    if (out_cls) {
        *out_cls = static_cast<jclass>(env->NewGlobalRef(cls));
    }
    env->DeleteLocalRef(cls);
    clear_exc(env);
    return g_cr;
}

int read_static_tx(JNIEnv* env, jclass cls, const char* field, int& min_tx, int& max_tx) {
    if (!cls) return -1;
    jfieldID fid = env->GetStaticFieldID(cls, field, "I");
    if (clear_exc(env) || !fid) return -1;
    jint val = env->GetStaticIntField(cls, fid);
    if (clear_exc(env)) return -1;
    if (val > 0) {
        if (val < min_tx) min_tx = val;
        if (val > max_tx) max_tx = val;
    }
    return static_cast<int>(val);
}

bool ensure_jni_init(JNIEnv* env) {
    if (__atomic_load_n(&g_jni.tried, __ATOMIC_ACQUIRE)) {
        return g_jni.valid;
    }
    pthread_mutex_lock(&g_init_mu);
    if (g_jni.tried) {
        bool ok = g_jni.valid;
        pthread_mutex_unlock(&g_init_mu);
        return ok;
    }

    jclass cls_bp = env->FindClass("android/os/BinderProxy");
    if (!clear_exc(env) && cls_bp) {
        g_jni.fid_bp_native_data = get_fid(env, cls_bp, "mNativeData", "J");
        g_jni.mid_bp_get_desc = get_mid(env, cls_bp, "getInterfaceDescriptor", "()Ljava/lang/String;");
        env->DeleteLocalRef(cls_bp);
    }
    g_jni.cls_system = make_global_cls(env, "java/lang/System");
    if (g_jni.cls_system) {
        g_jni.mid_sys_id_hash =
            get_smid(env, g_jni.cls_system, "identityHashCode", "(Ljava/lang/Object;)I");
    }

    jclass cls_parcel = env->FindClass("android/os/Parcel");
    if (!clear_exc(env) && cls_parcel) {
        g_jni.mid_parcel_data_pos = get_mid(env, cls_parcel, "dataPosition", "()I");
        g_jni.mid_parcel_set_pos = get_mid(env, cls_parcel, "setDataPosition", "(I)V");
        g_jni.mid_parcel_set_size = get_mid(env, cls_parcel, "setDataSize", "(I)V");
        g_jni.mid_parcel_read_ex_code = get_mid(env, cls_parcel, "readExceptionCode", "()I");
        g_jni.mid_parcel_write_no_ex = get_mid(env, cls_parcel, "writeNoException", "()V");
        g_jni.mid_parcel_enforce_iface =
            get_mid(env, cls_parcel, "enforceInterface", "(Ljava/lang/String;)V");
        g_jni.mid_parcel_read_int = get_mid(env, cls_parcel, "readInt", "()I");
        g_jni.mid_parcel_write_int = get_mid(env, cls_parcel, "writeInt", "(I)V");
        g_jni.mid_parcel_read_str = get_mid(env, cls_parcel, "readString", "()Ljava/lang/String;");
        g_jni.mid_parcel_write_str =
            get_mid(env, cls_parcel, "writeString", "(Ljava/lang/String;)V");
        g_jni.mid_parcel_create_int_arr = get_mid(env, cls_parcel, "createIntArray", "()[I");
        g_jni.mid_parcel_write_int_arr = get_mid(env, cls_parcel, "writeIntArray", "([I)V");
        g_jni.mid_parcel_create_typed_list = get_mid(
            env, cls_parcel, "createTypedArrayList", "(Landroid/os/Parcelable$Creator;)Ljava/util/ArrayList;");
        g_jni.mid_parcel_write_typed_list =
            get_mid(env, cls_parcel, "writeTypedList", "(Ljava/util/List;I)V");
        g_jni.mid_parcel_read_typed_obj = get_mid(
            env, cls_parcel, "readTypedObject", "(Landroid/os/Parcelable$Creator;)Ljava/lang/Object;");
        g_jni.mid_parcel_write_typed_obj =
            get_mid(env, cls_parcel, "writeTypedObject", "(Landroid/os/Parcelable;I)V");
        env->DeleteLocalRef(cls_parcel);
    }

    g_jni.cls_array_list = make_global_cls(env, "java/util/ArrayList");
    if (g_jni.cls_array_list) {
        g_jni.mid_list_ctor_cap = get_mid(env, g_jni.cls_array_list, "<init>", "(I)V");
        g_jni.mid_list_size = get_mid(env, g_jni.cls_array_list, "size", "()I");
        g_jni.mid_list_get = get_mid(env, g_jni.cls_array_list, "get", "(I)Ljava/lang/Object;");
        g_jni.mid_list_add = get_mid(env, g_jni.cls_array_list, "add", "(Ljava/lang/Object;)Z");
    }

    jclass cls_ui = nullptr;
    g_jni.obj_userinfo_creator = load_creator(env, "android/content/pm/UserInfo", &cls_ui);
    if (cls_ui) {
        g_jni.fid_userinfo_id = get_fid(env, cls_ui, "id", "I");
        g_jni.fid_userinfo_flags = get_fid(env, cls_ui, "flags", "I");
        g_jni.fid_userinfo_pgid = get_fid(env, cls_ui, "profileGroupId", "I");
        g_jni.fid_userinfo_type = get_fid(env, cls_ui, "userType", "Ljava/lang/String;");
        env->DeleteGlobalRef(cls_ui);
    }

    jclass cls_uh = nullptr;
    g_jni.obj_userhandle_creator = load_creator(env, "android/os/UserHandle", &cls_uh);
    if (cls_uh) {
        g_jni.mid_uh_get_id = get_mid(env, cls_uh, "getIdentifier", "()I");
        env->DeleteGlobalRef(cls_uh);
    }

    g_jni.cls_parceled_slice = make_global_cls(env, "android/content/pm/ParceledListSlice");
    if (g_jni.cls_parceled_slice) {
        g_jni.mid_slice_empty = get_smid(
            env, g_jni.cls_parceled_slice, "emptyList", "()Landroid/content/pm/ParceledListSlice;");
    }

    jclass cls_um = env->FindClass("android/os/IUserManager$Stub");
    if (!clear_exc(env) && cls_um) {
        g_jni.tx_um_get_profile_ids =
            read_static_tx(env, cls_um, "TRANSACTION_getProfileIds", g_jni.min_tx, g_jni.max_tx);
        g_jni.tx_um_get_profile_ids_ex = read_static_tx(
            env, cls_um, "TRANSACTION_getProfileIdsExcludingHidden", g_jni.min_tx, g_jni.max_tx);
        g_jni.tx_um_get_profiles =
            read_static_tx(env, cls_um, "TRANSACTION_getProfiles", g_jni.min_tx, g_jni.max_tx);
        g_jni.tx_um_get_users =
            read_static_tx(env, cls_um, "TRANSACTION_getUsers", g_jni.min_tx, g_jni.max_tx);
        g_jni.tx_um_get_profile_parent_id = read_static_tx(
            env, cls_um, "TRANSACTION_getProfileParentId", g_jni.min_tx, g_jni.max_tx);
        g_jni.tx_um_get_profile_parent =
            read_static_tx(env, cls_um, "TRANSACTION_getProfileParent", g_jni.min_tx, g_jni.max_tx);
        g_jni.tx_um_is_same_profile_group = read_static_tx(
            env, cls_um, "TRANSACTION_isSameProfileGroup", g_jni.min_tx, g_jni.max_tx);
        g_jni.tx_um_get_user_info =
            read_static_tx(env, cls_um, "TRANSACTION_getUserInfo", g_jni.min_tx, g_jni.max_tx);
        g_jni.tx_um_is_quiet_mode = read_static_tx(
            env, cls_um, "TRANSACTION_isQuietModeEnabled", g_jni.min_tx, g_jni.max_tx);
        g_jni.tx_um_get_profile_type =
            read_static_tx(env, cls_um, "TRANSACTION_getProfileType", g_jni.min_tx, g_jni.max_tx);
        g_jni.tx_um_get_icon_badge = read_static_tx(
            env, cls_um, "TRANSACTION_getUserIconBadgeResId", g_jni.min_tx, g_jni.max_tx);
        g_jni.tx_um_get_badge =
            read_static_tx(env, cls_um, "TRANSACTION_getUserBadgeResId", g_jni.min_tx, g_jni.max_tx);
        g_jni.tx_um_get_statusbar_icon = read_static_tx(
            env, cls_um, "TRANSACTION_getUserStatusBarIconResId", g_jni.min_tx, g_jni.max_tx);
        g_jni.tx_um_has_badge =
            read_static_tx(env, cls_um, "TRANSACTION_hasBadge", g_jni.min_tx, g_jni.max_tx);
        env->DeleteLocalRef(cls_um);
    }

    jclass cls_la = env->FindClass("android/content/pm/ILauncherApps$Stub");
    if (!clear_exc(env) && cls_la) {
        g_jni.tx_la_get_user_profiles =
            read_static_tx(env, cls_la, "TRANSACTION_getUserProfiles", g_jni.min_tx, g_jni.max_tx);
        g_jni.tx_la_get_launcher_activities = read_static_tx(
            env, cls_la, "TRANSACTION_getLauncherActivities", g_jni.min_tx, g_jni.max_tx);
        g_jni.tx_la_get_launcher_user_info = read_static_tx(
            env, cls_la, "TRANSACTION_getLauncherUserInfo", g_jni.min_tx, g_jni.max_tx);
        g_jni.tx_la_is_pkg_enabled =
            read_static_tx(env, cls_la, "TRANSACTION_isPackageEnabled", g_jni.min_tx, g_jni.max_tx);
        env->DeleteLocalRef(cls_la);
    }

    bool ok = g_jni.mid_bp_get_desc && g_jni.mid_parcel_data_pos && g_jni.mid_parcel_set_pos &&
              g_jni.mid_parcel_set_size && g_jni.mid_parcel_read_ex_code &&
              g_jni.mid_parcel_write_no_ex && g_jni.mid_parcel_create_int_arr &&
              g_jni.mid_parcel_write_int_arr && g_jni.mid_parcel_create_typed_list &&
              g_jni.mid_parcel_write_typed_list && g_jni.cls_array_list && g_jni.mid_list_ctor_cap &&
              g_jni.mid_list_size && g_jni.mid_list_get && g_jni.mid_list_add &&
              g_jni.obj_userinfo_creator && g_jni.fid_userinfo_id &&
              g_jni.obj_userhandle_creator && g_jni.mid_uh_get_id && (g_jni.min_tx <= g_jni.max_tx);

    g_jni.valid = ok;
    __atomic_store_n(&g_jni.tried, true, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_init_mu);

    if (!ok) {
        LOGE("JNI cache init incomplete");
    }
    return ok;
}

SvcKind classify_desc(const char* desc) {
    if (!desc) return kSvcOther;
    if (strcmp(desc, "android.os.IUserManager") == 0) return kSvcUserMgr;
    if (strcmp(desc, "android.content.pm.ILauncherApps") == 0) return kSvcLauncherApps;
    return kSvcOther;
}

SvcKind classify_binder_proxy(JNIEnv* env, jobject thiz) {
    jlong native_ptr = 0;
    if (g_jni.fid_bp_native_data) {
        native_ptr = env->GetLongField(thiz, g_jni.fid_bp_native_data);
        if (clear_exc(env)) native_ptr = 0;
    }
    if (native_ptr == 0 && g_jni.cls_system && g_jni.mid_sys_id_hash) {
        native_ptr = static_cast<jlong>(
            env->CallStaticIntMethod(g_jni.cls_system, g_jni.mid_sys_id_hash, thiz));
        if (clear_exc(env)) native_ptr = 0;
    }
    if (native_ptr == 0) return kSvcOther;

    const size_t bucket =
        (static_cast<uint64_t>(native_ptr) ^ (static_cast<uint64_t>(native_ptr) >> 4)) &
        (kCacheBuckets - 1);

    pthread_rwlock_rdlock(&g_cache_rw);
    for (size_t w = 0; w < kCacheWays; ++w) {
        const BinderSlot& slot = g_cache[bucket][w];
        if (slot.kind != kSvcUnknown && slot.native_ptr == native_ptr && slot.weak_obj &&
            env->IsSameObject(thiz, slot.weak_obj)) {
            SvcKind k = slot.kind;
            pthread_rwlock_unlock(&g_cache_rw);
            return k;
        }
    }
    pthread_rwlock_unlock(&g_cache_rw);

    auto jdesc = static_cast<jstring>(env->CallObjectMethod(thiz, g_jni.mid_bp_get_desc));
    if (clear_exc(env)) {
        if (jdesc) env->DeleteLocalRef(jdesc);
        return kSvcOther;
    }
    SvcKind kind = kSvcOther;
    if (jdesc) {
        const char* desc = env->GetStringUTFChars(jdesc, nullptr);
        if (desc) {
            kind = classify_desc(desc);
            env->ReleaseStringUTFChars(jdesc, desc);
        }
        clear_exc(env);
        env->DeleteLocalRef(jdesc);
    }

    jweak new_weak = env->NewWeakGlobalRef(thiz);
    clear_exc(env);
    if (new_weak) {
        jweak old_weak = nullptr;
        pthread_rwlock_wrlock(&g_cache_rw);
        size_t target_way = kCacheWays;
        for (size_t w = 0; w < kCacheWays; ++w) {
            if (g_cache[bucket][w].kind == kSvcUnknown ||
                (g_cache[bucket][w].weak_obj &&
                 env->IsSameObject(g_cache[bucket][w].weak_obj, nullptr))) {
                target_way = w;
                break;
            }
        }
        if (target_way == kCacheWays) {
            target_way = (g_cache_rr[bucket]++) & (kCacheWays - 1);
        }
        old_weak = g_cache[bucket][target_way].weak_obj;
        g_cache[bucket][target_way].native_ptr = native_ptr;
        g_cache[bucket][target_way].weak_obj = new_weak;
        g_cache[bucket][target_way].kind = kind;
        pthread_rwlock_unlock(&g_cache_rw);
        if (old_weak) env->DeleteWeakGlobalRef(old_weak);
    }
    return kind;
}

void restore_pos(JNIEnv* env, jobject p, jint pos) {
    clear_exc(env);
    if (p && g_jni.mid_parcel_set_pos) {
        env->CallVoidMethod(p, g_jni.mid_parcel_set_pos, pos);
        clear_exc(env);
    }
}

bool prepare_reply_parcel(JNIEnv* env, jobject reply) {
    env->CallVoidMethod(reply, g_jni.mid_parcel_set_size, static_cast<jint>(0));
    if (clear_exc(env)) return false;
    env->CallVoidMethod(reply, g_jni.mid_parcel_set_pos, static_cast<jint>(0));
    if (clear_exc(env)) return false;
    env->CallVoidMethod(reply, g_jni.mid_parcel_write_no_ex);
    return !clear_exc(env);
}

bool write_int_reply(JNIEnv* env, jobject reply, jint val) {
    if (!g_jni.mid_parcel_write_int) return false;
    if (!prepare_reply_parcel(env, reply)) return false;
    env->CallVoidMethod(reply, g_jni.mid_parcel_write_int, val);
    if (clear_exc(env)) return false;
    env->CallVoidMethod(reply, g_jni.mid_parcel_set_pos, static_cast<jint>(0));
    return !clear_exc(env);
}

bool write_null_str_reply(JNIEnv* env, jobject reply) {
    if (!g_jni.mid_parcel_write_str) return false;
    if (!prepare_reply_parcel(env, reply)) return false;
    env->CallVoidMethod(reply, g_jni.mid_parcel_write_str, static_cast<jstring>(nullptr));
    if (clear_exc(env)) return false;
    env->CallVoidMethod(reply, g_jni.mid_parcel_set_pos, static_cast<jint>(0));
    return !clear_exc(env);
}

bool write_null_obj_reply(JNIEnv* env, jobject reply) {
    if (!g_jni.mid_parcel_write_int) return false;
    return write_int_reply(env, reply, 0);
}

bool enforce_parcel_iface(JNIEnv* env, jobject data, const char* iface_name, jint* out_pos) {
    if (!data || !g_jni.mid_parcel_enforce_iface || !out_pos) return false;
    *out_pos = env->CallIntMethod(data, g_jni.mid_parcel_data_pos);
    if (clear_exc(env)) return false;
    env->CallVoidMethod(data, g_jni.mid_parcel_set_pos, static_cast<jint>(0));
    if (clear_exc(env)) return false;
    jstring iface = env->NewStringUTF(iface_name);
    if (!iface || clear_exc(env)) {
        if (iface) env->DeleteLocalRef(iface);
        restore_pos(env, data, *out_pos);
        return false;
    }
    env->CallVoidMethod(data, g_jni.mid_parcel_enforce_iface, iface);
    env->DeleteLocalRef(iface);
    if (clear_exc(env)) {
        restore_pos(env, data, *out_pos);
        return false;
    }
    return true;
}

bool read_um_request_uids(JNIEnv* env, jobject data, int count, jint* uid1, jint* uid2) {
    if (!g_jni.mid_parcel_read_int) return false;
    jint orig_pos = 0;
    if (!enforce_parcel_iface(env, data, "android.os.IUserManager", &orig_pos)) return false;
    *uid1 = env->CallIntMethod(data, g_jni.mid_parcel_read_int);
    bool ok = !clear_exc(env);
    if (ok && count >= 2 && uid2) {
        *uid2 = env->CallIntMethod(data, g_jni.mid_parcel_read_int);
        ok = !clear_exc(env);
    }
    restore_pos(env, data, orig_pos);
    return ok;
}

bool read_la_request_uid(JNIEnv* env, jobject data, int num_prefix_strings, jint* out_uid) {
    if (!g_jni.mid_parcel_read_typed_obj ||
        (num_prefix_strings > 0 && !g_jni.mid_parcel_read_str)) {
        return false;
    }
    jint orig_pos = 0;
    if (!enforce_parcel_iface(env, data, "android.content.pm.ILauncherApps", &orig_pos)) return false;
    for (int i = 0; i < num_prefix_strings; ++i) {
        jobject s = env->CallObjectMethod(data, g_jni.mid_parcel_read_str);
        if (s) env->DeleteLocalRef(s);
        if (clear_exc(env)) {
            restore_pos(env, data, orig_pos);
            return false;
        }
    }
    jobject uh = env->CallObjectMethod(data, g_jni.mid_parcel_read_typed_obj, g_jni.obj_userhandle_creator);
    bool ok = false;
    if (!clear_exc(env) && uh) {
        jint id = env->CallIntMethod(uh, g_jni.mid_uh_get_id);
        if (!clear_exc(env)) {
            *out_uid = id;
            ok = true;
        }
    }
    if (uh) env->DeleteLocalRef(uh);
    restore_pos(env, data, orig_pos);
    return ok;
}

void filter_int_array_reply(JNIEnv* env, jobject reply, jint hidden_uid) {
    jint rpos = env->CallIntMethod(reply, g_jni.mid_parcel_data_pos);
    if (clear_exc(env)) return;

    env->CallVoidMethod(reply, g_jni.mid_parcel_set_pos, static_cast<jint>(0));
    if (clear_exc(env)) {
        restore_pos(env, reply, rpos);
        return;
    }
    jint ex = env->CallIntMethod(reply, g_jni.mid_parcel_read_ex_code);
    if (clear_exc(env) || ex != 0) {
        restore_pos(env, reply, rpos);
        return;
    }

    auto arr = static_cast<jintArray>(env->CallObjectMethod(reply, g_jni.mid_parcel_create_int_arr));
    if (clear_exc(env) || !arr) {
        if (arr) env->DeleteLocalRef(arr);
        restore_pos(env, reply, rpos);
        return;
    }

    const jsize n = env->GetArrayLength(arr);
    jint* elems = (n > 0) ? env->GetIntArrayElements(arr, nullptr) : nullptr;
    if (!elems || clear_exc(env)) {
        if (elems) env->ReleaseIntArrayElements(arr, elems, JNI_ABORT);
        env->DeleteLocalRef(arr);
        restore_pos(env, reply, rpos);
        return;
    }

    bool found = false;
    jsize keep = 0;
    for (jsize i = 0; i < n; ++i) {
        if (elems[i] == hidden_uid) found = true;
        else ++keep;
    }

    if (!found) {
        env->ReleaseIntArrayElements(arr, elems, JNI_ABORT);
        env->DeleteLocalRef(arr);
        restore_pos(env, reply, rpos);
        return;
    }

    jintArray new_arr = env->NewIntArray(keep);
    if (!new_arr || clear_exc(env)) {
        if (new_arr) env->DeleteLocalRef(new_arr);
        env->ReleaseIntArrayElements(arr, elems, JNI_ABORT);
        env->DeleteLocalRef(arr);
        restore_pos(env, reply, rpos);
        return;
    }

    if (keep > 0) {
        jint stack_buf[16];
        jint* heap_buf = (keep <= 16) ? nullptr : static_cast<jint*>(malloc(sizeof(jint) * static_cast<size_t>(keep)));
        jint* out = heap_buf ? heap_buf : stack_buf;
        jsize max_copy = heap_buf ? keep : 16;
        jsize idx = 0;
        for (jsize i = 0; i < n && idx < max_copy; ++i) {
            if (elems[i] != hidden_uid) out[idx++] = elems[i];
        }
        env->SetIntArrayRegion(new_arr, 0, idx, out);
        if (heap_buf) free(heap_buf);
    }

    env->ReleaseIntArrayElements(arr, elems, JNI_ABORT);
    env->DeleteLocalRef(arr);

    if (prepare_reply_parcel(env, reply)) {
        env->CallVoidMethod(reply, g_jni.mid_parcel_write_int_arr, new_arr);
        if (!clear_exc(env)) {
            env->CallVoidMethod(reply, g_jni.mid_parcel_set_pos, static_cast<jint>(0));
            clear_exc(env);
        }
    }
    env->DeleteLocalRef(new_arr);
}

void filter_typed_list_reply(JNIEnv* env, jobject reply, jobject creator, bool is_userinfo, jint hidden_uid) {
    jint rpos = env->CallIntMethod(reply, g_jni.mid_parcel_data_pos);
    if (clear_exc(env)) return;

    env->CallVoidMethod(reply, g_jni.mid_parcel_set_pos, static_cast<jint>(0));
    if (clear_exc(env)) {
        restore_pos(env, reply, rpos);
        return;
    }
    jint ex = env->CallIntMethod(reply, g_jni.mid_parcel_read_ex_code);
    if (clear_exc(env) || ex != 0) {
        restore_pos(env, reply, rpos);
        return;
    }

    jobject list = env->CallObjectMethod(reply, g_jni.mid_parcel_create_typed_list, creator);
    if (clear_exc(env) || !list) {
        if (list) env->DeleteLocalRef(list);
        restore_pos(env, reply, rpos);
        return;
    }

    const jint n = env->CallIntMethod(list, g_jni.mid_list_size);
    if (clear_exc(env) || n <= 0) {
        env->DeleteLocalRef(list);
        restore_pos(env, reply, rpos);
        return;
    }

    bool found = false;
    for (jint i = 0; i < n; ++i) {
        jobject item = env->CallObjectMethod(list, g_jni.mid_list_get, i);
        if (!clear_exc(env) && item) {
            jint id = is_userinfo
                          ? env->GetIntField(item, g_jni.fid_userinfo_id)
                          : env->CallIntMethod(item, g_jni.mid_uh_get_id);
            if (!clear_exc(env) && id == hidden_uid) {
                found = true;
            }
            env->DeleteLocalRef(item);
            if (found) break;
        } else if (item) {
            env->DeleteLocalRef(item);
        }
    }

    if (!found) {
        env->DeleteLocalRef(list);
        restore_pos(env, reply, rpos);
        return;
    }

    jobject filtered = env->NewObject(g_jni.cls_array_list, g_jni.mid_list_ctor_cap, n);
    if (!filtered || clear_exc(env)) {
        if (filtered) env->DeleteLocalRef(filtered);
        env->DeleteLocalRef(list);
        restore_pos(env, reply, rpos);
        return;
    }

    for (jint i = 0; i < n; ++i) {
        jobject item = env->CallObjectMethod(list, g_jni.mid_list_get, i);
        if (!clear_exc(env) && item) {
            jint id = is_userinfo
                          ? env->GetIntField(item, g_jni.fid_userinfo_id)
                          : env->CallIntMethod(item, g_jni.mid_uh_get_id);
            if (!clear_exc(env) && id != hidden_uid) {
                env->CallBooleanMethod(filtered, g_jni.mid_list_add, item);
                clear_exc(env);
            }
            env->DeleteLocalRef(item);
        } else if (item) {
            env->DeleteLocalRef(item);
        }
    }

    env->DeleteLocalRef(list);

    if (prepare_reply_parcel(env, reply)) {
        env->CallVoidMethod(reply, g_jni.mid_parcel_write_typed_list, filtered, static_cast<jint>(1));
        if (!clear_exc(env)) {
            env->CallVoidMethod(reply, g_jni.mid_parcel_set_pos, static_cast<jint>(0));
            clear_exc(env);
        }
    }
    env->DeleteLocalRef(filtered);
}

void sanitize_userinfo_reply(JNIEnv* env, jobject reply, jint hidden_uid) {
    if (!g_jni.mid_parcel_read_typed_obj || !g_jni.mid_parcel_write_typed_obj) return;
    jint rpos = env->CallIntMethod(reply, g_jni.mid_parcel_data_pos);
    if (clear_exc(env)) return;

    env->CallVoidMethod(reply, g_jni.mid_parcel_set_pos, static_cast<jint>(0));
    if (clear_exc(env)) {
        restore_pos(env, reply, rpos);
        return;
    }
    jint ex = env->CallIntMethod(reply, g_jni.mid_parcel_read_ex_code);
    if (clear_exc(env) || ex != 0) {
        restore_pos(env, reply, rpos);
        return;
    }

    jobject ui = env->CallObjectMethod(reply, g_jni.mid_parcel_read_typed_obj, g_jni.obj_userinfo_creator);
    if (clear_exc(env) || !ui) {
        if (ui) env->DeleteLocalRef(ui);
        restore_pos(env, reply, rpos);
        return;
    }

    jint id = env->GetIntField(ui, g_jni.fid_userinfo_id);
    if (clear_exc(env) || id != hidden_uid) {
        env->DeleteLocalRef(ui);
        restore_pos(env, reply, rpos);
        return;
    }

    if (g_jni.fid_userinfo_flags) {
        jint f = env->GetIntField(ui, g_jni.fid_userinfo_flags);
        if (!clear_exc(env)) {
            // Strip FLAG_MANAGED_PROFILE (0x20) and FLAG_PROFILE (0x1000) without nulling UserInfo.
            env->SetIntField(ui, g_jni.fid_userinfo_flags, f & ~0x1020);
            clear_exc(env);
        }
    }
    if (g_jni.fid_userinfo_pgid) {
        env->SetIntField(ui, g_jni.fid_userinfo_pgid, static_cast<jint>(-10000));
        clear_exc(env);
    }
    if (g_jni.fid_userinfo_type) {
        jstring sec = env->NewStringUTF("android.os.usertype.full.SECONDARY");
        if (sec && !clear_exc(env)) {
            env->SetObjectField(ui, g_jni.fid_userinfo_type, sec);
            clear_exc(env);
        }
        if (sec) env->DeleteLocalRef(sec);
    }

    if (prepare_reply_parcel(env, reply)) {
        env->CallVoidMethod(reply, g_jni.mid_parcel_write_typed_obj, ui, static_cast<jint>(1));
        if (!clear_exc(env)) {
            env->CallVoidMethod(reply, g_jni.mid_parcel_set_pos, static_cast<jint>(0));
            clear_exc(env);
        }
    }
    env->DeleteLocalRef(ui);
}

bool try_block_launcher_activities(JNIEnv* env, jobject data, jobject reply, jint hidden_uid) {
    if (!g_jni.mid_parcel_write_typed_obj || !g_jni.cls_parceled_slice || !g_jni.mid_slice_empty) {
        return false;
    }
    jint uid = -1;
    if (!read_la_request_uid(env, data, 2, &uid) || uid != hidden_uid) {
        return false;
    }

    jobject empty = env->CallStaticObjectMethod(g_jni.cls_parceled_slice, g_jni.mid_slice_empty);
    if (clear_exc(env) || !empty) {
        if (empty) env->DeleteLocalRef(empty);
        return false;
    }

    bool wrote = false;
    if (prepare_reply_parcel(env, reply)) {
        env->CallVoidMethod(reply, g_jni.mid_parcel_write_typed_obj, empty, static_cast<jint>(1));
        if (!clear_exc(env)) {
            env->CallVoidMethod(reply, g_jni.mid_parcel_set_pos, static_cast<jint>(0));
            wrote = !clear_exc(env);
        }
    }
    env->DeleteLocalRef(empty);
    return wrote;
}

jboolean hooked_transact_native(JNIEnv* env, jobject thiz, jint code, jobject data, jobject reply,
                                jint flags) {
    if (!thiz || !reply) {
        return g_orig_transact(env, thiz, code, data, reply, flags);
    }
    if (g_reentry_key_ready && pthread_getspecific(g_reentry_key) != nullptr) {
        return g_orig_transact(env, thiz, code, data, reply, flags);
    }

    struct ReentrancyGuard {
        bool active;
        explicit ReentrancyGuard() : active(g_reentry_key_ready) {
            if (active) pthread_setspecific(g_reentry_key, reinterpret_cast<void*>(1));
        }
        ~ReentrancyGuard() {
            if (active) pthread_setspecific(g_reentry_key, nullptr);
        }
    } guard;

    if (!ensure_jni_init(env)) {
        return g_orig_transact(env, thiz, code, data, reply, flags);
    }
    if (code < g_jni.min_tx || code > g_jni.max_tx) {
        return g_orig_transact(env, thiz, code, data, reply, flags);
    }

    const SvcKind kind = classify_binder_proxy(env, thiz);
    if (kind == kSvcUserMgr) {
        const bool is_ids = (code == g_jni.tx_um_get_profile_ids || code == g_jni.tx_um_get_profile_ids_ex);
        const bool is_list = (code == g_jni.tx_um_get_profiles || code == g_jni.tx_um_get_users);
        if (is_ids || is_list) {
            jboolean res = g_orig_transact(env, thiz, code, data, reply, flags);
            if (res && !clear_exc(env)) {
                if (is_ids) {
                    filter_int_array_reply(env, reply, g_cfg.hidden_uid);
                } else {
                    filter_typed_list_reply(env, reply, g_jni.obj_userinfo_creator, true, g_cfg.hidden_uid);
                }
            }
            return res;
        }
        if (code == g_jni.tx_um_is_same_profile_group) {
            jint u1 = -1, u2 = -1;
            if (read_um_request_uids(env, data, 2, &u1, &u2) &&
                (u1 == g_cfg.hidden_uid || u2 == g_cfg.hidden_uid) &&
                write_int_reply(env, reply, 0)) {
                return JNI_TRUE;
            }
        } else {
            jint u1 = -1;
            if (read_um_request_uids(env, data, 1, &u1, nullptr) && u1 == g_cfg.hidden_uid) {
                if (code == g_jni.tx_um_get_profile_parent_id) {
                    if (write_int_reply(env, reply, -10000)) return JNI_TRUE;
                } else if (code == g_jni.tx_um_get_profile_parent) {
                    if (write_null_obj_reply(env, reply)) return JNI_TRUE;
                } else if (code == g_jni.tx_um_is_quiet_mode) {
                    if (write_int_reply(env, reply, 1)) return JNI_TRUE;
                } else if (code == g_jni.tx_um_get_profile_type) {
                    if (write_null_str_reply(env, reply)) return JNI_TRUE;
                } else if (code == g_jni.tx_um_get_icon_badge || code == g_jni.tx_um_get_badge ||
                           code == g_jni.tx_um_get_statusbar_icon || code == g_jni.tx_um_has_badge) {
                    if (write_int_reply(env, reply, 0)) return JNI_TRUE;
                } else if (code == g_jni.tx_um_get_user_info) {
                    jboolean res = g_orig_transact(env, thiz, code, data, reply, flags);
                    if (res && !clear_exc(env)) {
                        sanitize_userinfo_reply(env, reply, g_cfg.hidden_uid);
                    }
                    return res;
                }
            }
        }
    } else if (kind == kSvcLauncherApps) {
        if (code == g_jni.tx_la_get_launcher_activities) {
            if (try_block_launcher_activities(env, data, reply, g_cfg.hidden_uid)) {
                return JNI_TRUE;
            }
        } else if (code == g_jni.tx_la_get_launcher_user_info) {
            jint uid = -1;
            if (read_la_request_uid(env, data, 0, &uid) && uid == g_cfg.hidden_uid &&
                write_null_obj_reply(env, reply)) {
                return JNI_TRUE;
            }
        } else if (code == g_jni.tx_la_is_pkg_enabled) {
            jint uid = -1;
            if (read_la_request_uid(env, data, 2, &uid) && uid == g_cfg.hidden_uid &&
                write_int_reply(env, reply, 0)) {
                return JNI_TRUE;
            }
        } else if (code == g_jni.tx_la_get_user_profiles) {
            jboolean res = g_orig_transact(env, thiz, code, data, reply, flags);
            if (res && !clear_exc(env)) {
                filter_typed_list_reply(env, reply, g_jni.obj_userhandle_creator, false, g_cfg.hidden_uid);
            }
            return res;
        }
    }

    return g_orig_transact(env, thiz, code, data, reply, flags);
}

} // namespace

bool install_cloak_hook(zygisk::Api* api, JNIEnv* env, const CompanionConfig& cfg) {
    if (!api || !env) return false;
    g_cfg = cfg;
    if (!g_reentry_key_ready) {
        if (pthread_key_create(&g_reentry_key, nullptr) == 0) {
            g_reentry_key_ready = true;
        }
    }

    JNINativeMethod methods[] = {
        {
            "transactNative",
            "(ILandroid/os/Parcel;Landroid/os/Parcel;I)Z",
            reinterpret_cast<void*>(hooked_transact_native),
        },
    };

    api->hookJniNativeMethods(env, "android/os/BinderProxy", methods, 1);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    }
    g_orig_transact = reinterpret_cast<TransactFn>(methods[0].fnPtr);
    if (!g_orig_transact || g_orig_transact == hooked_transact_native) {
        LOGE("hookJniNativeMethods did not return original transactNative");
        return false;
    }
    return true;
}

} // namespace priv
