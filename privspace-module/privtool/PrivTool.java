import android.content.IntentSender;
import android.os.IBinder;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;

public final class PrivTool {

    private static Class<?> clsServiceManager;
    private static Method midGetService;

    private static void initServiceManager() throws Exception {
        if (clsServiceManager == null) {
            clsServiceManager = Class.forName("android.os.ServiceManager");
            midGetService = clsServiceManager.getMethod("getService", String.class);
        }
    }

    private static Object getStub(String serviceName, String stubClassName) throws Exception {
        initServiceManager();
        IBinder b = (IBinder) midGetService.invoke(null, serviceName);
        if (b == null) {
            throw new IllegalStateException("Service not found: " + serviceName);
        }
        Class<?> stub = Class.forName(stubClassName);
        Method asIface = stub.getMethod("asInterface", IBinder.class);
        return asIface.invoke(null, b);
    }

    private static int readIntField(Object obj, String fieldName, int defVal) {
        try {
            Field f = obj.getClass().getField(fieldName);
            return f.getInt(obj);
        } catch (Throwable t) {
            try {
                Class<?> c = obj.getClass();
                while (c != null) {
                    try {
                        Field f = c.getDeclaredField(fieldName);
                        f.setAccessible(true);
                        return f.getInt(obj);
                    } catch (NoSuchFieldException ignored) {
                        c = c.getSuperclass();
                    }
                }
            } catch (Throwable ignored) {}
            return defVal;
        }
    }

    private static boolean callBool(Object target, String name, Class<?>[] types, Object... args) throws Exception {
        Method m = target.getClass().getMethod(name, types);
        Object r = m.invoke(target, args);
        return r instanceof Boolean && (Boolean) r;
    }

    private static int callInt(Object target, String name, Class<?>[] types, Object... args) throws Exception {
        Method m = target.getClass().getMethod(name, types);
        Object r = m.invoke(target, args);
        return (r instanceof Integer) ? (Integer) r : -1;
    }

    private static final int FLAG_MANAGED_PROFILE = 0x20; // UserInfo.FLAG_MANAGED_PROFILE

    /**
     * True, after telling the caller, if `uid` is not a managed profile. Anything else (the owner's
     * other users, XSpace) must never be stopped or restricted because of a wrong id in the config.
     */
    private static boolean reportAbsent(Object um, int uid) throws Exception {
        Object info = um.getClass().getMethod("getUserInfo", int.class).invoke(um, uid);
        if (info != null && (readIntField(info, "flags", 0) & FLAG_MANAGED_PROFILE) != 0) return false;
        System.out.println("absent=1");
        return true;
    }

    private static int cmdStatus(int uid) throws Exception {
        Object um = getStub("user", "android.os.IUserManager$Stub");
        if (reportAbsent(um, uid)) return 0;
        Object sm = getStub("mount", "android.os.storage.IStorageManager$Stub");

        boolean running = callBool(um, "isUserRunning", new Class<?>[]{int.class}, uid);
        boolean unlocked = callBool(um, "isUserUnlocked", new Class<?>[]{int.class}, uid);
        boolean quiet = callBool(um, "isQuietModeEnabled", new Class<?>[]{int.class}, uid);
        boolean ceUnlocked = callBool(sm, "isCeStorageUnlocked", new Class<?>[]{int.class}, uid);

        System.out.println("running=" + (running ? 1 : 0)
                + " unlocked=" + (unlocked ? 1 : 0)
                + " quiet=" + (quiet ? 1 : 0)
                + " ce_unlocked=" + (ceUnlocked ? 1 : 0));
        return 0;
    }

    private static int cmdRestrict(int uid) throws Exception {
        Object um = getStub("user", "android.os.IUserManager$Stub");
        if (reportAbsent(um, uid)) return 1;
        Method setRes = um.getClass().getMethod("setUserRestriction", String.class, boolean.class, int.class);

        String[] enableKeys = {
                "no_cross_profile_copy_paste",
                "no_sharing_into_profile",
                "no_cross_profile_contacts_search",
                "no_bluetooth_sharing",
                "no_wallpaper"
        };
        for (String k : enableKeys) {
            setRes.invoke(um, k, Boolean.TRUE, uid);
        }
        String[] clearKeys = {
                "no_install_apps",
                "no_uninstall_apps",
                "no_install_unknown_sources"
        };
        for (String k : clearKeys) {
            setRes.invoke(um, k, Boolean.FALSE, uid);
        }
        System.out.println("ok=1");
        return 0;
    }

    private static int removeTasksForUser(int uid) {
        int removed = 0;
        try {
            Object atm = getStub("activity_task", "android.app.IActivityTaskManager$Stub");
            Method mRecent = atm.getClass().getMethod("getRecentTasks", int.class, int.class, int.class);
            Method mRemove = atm.getClass().getMethod("removeTask", int.class);

            int[] queryUsers = new int[]{0, uid};
            for (int qUser : queryUsers) {
                Object slice = mRecent.invoke(atm, 100, 0x3, qUser);
                if (slice == null) continue;
                Method getList = slice.getClass().getMethod("getList");
                List<?> tasks = (List<?>) getList.invoke(slice);
                if (tasks == null) continue;
                for (Object t : tasks) {
                    if (t == null) continue;
                    int tUser = readIntField(t, "userId", -1);
                    if (tUser == uid) {
                        int pid = readIntField(t, "persistentId", -1);
                        int tid = readIntField(t, "taskId", -1);
                        int idToKill = (pid > 0) ? pid : tid;
                        if (idToKill > 0) {
                            Boolean ok = (Boolean) mRemove.invoke(atm, idToKill);
                            if (ok != null && ok) removed++;
                        }
                    }
                }
            }

            Method mTasks = atm.getClass().getMethod("getTasks", int.class, boolean.class, boolean.class, int.class);
            List<?> running = (List<?>) mTasks.invoke(atm, 100, Boolean.FALSE, Boolean.FALSE, -1);
            if (running != null) {
                for (Object t : running) {
                    if (t == null) continue;
                    int tUser = readIntField(t, "userId", -1);
                    if (tUser == uid) {
                        int tid = readIntField(t, "taskId", -1);
                        if (tid > 0) {
                            Boolean ok = (Boolean) mRemove.invoke(atm, tid);
                            if (ok != null && ok) removed++;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {}
        return removed;
    }

    // UserManager.QUIET_MODE_DISABLE_ONLY_IF_CREDENTIAL_NOT_REQUIRED. Without it Android may put its own
    // "enter your PIN" screen up and open the slot after that, when none of our guards are in place.
    private static final int QUIET_OFF_WITHOUT_PROMPT = 0x1;

    private static boolean tryRequestQuiet(Object um, boolean enable, int uid) {
        String[] callers = new String[]{"android", "com.android.shell", "com.miui.home"};
        for (String pkg : callers) {
            try {
                Method m = um.getClass().getMethod(
                        "requestQuietModeEnabled",
                        String.class, boolean.class, int.class, IntentSender.class, int.class
                );
                Object r = m.invoke(um, pkg, enable, uid, null, enable ? 0 : QUIET_OFF_WITHOUT_PROMPT);
                if (r instanceof Boolean && (Boolean) r) {
                    return true;
                }
            } catch (Throwable t) {
                Throwable cause = t.getCause() != null ? t.getCause() : t;
                System.err.println("quiet[" + pkg + "]=" + cause.getClass().getSimpleName() + ":" + cause.getMessage());
            }
        }
        return false;
    }

    private static boolean tryUnifiedUnlock(int uid) {
        try {
            Object ls = getStub("lock_settings", "com.android.internal.widget.ILockSettings$Stub");
            Method m = ls.getClass().getMethod("tryUnlockWithCachedUnifiedChallenge", int.class);
            Object r = m.invoke(ls, uid);
            return r instanceof Boolean && (Boolean) r;
        } catch (Throwable t) {
            Throwable cause = t.getCause() != null ? t.getCause() : t;
            System.err.println("unifiedUnlock=" + cause.getClass().getSimpleName() + ":" + cause.getMessage());
            return false;
        }
    }

    private static int cmdUnlock(int uid) throws Exception {
        Object um = getStub("user", "android.os.IUserManager$Stub");
        if (reportAbsent(um, uid)) return 1;
        Object am = getStub("activity", "android.app.IActivityManager$Stub");
        Object sm = getStub("mount", "android.os.storage.IStorageManager$Stub");

        boolean cePre = callBool(sm, "isCeStorageUnlocked", new Class<?>[]{int.class}, uid);
        if (!cePre) {
            tryUnifiedUnlock(uid);
        }

        boolean quiet = callBool(um, "isQuietModeEnabled", new Class<?>[]{int.class}, uid);
        if (quiet) {
            tryRequestQuiet(um, false, uid);
            if (callBool(um, "isQuietModeEnabled", new Class<?>[]{int.class}, uid)) {
                // Refused: the profile's key is no longer cached, which takes a PIN/pattern unlock of
                // the phone to fix (after a reboot, or a week without one).
                boolean ce = callBool(sm, "isCeStorageUnlocked", new Class<?>[]{int.class}, uid);
                System.out.println("ok=0 need_credential=1 running=0 unlocked=0 quiet=1 ce_unlocked="
                        + (ce ? 1 : 0));
                return 1;
            }
        }

        boolean unlocked = callBool(um, "isUserUnlocked", new Class<?>[]{int.class}, uid);
        boolean ceUnlocked = callBool(sm, "isCeStorageUnlocked", new Class<?>[]{int.class}, uid);
        if (!unlocked || !ceUnlocked) {
            // Needed when quiet mode was off already. Not startUserInBackground(): for a profile that
            // means "started, but invisible", and invisible users get no toasts and the like.
            try {
                callBool(am, "startProfile", new Class<?>[]{int.class}, uid);
            } catch (Throwable t) {
                Throwable cause = t.getCause() != null ? t.getCause() : t;
                System.err.println("startProfile=" + cause.getClass().getSimpleName() + ":" + cause.getMessage());
            }

            long deadline = System.nanoTime() + 4_000_000_000L;
            while (System.nanoTime() < deadline) {
                unlocked = callBool(um, "isUserUnlocked", new Class<?>[]{int.class}, uid);
                ceUnlocked = callBool(sm, "isCeStorageUnlocked", new Class<?>[]{int.class}, uid);
                quiet = callBool(um, "isQuietModeEnabled", new Class<?>[]{int.class}, uid);
                if (unlocked && ceUnlocked && !quiet) break;
                Thread.sleep(50);
            }
        }

        boolean running = callBool(um, "isUserRunning", new Class<?>[]{int.class}, uid);
        quiet = callBool(um, "isQuietModeEnabled", new Class<?>[]{int.class}, uid);
        unlocked = callBool(um, "isUserUnlocked", new Class<?>[]{int.class}, uid);
        ceUnlocked = callBool(sm, "isCeStorageUnlocked", new Class<?>[]{int.class}, uid);

        System.out.println("ok=" + ((unlocked && ceUnlocked && !quiet) ? 1 : 0)
                + " running=" + (running ? 1 : 0)
                + " unlocked=" + (unlocked ? 1 : 0)
                + " quiet=" + (quiet ? 1 : 0)
                + " ce_unlocked=" + (ceUnlocked ? 1 : 0));
        return (unlocked && ceUnlocked) ? 0 : 1;
    }

    private static int cmdLock(int uid) throws Exception {
        Object um = getStub("user", "android.os.IUserManager$Stub");
        if (reportAbsent(um, uid)) return 1;
        Object am = getStub("activity", "android.app.IActivityManager$Stub");
        Object sm = getStub("mount", "android.os.storage.IStorageManager$Stub");

        boolean running = callBool(um, "isUserRunning", new Class<?>[]{int.class}, uid);
        boolean unlocked = callBool(um, "isUserUnlocked", new Class<?>[]{int.class}, uid);
        boolean quiet = callBool(um, "isQuietModeEnabled", new Class<?>[]{int.class}, uid);
        boolean ceUnlocked = callBool(sm, "isCeStorageUnlocked", new Class<?>[]{int.class}, uid);

        if (!running && !unlocked && !ceUnlocked && quiet) {
            int tasksRemoved = removeTasksForUser(uid);
            System.out.println("ok=1 noop=1 tasks_removed=" + tasksRemoved
                    + " running=0 unlocked=0 quiet=1 ce_unlocked=0");
            return 0;
        }

        // The user is not running but its key is still loaded: a restart of the framework (soft reboot)
        // during a session leaves it like this, because vold keeps running. stopUser() does nothing
        // for a user that is not started, so its storage has to be locked directly further down.
        final boolean notStarted = !running && !unlocked;

        // Request quiet mode first so Android stops the profile cleanly before force-stopping
        boolean quietOk = tryRequestQuiet(um, true, uid);

        long quietWaitEnd = System.nanoTime() + (quietOk ? 650_000_000L : 0L);
        while (System.nanoTime() < quietWaitEnd) {
            running = callBool(um, "isUserRunning", new Class<?>[]{int.class}, uid);
            unlocked = callBool(um, "isUserUnlocked", new Class<?>[]{int.class}, uid);
            quiet = callBool(um, "isQuietModeEnabled", new Class<?>[]{int.class}, uid);
            ceUnlocked = callBool(sm, "isCeStorageUnlocked", new Class<?>[]{int.class}, uid);
            if (!running && !unlocked && !ceUnlocked && quiet) break;
            Thread.sleep(50);
        }

        int tasksRemoved = removeTasksForUser(uid);

        if ((running || unlocked || ceUnlocked) && !notStarted) {
            try {
                Class<?> cbCls = Class.forName("android.app.IStopUserCallback");
                callInt(am, "stopUser", new Class<?>[]{int.class, boolean.class, cbCls}, uid, Boolean.TRUE, null);
            } catch (Throwable ignored) {}

            // stopUser() does not touch quiet mode, so waiting for it here would only burn the
            // full timeout (under a wakelock) whenever the quiet request above was refused.
            long deadline = System.nanoTime() + 3_500_000_000L;
            while (System.nanoTime() < deadline) {
                running = callBool(um, "isUserRunning", new Class<?>[]{int.class}, uid);
                unlocked = callBool(um, "isUserUnlocked", new Class<?>[]{int.class}, uid);
                ceUnlocked = callBool(sm, "isCeStorageUnlocked", new Class<?>[]{int.class}, uid);
                if (!running && !unlocked && !ceUnlocked) break;
                Thread.sleep(50);
            }

            quiet = callBool(um, "isQuietModeEnabled", new Class<?>[]{int.class}, uid);
            tasksRemoved += removeTasksForUser(uid);
        }

        if (!running && !unlocked && ceUnlocked) {
            try {
                sm.getClass().getMethod("lockCeStorage", int.class).invoke(sm, uid);
                ceUnlocked = callBool(sm, "isCeStorageUnlocked", new Class<?>[]{int.class}, uid);
            } catch (Throwable t) {
                Throwable cause = t.getCause() != null ? t.getCause() : t;
                System.err.println("lockCe=" + cause.getClass().getSimpleName() + ":" + cause.getMessage());
            }
        }

        System.out.println("ok=" + ((!unlocked && !ceUnlocked) ? 1 : 0)
                + " tasks_removed=" + tasksRemoved
                + " running=" + (running ? 1 : 0)
                + " unlocked=" + (unlocked ? 1 : 0)
                + " quiet=" + (quiet ? 1 : 0)
                + " ce_unlocked=" + (ceUnlocked ? 1 : 0));
        return (!unlocked && !ceUnlocked) ? 0 : 1;
    }

    private static int cmdRemoveTasks(int uid) {
        int n = removeTasksForUser(uid);
        System.out.println("tasks_removed=" + n);
        return 0;
    }

    public static void main(String[] args) {
        int code = 2;
        try {
            if (args.length >= 2) {
                String cmd = args[0];
                int uid = Integer.parseInt(args[1]);
                if ("status".equals(cmd)) code = cmdStatus(uid);
                else if ("restrict".equals(cmd)) code = cmdRestrict(uid);
                else if ("unlock".equals(cmd)) code = cmdUnlock(uid);
                else if ("lock".equals(cmd)) code = cmdLock(uid);
                else if ("remove-tasks".equals(cmd)) code = cmdRemoveTasks(uid);
                else System.err.println("unknown cmd: " + cmd);
            } else {
                System.err.println("usage: PrivTool <status|restrict|unlock|lock|remove-tasks> <uid>");
            }
        } catch (Throwable t) {
            System.err.println("ERR: " + t.getClass().getName() + ": " + t.getMessage());
            code = 1;
        }
        System.exit(code);
    }
}
