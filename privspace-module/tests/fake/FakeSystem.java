import java.io.RandomAccessFile;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.util.Properties;

/** The part of system_server that PrivTool talks to, kept in a properties file shared with fakesys.py. */
public final class FakeSystem {
    private static final String FILE = System.getenv("FAKESYS") + "/state";

    public interface Edit { Object run(Properties p) throws Exception; }

    public static Object with(Edit e) {
        try (RandomAccessFile f = new RandomAccessFile(FILE, "rw"); FileLock l = f.getChannel().lock()) {
            byte[] raw = new byte[(int) f.length()];
            f.readFully(raw);
            Properties p = new Properties();
            p.load(new StringReader(new String(raw, StandardCharsets.UTF_8)));
            Object r = e.run(p);
            StringWriter w = new StringWriter();
            p.store(w, null);
            byte[] out = w.toString().getBytes(StandardCharsets.UTF_8);
            f.setLength(0);
            f.write(out);
            return r;
        } catch (RuntimeException x) {
            throw x;
        } catch (Exception x) {
            throw new RuntimeException(x);
        }
    }

    static int num(Properties p, String k) { return Integer.parseInt(p.getProperty(k, "0")); }
    static void set(Properties p, String k, int v) { p.setProperty(k, String.valueOf(v)); }
    static boolean exists(Properties p, int u) { return p.getProperty("user." + u + ".flags") != null; }

    /** UserController.stopSingleUserLU(): nothing happens to a user that is not started. */
    static void stop(Properties p, int u) {
        if (num(p, "user." + u + ".started") == 0) return;
        if (num(p, "stop_fails") > 0) {
            set(p, "stop_fails", num(p, "stop_fails") - 1);
            return;
        }
        for (String k : new String[]{"started", "unlocked", "ce"}) set(p, "user." + u + "." + k, 0);
    }

    static void start(Properties p, int u, String mode) {
        set(p, "user." + u + ".started", 1);
        p.setProperty("user." + u + ".mode", mode);
        if (num(p, "unlock_stuck") == 0) {
            set(p, "user." + u + ".unlocked", 1);
        }
        set(p, "user." + u + ".ce", 1); // unlocking begins with the storage
    }

    public static final class Users {
        public android.content.pm.UserInfo getUserInfo(int u) {
            return (android.content.pm.UserInfo) with(p -> exists(p, u)
                    ? new android.content.pm.UserInfo(u, num(p, "user." + u + ".flags")) : null);
        }
        public boolean isUserRunning(int u) { return (Boolean) with(p -> num(p, "user." + u + ".started") == 1); }
        public boolean isUserUnlocked(int u) { return (Boolean) with(p -> num(p, "user." + u + ".unlocked") == 1); }
        public boolean isQuietModeEnabled(int u) { return (Boolean) with(p -> (num(p, "user." + u + ".flags") & 0x80) != 0); }
        public void setUserRestriction(String key, boolean on, int u) {
            with(p -> p.setProperty("user." + u + "." + key, on ? "1" : "0"));
        }
        public boolean requestQuietModeEnabled(String pkg, boolean on, int u, android.content.IntentSender t, int flags) {
            if (!"android".equals(pkg)) throw new SecurityException("package does not belong to uid");
            return (Boolean) with(p -> {
                int f = num(p, "user." + u + ".flags");
                if (on) {
                    if ((f & 0x80) == 0) {
                        set(p, "user." + u + ".flags", f | 0x80);
                        stop(p, u);
                    }
                    return true;
                }
                if (num(p, "user." + u + ".ce") == 0 && num(p, "credential_cached") == 0) {
                    if (flags != 1) set(p, "system_prompt_shown", 1);
                    return false;
                }
                set(p, "user." + u + ".flags", f & ~0x80);
                start(p, u, "visible");
                return true;
            });
        }
    }

    public static final class Activities {
        public boolean startProfile(int u) { return (Boolean) with(p -> { start(p, u, "visible"); return true; }); }
        public boolean startUserInBackground(int u) { return (Boolean) with(p -> { start(p, u, "invisible"); return true; }); }
        public int stopUser(int u, boolean force, android.app.IStopUserCallback cb) {
            with(p -> { stop(p, u); return null; });
            return 0;
        }
    }

    public static final class Storage {
        public boolean isCeStorageUnlocked(int u) { return (Boolean) with(p -> num(p, "user." + u + ".ce") == 1); }
        public void lockCeStorage(int u) { with(p -> { set(p, "user." + u + ".ce", 0); set(p, "ce_locked_directly", 1); return null; }); }
    }

    public static final class LockSettings {
        public boolean tryUnlockWithCachedUnifiedChallenge(int u) { return (Boolean) with(p -> num(p, "credential_cached") == 1); }
    }

    public static final class Tasks { } // removeTasksForUser() tolerates a missing interface
}
