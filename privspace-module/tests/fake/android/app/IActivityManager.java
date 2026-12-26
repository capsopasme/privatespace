package android.app;
public interface IActivityManager {
    abstract class Stub {
        public static Object asInterface(android.os.IBinder b) throws Exception {
            return Class.forName("FakeSystem$Activities").getConstructor().newInstance();
        }
    }
}
