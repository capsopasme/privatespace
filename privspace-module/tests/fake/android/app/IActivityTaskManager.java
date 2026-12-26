package android.app;
public interface IActivityTaskManager {
    abstract class Stub {
        public static Object asInterface(android.os.IBinder b) throws Exception {
            return Class.forName("FakeSystem$Tasks").getConstructor().newInstance();
        }
    }
}
