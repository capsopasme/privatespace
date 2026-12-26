package android.os.storage;
public interface IStorageManager {
    abstract class Stub {
        public static Object asInterface(android.os.IBinder b) throws Exception {
            return Class.forName("FakeSystem$Storage").getConstructor().newInstance();
        }
    }
}
