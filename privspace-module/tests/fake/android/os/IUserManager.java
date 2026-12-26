package android.os;
public interface IUserManager {
    abstract class Stub {
        public static Object asInterface(android.os.IBinder b) throws Exception {
            return Class.forName("FakeSystem$Users").getConstructor().newInstance();
        }
    }
}
