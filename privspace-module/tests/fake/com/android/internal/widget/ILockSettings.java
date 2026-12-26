package com.android.internal.widget;
public interface ILockSettings {
    abstract class Stub {
        public static Object asInterface(android.os.IBinder b) throws Exception {
            return Class.forName("FakeSystem$LockSettings").getConstructor().newInstance();
        }
    }
}
