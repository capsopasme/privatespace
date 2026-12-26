package io.syscal.helper

import android.app.KeyguardManager
import android.content.Context
import android.os.Looper
import android.os.PowerManager
import android.os.UserHandle
import android.os.UserManager
import org.junit.Assert.assertTrue
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadows.ShadowUserManager
import java.io.File

/** Answers of the fake su (src/test/bin/su) and the bits of phone state the app looks at. */
object FakePhone {
    private val dir = File(System.getenv("FAKE_SU")!!)
    val app: Context get() = RuntimeEnvironment.getApplication()

    const val OPEN = """{"ok":true,"hidden_uid":10,"user_exists":true,"running":true,"unlocked":true,""" +
        """"quiet_mode":false,"ce_unlocked":true,"lock_screen_off":true,"lock_delay_sec":0,"secret_code":"7748"}"""
    const val LOCKED = """{"ok":true,"hidden_uid":10,"ce_unlocked":false}"""
    const val LISTS = """{"ok":true,"hidden_uid":10,"vault":[],"host":[]}"""

    fun reset() {
        dir.deleteRecursively()
        dir.mkdirs()
        UnlockActivity.endSession()
        answer("unlock", OPEN)
        answer("lock", LOCKED)
        answer("list-apps", LISTS)
        answer("grant", """{"ok":true}""")
        screen(on = true, keyguard = false)
    }

    fun answer(cmd: String, json: String, delaySec: Double = 0.0) {
        File(dir, cmd).writeText(json)
        if (delaySec > 0) File(dir, "$cmd.delay").writeText("$delaySec")
    }

    fun calls(): List<String> = File(dir, "log").takeIf { it.exists() }?.readLines().orEmpty()

    fun screen(on: Boolean, keyguard: Boolean) {
        shadowOf(app.getSystemService(PowerManager::class.java)).turnScreenOn(on)
        shadowOf(app.getSystemService(KeyguardManager::class.java)).setKeyguardLocked(keyguard)
    }

    /** Runs the main looper while background threads finish, until `cond` holds. */
    fun until(what: String, sec: Int = 15, cond: () -> Boolean) {
        val end = System.nanoTime() + sec * 1_000_000_000L
        while (System.nanoTime() < end) {
            shadowOf(Looper.getMainLooper()).idle()
            if (cond()) return
            Thread.sleep(20)
        }
        assertTrue("$what; su calls: ${calls()}", cond())
    }

    fun settle(ms: Long = 700) {
        val end = System.nanoTime() + ms * 1_000_000L
        while (System.nanoTime() < end) {
            shadowOf(Looper.getMainLooper()).idle()
            Thread.sleep(20)
        }
    }
}

/** Robolectric only knows whether the current user is unlocked. */
@Implements(UserManager::class)
class SlotUserManager : ShadowUserManager() {
    companion object {
        var slotUnlocked = true
    }

    @Implementation
    override fun isUserUnlocked(user: UserHandle): Boolean {
        check(user.hashCode() == 10) { "asked for $user" }
        return slotUnlocked
    }
}
