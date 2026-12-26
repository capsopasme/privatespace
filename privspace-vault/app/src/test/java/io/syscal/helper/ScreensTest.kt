package io.syscal.helper

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Looper
import android.view.View
import android.widget.TextView
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import java.time.Duration

@RunWith(RobolectricTestRunner::class)
@Config(shadows = [SlotUserManager::class])
class ScreensTest {

    @Before
    fun setUp() {
        FakePhone.reset()
        slotUnlocked(true)
        // The app has seen this slot before.
        RootBridge.unlock(FakePhone.app)
        FakePhone.reset()
    }

    private fun slotUnlocked(on: Boolean) {
        SlotUserManager.slotUnlocked = on
    }

    private fun gate(): ActivityController<UnlockActivity> =
        Robolectric.buildActivity(UnlockActivity::class.java).setup()

    private fun passAuthentication(gate: ActivityController<UnlockActivity>) {
        UnlockActivity::class.java.getDeclaredMethod("openSlot").apply { isAccessible = true }.invoke(gate.get())
    }

    private fun text(gate: ActivityController<UnlockActivity>) =
        gate.get().findViewById<TextView>(R.id.tvGateSub).text.toString()

    private fun openVault(): ActivityController<VaultActivity> {
        val gate = gate()
        passAuthentication(gate)
        FakePhone.until("vault opens") { gate.get().isFinishing }
        assertEquals(VaultActivity::class.java.name, shadowOf(gate.get()).nextStartedActivity.component?.className)
        gate.pause().stop().destroy()
        return Robolectric.buildActivity(VaultActivity::class.java).setup()
    }

    @Test
    fun theVaultDoesNotAskAgainForWhatUnlockingReported() {
        val vault = openVault()
        FakePhone.until("lists loaded") { FakePhone.calls().contains("list-apps") }
        FakePhone.settle()
        assertFalse(FakePhone.calls().contains("status"))
        assertEquals("Slot 10 · 活动态 · 共 0 项", vault.get().findViewById<TextView>(R.id.tvHeaderStatus).text.toString())

        val before = FakePhone.calls().size
        vault.pause().stop().restart().start().resume()
        FakePhone.settle()
        assertEquals("returning from an app costs no su", before, FakePhone.calls().size)
    }

    @Test
    fun returningToALockedSlotLeaves() {
        val vault = openVault()
        FakePhone.settle()
        vault.pause().stop()
        slotUnlocked(false)
        vault.restart().start()
        assertTrue(vault.get().isFinishing)
        assertFalse(UnlockActivity.sessionAuthenticated)
    }

    @Test
    fun cancellingWhileTheSlotOpensClosesItAgain() {
        FakePhone.answer("unlock", FakePhone.OPEN, delaySec = 0.6)
        val gate = gate()
        passAuthentication(gate)
        gate.get().finish()
        gate.pause().stop().destroy()
        FakePhone.until("slot closed") { FakePhone.calls() == listOf("unlock", "lock") }
        assertFalse(UnlockActivity.sessionAuthenticated)
    }

    @Test
    fun leavingWhileTheSlotOpensClosesItAgain() {
        FakePhone.answer("unlock", FakePhone.OPEN, delaySec = 0.6)
        val gate = gate()
        passAuthentication(gate)
        gate.pause().stop()
        FakePhone.until("unlocked") { FakePhone.calls().contains("unlock") }
        FakePhone.settle(1200)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(2))
        FakePhone.until("slot closed") { FakePhone.calls().contains("lock") }
        assertTrue(gate.get().isFinishing)
    }

    @Test
    fun problemsAreExplained() {
        FakePhone.answer("unlock", """{"ok":false,"error":"user_not_found"}""")
        val gate = gate()
        passAuthentication(gate)
        FakePhone.until("explained") { text(gate).contains("创建槽位") }
        FakePhone.settle()
        assertEquals(listOf("unlock"), FakePhone.calls())
        assertFalse(gate.get().isFinishing)
    }

    @Test
    fun aRestoredVaultWithALockedSlotDisappears() {
        slotUnlocked(false)
        val vault = Robolectric.buildActivity(VaultActivity::class.java).setup()
        assertTrue(vault.get().isFinishing)
        assertNull(shadowOf(vault.get()).nextStartedActivity)
        assertEquals(emptyList<String>(), FakePhone.calls())
    }

    @Test
    fun aRestoredVaultAsksForTheFingerprintAgain() {
        val vault = Robolectric.buildActivity(VaultActivity::class.java).setup()
        assertFalse(vault.get().isFinishing)
        assertNull(vault.get().findViewById(R.id.tvHeaderStatus))
        assertEquals(UnlockActivity::class.java.name, shadowOf(vault.get()).nextStartedActivity.component?.className)

        vault.pause().stop().restart().start() // the user backed out of the gate
        assertTrue(vault.get().isFinishing)
    }

    @Test
    fun anApkPickedBeforeTheProcessWasKilledIsInstalledAfterwards() {
        FakePhone.answer("install-apk", """{"ok":true,"out":"Success"}""")
        val uri = Uri.parse("content://docs/app.apk")
        shadowOf(FakePhone.app.contentResolver).registerInputStream(uri, "apk".byteInputStream())

        // The picker is open when the process dies ...
        val before = openVault()
        FakePhone.settle()
        before.get().findViewById<View>(R.id.btnPickApk).performClick()
        val request = shadowOf(before.get()).nextStartedActivityForResult.requestCode
        val state = Bundle()
        before.pause().saveInstanceState(state).stop()
        UnlockActivity.endSession()

        // ... and its result goes to a new instance that nobody has authenticated.
        val restored = Robolectric.buildActivity(VaultActivity::class.java).create(state)
        shadowOf(restored.get()).callOnActivityResult(request, Activity.RESULT_OK, Intent().setData(uri))
        restored.start().resume()
        FakePhone.settle()
        assertEquals(UnlockActivity::class.java.name, shadowOf(restored.get()).nextStartedActivity.component?.className)
        assertFalse(FakePhone.calls().contains("install-apk"))

        openVault()
        FakePhone.until("installed") { FakePhone.calls().contains("install-apk") }
        FakePhone.settle()
        assertEquals(1, FakePhone.calls().count { it == "install-apk" })
    }
}
