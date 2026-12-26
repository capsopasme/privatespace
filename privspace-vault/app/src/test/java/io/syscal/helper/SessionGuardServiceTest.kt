package io.syscal.helper

import android.app.AlarmManager
import android.content.Intent
import android.os.Looper
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ServiceController
import org.robolectric.shadows.ShadowAlarmManager

@RunWith(RobolectricTestRunner::class)
class SessionGuardServiceTest {

    private lateinit var service: ServiceController<SessionGuardService>
    private val alarms get() = shadowOf(FakePhone.app.getSystemService(AlarmManager::class.java))
    private val stopped get() = shadowOf(service.get()).isStoppedBySelf

    @Before
    fun setUp() {
        FakePhone.reset()
        ShadowAlarmManager.setCanScheduleExactAlarms(true)
    }

    @After
    fun tearDown() {
        service.destroy()
    }

    private fun start(delaySec: Int) {
        val intent = Intent().putExtra("lock_delay_sec", delaySec)
        service = Robolectric.buildService(SessionGuardService::class.java, intent).create().startCommand(0, 1)
    }

    private fun send(action: String) {
        FakePhone.app.sendBroadcast(Intent(action).setPackage(FakePhone.app.packageName))
        shadowOf(Looper.getMainLooper()).idle()
    }

    private fun screenOff() {
        FakePhone.screen(on = false, keyguard = true)
        send(Intent.ACTION_SCREEN_OFF)
    }

    private fun fireDelayedLock() = send("io.syscal.helper.ACTION_DELAYED_LOCK")

    @Test
    fun locksOnceWhenTheScreenGoesOff() {
        start(0)
        screenOff()
        FakePhone.until("service stops") { stopped }
        FakePhone.settle()
        assertEquals(listOf("lock"), FakePhone.calls())
    }

    @Test
    fun aNotificationOnTheKeyguardDoesNotRestartTheCountdown() {
        start(60)
        screenOff()
        val first = alarms.peekNextScheduledAlarm()!!.triggerAtMs
        FakePhone.screen(on = true, keyguard = true)
        send(Intent.ACTION_SCREEN_ON)
        shadowOf(Looper.getMainLooper()).idleFor(java.time.Duration.ofSeconds(20))
        screenOff()
        assertEquals(1, alarms.scheduledAlarms.size)
        assertEquals(first, alarms.peekNextScheduledAlarm()!!.triggerAtMs)
    }

    @Test
    fun comingBackCancelsAndTheNextScreenOffStartsOver() {
        start(60)
        screenOff()
        FakePhone.screen(on = true, keyguard = true)
        send(Intent.ACTION_SCREEN_ON)
        assertNotNull(alarms.peekNextScheduledAlarm())
        FakePhone.screen(on = true, keyguard = false)
        send(Intent.ACTION_USER_PRESENT)
        assertNull(alarms.peekNextScheduledAlarm())
        screenOff()
        assertNotNull(alarms.peekNextScheduledAlarm())
    }

    @Test
    fun aLateAlarmDoesNotCloseAppsInUse() {
        start(60)
        screenOff()
        FakePhone.screen(on = true, keyguard = false)
        fireDelayedLock()
        FakePhone.settle()
        assertEquals(emptyList<String>(), FakePhone.calls())
    }

    @Test
    fun theAlarmLocksEvenIfTheKeyguardIsLit() {
        start(60)
        screenOff()
        FakePhone.screen(on = true, keyguard = true)
        fireDelayedLock()
        FakePhone.until("service stops") { stopped }
        assertEquals(listOf("lock"), FakePhone.calls())
    }

    @Test
    fun aFailedLockIsRetriedAndTheServiceStays() {
        FakePhone.answer("lock", """{"ok":false,"error":"still_open","ce_unlocked":true}""")
        start(0)
        screenOff()
        FakePhone.until("three attempts") { FakePhone.calls().size == 3 }
        FakePhone.settle()
        assertFalse(stopped)
        FakePhone.answer("lock", FakePhone.LOCKED)
        screenOff()
        FakePhone.until("next screen-off locks") { stopped }
    }

    @Test
    fun retriesStopOnceTheUserIsBack() {
        FakePhone.answer("lock", """{"ok":false,"error":"still_open","ce_unlocked":true}""")
        start(0)
        screenOff()
        FakePhone.until("first attempt") { FakePhone.calls().size == 1 }
        FakePhone.screen(on = true, keyguard = false)
        FakePhone.settle(3500)
        assertEquals(1, FakePhone.calls().size)
        assertFalse(stopped)
    }

    @Test
    fun aDeletedSlotEndsTheService() {
        FakePhone.answer("lock", """{"ok":false,"error":"user_not_found"}""")
        start(0)
        screenOff()
        FakePhone.until("service stops") { stopped }
        assertEquals(1, FakePhone.calls().size)
    }

    @Test
    fun withoutTheModuleThereIsNoPointInRetrying() {
        FakePhone.answer("lock", """{"ok":false,"error":"module_not_installed"}""")
        start(0)
        screenOff()
        FakePhone.settle(2500)
        assertEquals(1, FakePhone.calls().size)
        assertFalse(stopped)
    }

    @Test
    fun shutdownLocksFirst() {
        start(600)
        send(Intent.ACTION_SHUTDOWN)
        FakePhone.until("locked") { FakePhone.calls() == listOf("lock") }
    }

    @Test
    fun startedWithTheScreenAlreadyOff() {
        FakePhone.screen(on = false, keyguard = true)
        start(0)
        FakePhone.until("service stops") { stopped }
        assertTrue(FakePhone.calls().contains("lock"))
    }
}
