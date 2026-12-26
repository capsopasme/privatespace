package io.syscal.helper

import android.app.ActivityManager
import android.app.AlarmManager
import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import androidx.core.content.ContextCompat
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean

class SessionGuardService : Service() {

    companion object {
        private const val CHANNEL_ID = "syscal_guard"
        private const val NOTIF_ID = 1011
        private const val ACTION_DELAYED_LOCK = "io.syscal.helper.ACTION_DELAYED_LOCK"
        private const val LOCK_ATTEMPTS = 3
        private const val RETRY_WINDOW_MS = 30_000L
    }

    private val io = Executors.newSingleThreadExecutor()
    private var lockDelaySec = 0
    private var receiverRegistered = false
    private var countdownRunning = false // main thread only
    private val locking = AtomicBoolean(false)

    private val eventReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                Intent.ACTION_SCREEN_OFF -> onScreenOff()
                // A notification or a lifted phone also turns the screen on. As long as the keyguard is
                // up nobody has come back, and the countdown goes on.
                Intent.ACTION_SCREEN_ON -> if (isUserBack()) cancelDelayedLock()
                Intent.ACTION_USER_PRESENT -> cancelDelayedLock()
                ACTION_DELAYED_LOCK -> {
                    countdownRunning = false
                    if (!isUserBack()) performLockAndExit()
                }
                // Otherwise the slot starts together with the phone, before the module is up. The
                // system waits up to 10 s for this receiver.
                Intent.ACTION_SHUTDOWN -> performLockAndExit(goAsync())
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
        val notif = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vault)
            .setContentTitle(getString(R.string.guard_notif_title))
            .setContentText(getString(R.string.guard_notif_text))
            .setOngoing(true)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }

        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
            addAction(Intent.ACTION_SHUTDOWN)
            addAction(ACTION_DELAYED_LOCK)
        }
        ContextCompat.registerReceiver(this, eventReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        receiverRegistered = true
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent != null) {
            lockDelaySec = intent.getIntExtra("lock_delay_sec", lockDelaySec).coerceIn(0, 3600)
        }
        // The screen may have gone off while the slot was still being unlocked.
        if (getSystemService(PowerManager::class.java)?.isInteractive == false) onScreenOff()
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        cancelDelayedLock()
        if (receiverRegistered) {
            try {
                unregisterReceiver(eventReceiver)
            } catch (_: Throwable) {}
            receiverRegistered = false
        }
        io.shutdown() // never interrupt a lock that is already running
        super.onDestroy()
    }

    private fun alarmPendingIntent(): PendingIntent {
        val i = Intent(ACTION_DELAYED_LOCK).setPackage(packageName)
        return PendingIntent.getBroadcast(
            this,
            11,
            i,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
    }

    private fun scheduleDelayedLock(delaySec: Int) {
        val am = getSystemService(AlarmManager::class.java) ?: return
        val triggerAt = SystemClock.elapsedRealtime() + delaySec * 1000L
        val pi = alarmPendingIntent()
        am.cancel(pi)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && am.canScheduleExactAlarms()) {
            am.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
        } else {
            am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
        }
    }

    private fun cancelDelayedLock() {
        countdownRunning = false
        val am = getSystemService(AlarmManager::class.java) ?: return
        am.cancel(alarmPendingIntent())
    }

    private fun onScreenOff() {
        if (lockDelaySec <= 0) {
            performLockAndExit()
        } else if (!countdownRunning) { // still running if the screen only lit up on the keyguard
            countdownRunning = true
            scheduleDelayedLock(lockDelaySec)
        }
    }

    private fun isUserBack(): Boolean =
        getSystemService(PowerManager::class.java)?.isInteractive == true &&
            getSystemService(KeyguardManager::class.java)?.isKeyguardLocked == false

    private fun performLockAndExit(pending: BroadcastReceiver.PendingResult? = null) {
        if (!locking.compareAndSet(false, true)) {
            if (pending != null) finishAfterRunningLock(pending)
            return
        }
        val pm = getSystemService(PowerManager::class.java)
        val wl = pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "syscal:guard_lock")?.apply {
            setReferenceCounted(false)
            acquire(70_000L) // upper bound only, released below as soon as the lock is done
        }
        io.execute {
            try {
                val result = lockWithRetries()
                // Still open: stay alive and keep listening, the next screen-off tries again, and
                // privwatch does so on its own.
                if (result == LockResult.LOCKED || result == LockResult.GONE) shutDown(pending == null)
            } finally {
                locking.set(false)
                try {
                    if (wl?.isHeld == true) wl.release()
                } catch (_: Throwable) {}
                pending?.finish()
            }
        }
    }

    private fun finishAfterRunningLock(pending: BroadcastReceiver.PendingResult) {
        try {
            io.execute { pending.finish() } // single thread: runs when the current lock is done
        } catch (_: RejectedExecutionException) {
            pending.finish()
        }
    }

    private fun lockWithRetries(): LockResult {
        val giveUpAt = SystemClock.elapsedRealtime() + RETRY_WINDOW_MS
        var result = LockResult.FAILED
        for (attempt in 1..LOCK_ATTEMPTS) {
            // The first try always runs. Later ones must not close apps the user has come back to.
            if (attempt > 1 && (isUserBack() || SystemClock.elapsedRealtime() > giveUpAt)) break
            result = RootBridge.lock()
            if (result != LockResult.FAILED || attempt == LOCK_ATTEMPTS) break
            Thread.sleep(1000L * attempt)
        }
        return result
    }

    private fun shutDown(killProcess: Boolean) {
        UnlockActivity.endSession()
        // Remove the vault screen first: ActivityTaskManager keeps the record of an activity whose
        // process was killed and would bring it back once the phone is unlocked. The gate stays: it
        // shows nothing private and may just have been opened again.
        try {
            getSystemService(ActivityManager::class.java)?.appTasks?.forEach { task ->
                if (task.taskInfo.topActivity?.className != UnlockActivity::class.java.name) {
                    task.finishAndRemoveTask()
                }
            }
        } catch (_: Throwable) {}
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        if (!killProcess) return
        try {
            Thread.sleep(150)
        } catch (_: InterruptedException) {}
        if (!UnlockActivity.isShowing) Process.killProcess(Process.myPid())
    }

    private fun ensureChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.guard_channel_name),
                NotificationManager.IMPORTANCE_MIN
            ).apply {
                setShowBadge(false)
                enableVibration(false)
                setSound(null, null)
            }
            nm.createNotificationChannel(ch)
        }
    }
}
