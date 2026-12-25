package io.syscal.helper

import android.app.AlarmManager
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

class SessionGuardService : Service() {

    companion object {
        private const val CHANNEL_ID = "syscal_guard"
        private const val NOTIF_ID = 1011
        private const val ACTION_DELAYED_LOCK = "io.syscal.helper.ACTION_DELAYED_LOCK"
    }

    private val io = Executors.newSingleThreadExecutor()
    private var lockDelaySec = 0
    private var receiverRegistered = false
    @Volatile
    private var locking = false

    private val eventReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    if (lockDelaySec <= 0) {
                        performLockAndExit()
                    } else {
                        scheduleDelayedLock(lockDelaySec)
                    }
                }
                Intent.ACTION_SCREEN_ON -> cancelDelayedLock()
                ACTION_DELAYED_LOCK -> performLockAndExit()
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
            addAction(ACTION_DELAYED_LOCK)
        }
        ContextCompat.registerReceiver(this, eventReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        receiverRegistered = true
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent != null) {
            lockDelaySec = intent.getIntExtra("lock_delay_sec", lockDelaySec).coerceIn(0, 3600)
        }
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
        io.shutdownNow()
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
        val am = getSystemService(AlarmManager::class.java) ?: return
        am.cancel(alarmPendingIntent())
    }

    private fun performLockAndExit() {
        if (locking) return
        locking = true
        val pm = getSystemService(PowerManager::class.java)
        val wl = pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "syscal:guard_lock")?.apply {
            setReferenceCounted(false)
            acquire(15_000L)
        }
        io.execute {
            try {
                RootBridge.lock(fromVault = true)
            } finally {
                try {
                    if (wl?.isHeld == true) wl.release()
                } catch (_: Throwable) {}
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                try {
                    Thread.sleep(150)
                } catch (_: InterruptedException) {}
                Process.killProcess(Process.myPid())
            }
        }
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
