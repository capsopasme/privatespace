package io.syscal.helper

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.view.WindowManager
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import com.google.android.material.button.MaterialButton
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

class UnlockActivity : AppCompatActivity() {

    companion object {
        /**
         * Ends with the session or with this process. A vault screen restored by the system after the
         * process was killed has not been authenticated and must not show anything.
         */
        @Volatile
        var sessionAuthenticated = false
            private set

        /** While the gate is on screen the process must not be killed: that would take it away. */
        @Volatile
        var isShowing = false
            private set

        @Volatile
        private var unlockStatus: PrivStatus? = null

        /** Counts attempts, so that an abandoned one never locks what a newer one has opened. */
        private val attempts = AtomicInteger()

        fun endSession() {
            sessionAuthenticated = false
            unlockStatus = null
        }

        /** The state privctl reported when it opened the slot, once. */
        fun takeStatus(): PrivStatus? = unlockStatus.also { unlockStatus = null }

        private const val RETURN_GRACE_MS = 1500L
    }

    private lateinit var tvTitle: TextView
    private lateinit var tvSub: TextView
    private lateinit var btnRetry: MaterialButton
    private lateinit var btnCancel: MaterialButton
    private val io = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private var authInProgress = false
    private var unlocking = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setContentView(R.layout.activity_unlock)

        tvTitle = findViewById(R.id.tvGateTitle)
        tvSub = findViewById(R.id.tvGateSub)
        btnRetry = findViewById(R.id.btnRetryAuth)
        btnCancel = findViewById(R.id.btnGateCancel)

        btnRetry.setOnClickListener { startAuth() }
        btnCancel.setOnClickListener { finishAndRemoveTask() }

        startAuth()
    }

    override fun onStart() {
        super.onStart()
        isShowing = true
    }

    override fun onStop() {
        isShowing = false
        super.onStop()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        startAuth()
    }

    override fun onDestroy() {
        io.shutdown() // an unlock that is already running still reports back, see below
        super.onDestroy()
    }

    private fun startAuth() {
        if (authInProgress || unlocking) return
        val authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        val bm = BiometricManager.from(this)
        val can = bm.canAuthenticate(authenticators)

        if (can != BiometricManager.BIOMETRIC_SUCCESS &&
            can != BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED
        ) {
            showProblem("安全环境不可用", "无法调用生物识别或锁屏凭据 ($can)，请检查安全设置后重试")
            return
        }

        if (can == BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED) {
            showProblem("未设置锁屏凭据", "请先为设备启用指纹或锁屏密码")
            return
        }

        btnRetry.visibility = View.GONE
        tvTitle.text = "管理员校验"
        tvSub.text = "访问系统级校准参数需先完成身份确认"
        authInProgress = true

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("权限确认")
            .setSubtitle("验证指纹或锁屏凭据以加载工作区")
            .setAllowedAuthenticators(authenticators)
            .build()

        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    authInProgress = false
                    openSlot()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    authInProgress = false
                    showProblem("校验未完成", errString.ifEmpty { "请点击重试" })
                }

                override fun onAuthenticationFailed() {
                    tvSub.text = "验证不匹配，请重试"
                }
            }
        )
        prompt.authenticate(promptInfo)
    }

    private fun showProblem(title: CharSequence, detail: CharSequence) {
        tvTitle.text = title
        tvSub.text = detail
        btnRetry.visibility = View.VISIBLE
    }

    private fun openSlot() {
        if (unlocking) return
        unlocking = true
        btnRetry.visibility = View.GONE
        tvTitle.text = "正在加载环境..."
        tvSub.text = "正在同步工作区状态"
        val app = applicationContext
        val attempt = attempts.incrementAndGet()
        io.execute {
            val st = RootBridge.unlock(app)
            main.post { onSlotResult(st, attempt, mayWait = true) }
        }
    }

    private fun onSlotResult(st: PrivStatus, attempt: Int, mayWait: Boolean) {
        val gone = isFinishing || isDestroyed
        if (!st.ok) {
            unlocking = false
            if (!gone) showProblem("无法打开工作区", RootBridge.describe(st.error))
            return
        }
        if (!gone && !lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED) && mayWait) {
            // Possibly just coming back from a credential screen; otherwise the user has left.
            main.postDelayed({ onSlotResult(st, attempt, mayWait = false) }, RETURN_GRACE_MS)
            return
        }
        unlocking = false
        if (gone || !lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
            // Cancelled while the slot was being opened: nobody would see it, so nobody would close it.
            closeAbandonedSlot(applicationContext, attempt)
            if (!gone) finishAndRemoveTask()
            return
        }
        // privctl already started SessionGuardService if lock_screen_off is enabled.
        unlockStatus = st
        sessionAuthenticated = true
        startActivity(
            Intent(this, VaultActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        )
        finish()
    }

    private fun closeAbandonedSlot(app: Context, attempt: Int) {
        thread(name = "close-slot") {
            if (attempt != attempts.get() || sessionAuthenticated) return@thread
            val result = RootBridge.lock()
            if (result == LockResult.LOCKED || result == LockResult.GONE) {
                app.stopService(Intent(app, SessionGuardService::class.java))
            }
        }
    }
}
