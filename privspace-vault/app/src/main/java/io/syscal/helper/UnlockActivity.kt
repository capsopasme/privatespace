package io.syscal.helper

import android.content.Intent
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.google.android.material.button.MaterialButton
import java.util.concurrent.Executors

class UnlockActivity : AppCompatActivity() {

    companion object {
        /**
         * Lives and dies with this process. A vault screen restored by the system after the process
         * was killed has not been authenticated and must not show anything.
         */
        @Volatile
        var sessionAuthenticated = false
            private set
    }

    private lateinit var tvTitle: TextView
    private lateinit var tvSub: TextView
    private lateinit var btnRetry: MaterialButton
    private lateinit var btnCancel: MaterialButton
    private val io = Executors.newSingleThreadExecutor()
    private var authInProgress = false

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

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (!authInProgress) startAuth()
    }

    override fun onDestroy() {
        io.shutdown()
        super.onDestroy()
    }

    private fun startAuth() {
        val authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        val bm = BiometricManager.from(this)
        val can = bm.canAuthenticate(authenticators)

        if (can != BiometricManager.BIOMETRIC_SUCCESS &&
            can != BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED
        ) {
            tvTitle.text = "安全环境不可用"
            tvSub.text = "无法调用生物识别或锁屏凭据 ($can)，请检查安全设置后重试"
            btnRetry.visibility = View.VISIBLE
            return
        }

        if (can == BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED) {
            tvTitle.text = "未设置锁屏凭据"
            tvSub.text = "请先为设备启用指纹或锁屏密码"
            btnRetry.visibility = View.VISIBLE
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
                    unlockSpaceAndProceed()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    authInProgress = false
                    tvTitle.text = "校验未完成"
                    tvSub.text = errString.ifEmpty { "请点击重试" }
                    btnRetry.visibility = View.VISIBLE
                }

                override fun onAuthenticationFailed() {
                    tvSub.text = "验证不匹配，请重试"
                }
            }
        )
        prompt.authenticate(promptInfo)
    }

    private fun unlockSpaceAndProceed() {
        btnRetry.visibility = View.GONE
        tvTitle.text = "正在加载环境..."
        tvSub.text = "正在同步 Slot 11 工作区状态"
        io.execute {
            val res = RootBridge.unlock()
            val ok = res.optBoolean("ok", false)
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                if (ok) {
                    // privctl already started SessionGuardService if lock_screen_off is enabled.
                    sessionAuthenticated = true
                    startActivity(
                        Intent(this, VaultActivity::class.java)
                            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                    )
                    finish()
                } else {
                    val err = res.optString("error", "初始化失败")
                    tvTitle.text = "无法打开工作区"
                    tvSub.text = if (err.contains("su")) {
                        "请在 KernelSU Next 中授权本工具 Root 权限后重试"
                    } else {
                        "错误: $err"
                    }
                    btnRetry.visibility = View.VISIBLE
                }
            }
        }
    }
}
