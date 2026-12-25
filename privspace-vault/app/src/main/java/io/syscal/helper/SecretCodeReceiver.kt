package io.syscal.helper

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import kotlin.concurrent.thread

class SecretCodeReceiver : BroadcastReceiver() {

    private companion object {
        // Both are protected broadcasts: other apps cannot send them, only poke the component.
        val ACTIONS = setOf(
            "android.telephony.action.SECRET_CODE",
            "android.provider.Telephony.SECRET_CODE"
        )
    }

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action !in ACTIONS) return
        val code = intent.data?.host ?: return
        if (!RootBridge.isValidCode(code)) return
        val app = context.applicationContext
        val pending = goAsync()
        thread(name = "dial") {
            try {
                // config.conf decides. The cached copy is only consulted when root is not available
                // (e.g. not granted yet), so that the gate can still open and explain the problem.
                if (RootBridge.dial(code) == null && code == RootBridge.getSecretCode(app)) {
                    app.startActivity(
                        Intent(app, UnlockActivity::class.java)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                    )
                }
            } finally {
                pending.finish()
            }
        }
    }
}
