package io.syscal.helper

import android.content.Context
import org.json.JSONObject
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

data class PrivStatus(
    val ok: Boolean,
    val hiddenUid: Int,
    val userExists: Boolean,
    val running: Boolean,
    val unlocked: Boolean,
    val quietMode: Boolean,
    val ceUnlocked: Boolean,
    val cloak: Boolean,
    val volChord: Boolean,
    val lockScreenOff: Boolean,
    val lockDelaySec: Int,
    val secretCode: String,
    val appCount: Int,
    val watchRunning: Boolean,
    val nyazygiskOk: Boolean,
    val error: String = ""
)

data class AppRow(
    val pkg: String,
    val apkPath: String,
    val inOtherSpace: Boolean
)

data class AppLists(
    val ok: Boolean,
    val hiddenUid: Int,
    val vault: List<AppRow>,
    val host: List<AppRow>
)

enum class LockResult {
    /** privctl confirmed that the slot's storage is locked again. */
    LOCKED,

    /** The slot no longer exists, so there is nothing left to guard. */
    GONE,

    /** Still open, worth another try. */
    FAILED,

    /** No root or no module: trying again right away cannot help. */
    UNAVAILABLE
}

object RootBridge {

    // privctl bounds itself (see kSessionBudgetMs, kInstallTimeoutMs). These have to be longer: giving
    // up first would report a failure while the work is still going on.
    private const val T_STATUS = 30L
    private const val T_LOCK = 30L
    private const val T_UNLOCK = 45L
    private const val T_INSTALL = 150L

    private const val PREFS = "syscal_prefs"
    private const val KEY_CODE = "secret_code"
    private const val KEY_SLOT = "hidden_uid"
    private const val KEY_GRANTED = "granted_version"
    private val PKG_RE = Regex("^[A-Za-z0-9_.]+$")
    private val CODE_RE = Regex("^[0-9]{3,16}$")

    fun getSecretCode(context: Context): String {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_CODE, "7748") ?: "7748"
    }

    fun saveSecretCode(context: Context, code: String) {
        if (CODE_RE.matches(code)) {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_CODE, code)
                .apply()
        }
    }

    /** The slot's user id as of the last answer from privctl. Android assigns it, usually 10 or up. */
    fun getSlotId(context: Context): Int =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt(KEY_SLOT, 11)

    /** The two HyperOS app-ops cannot be read back, so remember that they were set for this version. */
    fun isGranted(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getInt(KEY_GRANTED, 0) == BuildConfig.VERSION_CODE

    fun isValidPkg(pkg: String): Boolean = pkg.length in 3..160 && PKG_RE.matches(pkg) && pkg.contains('.')

    fun isValidCode(code: String): Boolean = CODE_RE.matches(code)

    private fun shellQuote(arg: String): String = "'" + arg.replace("'", "'\\''") + "'"

    private fun execCtl(args: List<String>, timeoutSec: Long = 15): Pair<Int, String> {
        val joined = args.joinToString(" ") { shellQuote(it) }
        val fullCmd = "CTL=/data/adb/modules_update/privspace/bin/privctl; " +
                "[ -x \"\$CTL\" ] || CTL=/data/adb/modules/privspace/bin/privctl; " +
                "[ -x \"\$CTL\" ] || { echo '{\"ok\":false,\"error\":\"module_not_installed\"}'; exit 127; }; " +
                "\"\$CTL\" $joined"
        val proc = try {
            ProcessBuilder("su", "-c", fullCmd).redirectErrorStream(true).start()
        } catch (_: Throwable) {
            return -1 to "{\"ok\":false,\"error\":\"su_failed\"}"
        }
        // read() on the pipe cannot be interrupted, so it lives on its own thread and the deadline
        // applies to waiting for that thread. On timeout the reader is unblocked by closing the pipe.
        val out = StringBuffer()
        val reader = thread(isDaemon = true, name = "ctl-out") {
            try {
                proc.inputStream.bufferedReader().use { br ->
                    br.forEachLine { out.append(it).append('\n') }
                }
            } catch (_: Throwable) {}
        }
        return try {
            reader.join(TimeUnit.SECONDS.toMillis(timeoutSec))
            if (reader.isAlive || !proc.waitFor(1, TimeUnit.SECONDS)) {
                -1 to "{\"ok\":false,\"error\":\"timeout\"}"
            } else {
                proc.exitValue() to out.toString().trim()
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            -1 to "{\"ok\":false,\"error\":\"interrupted\"}"
        } finally {
            // Only detaches from the pipe: privctl runs as root, the app cannot (and must not)
            // kill it halfway through a lock. privctl bounds its own runtime.
            proc.destroy()
        }
    }

    private fun parseJson(raw: String): JSONObject {
        val lines = raw.lineSequence().toList()
        for (i in lines.indices.reversed()) {
            val s = lines[i].trim()
            if (s.startsWith('{') && s.endsWith('}')) {
                try {
                    return JSONObject(s)
                } catch (_: Throwable) {}
            }
        }
        val first = raw.indexOf('{')
        if (first >= 0) {
            try {
                return JSONObject(raw.substring(first))
            } catch (_: Throwable) {}
        }
        return JSONObject().put("ok", false).put("error", raw.ifEmpty { "empty_output" })
    }

    fun status(context: Context): PrivStatus = parseStatus(context, execCtl(listOf("status"), T_STATUS))

    private fun parseStatus(context: Context, result: Pair<Int, String>): PrivStatus {
        val (rc, out) = result
        val j = parseJson(out)
        val ok = rc == 0 && j.optBoolean("ok", false)
        val code = j.optString("secret_code", getSecretCode(context))
        if (ok && isValidCode(code)) {
            saveSecretCode(context, code)
        }
        val slot = j.optInt("hidden_uid", -1)
        if (slot > 0 && slot != getSlotId(context)) {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putInt(KEY_SLOT, slot).apply()
        }
        return PrivStatus(
            ok = ok,
            hiddenUid = if (slot > 0) slot else getSlotId(context),
            userExists = j.optBoolean("user_exists", true),
            running = j.optBoolean("running", false),
            unlocked = j.optBoolean("unlocked", false),
            quietMode = j.optBoolean("quiet_mode", true),
            ceUnlocked = j.optBoolean("ce_unlocked", false),
            cloak = j.optBoolean("cloak", true),
            volChord = j.optBoolean("vol_chord", true),
            lockScreenOff = j.optBoolean("lock_screen_off", true),
            lockDelaySec = j.optInt("lock_delay_sec", 0),
            secretCode = code,
            appCount = j.optInt("app_count", -1), // -1: not counted
            watchRunning = j.optBoolean("watch_running", false),
            nyazygiskOk = j.optBoolean("nyazygisk_ok", false),
            error = j.optString("error", if (ok) "" else out)
        )
    }

    /** Answers with the full status, so that the vault does not have to ask for it again. */
    fun unlock(context: Context): PrivStatus = parseStatus(context, execCtl(listOf("unlock"), T_UNLOCK))

    fun lock(): LockResult {
        val j = parseJson(execCtl(listOf("lock", "--from-vault"), T_LOCK).second)
        if (j.optBoolean("ok", false) && !j.optBoolean("ce_unlocked", true)) return LockResult.LOCKED
        return when (j.optString("error")) {
            "user_not_found" -> LockResult.GONE
            "su_failed", "module_not_installed" -> LockResult.UNAVAILABLE
            else -> LockResult.FAILED
        }
    }

    /** What to tell the user about a failed command. */
    fun describe(error: String): String = when (error) {
        "su_failed" -> "请在 KernelSU Next 中授权本工具 Root 权限后重试"
        "module_not_installed" -> "未找到模块，请先在 KernelSU Next 中安装并重启手机"
        "user_not_found" -> "还没有创建槽位，请在 KernelSU Next 中打开本模块的 WebUI，点「创建槽位」"
        "need_credential" -> "请先锁屏，用锁屏密码（不是指纹）解锁一次手机，再重试"
        "unlock_failed" -> "槽位没有成功启动，已恢复锁定，请重试"
        "still_open" -> "槽位仍处于打开状态"
        "busy" -> "模块正在处理上一个操作，请稍后再试"
        "timeout" -> "等待超时，请重试"
        "state_unknown", "system_not_ready" -> "系统暂时没有响应，请稍后再试"
        "start_failed" -> "应用没有启动"
        // su prints its own message when it refuses
        else -> if (error.contains("denied", ignoreCase = true)) describe("su_failed") else error
    }

    /**
     * Checks a dialed code against config.conf and opens the gate as root when it matches.
     * Null means that it did not happen: no root, no module, or the screen could not be started.
     */
    fun dial(code: String): Boolean? {
        // Called from a broadcast receiver, which has 10 s for everything.
        val j = parseJson(execCtl(listOf("dial", code), 6).second)
        return when {
            !j.has("match") -> null
            !j.optBoolean("match") -> false
            else -> if (j.optBoolean("ok")) true else null
        }
    }

    fun grantPermissions(context: Context) {
        if (execCtl(listOf("grant"), T_STATUS).first == 0) {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putInt(KEY_GRANTED, BuildConfig.VERSION_CODE).apply()
        }
    }

    fun launch(pkg: String): JSONObject {
        if (!isValidPkg(pkg)) return JSONObject().put("ok", false).put("error", "invalid_pkg")
        return parseJson(execCtl(listOf("launch", pkg), T_UNLOCK).second)
    }

    fun listApps(): AppLists {
        val (rc, out) = execCtl(listOf("list-apps"), T_STATUS)
        val j = parseJson(out)
        if (rc != 0 || !j.optBoolean("ok", false)) {
            return AppLists(false, 11, emptyList(), emptyList())
        }
        val vaultList = mutableListOf<AppRow>()
        val hostList = mutableListOf<AppRow>()
        val va = j.optJSONArray("vault")
        if (va != null) {
            for (i in 0 until va.length()) {
                val o = va.getJSONObject(i)
                vaultList += AppRow(o.optString("pkg"), o.optString("apk"), o.optBoolean("in_host"))
            }
        }
        val ha = j.optJSONArray("host")
        if (ha != null) {
            for (i in 0 until ha.length()) {
                val o = ha.getJSONObject(i)
                hostList += AppRow(o.optString("pkg"), o.optString("apk"), o.optBoolean("in_vault"))
            }
        }
        return AppLists(true, j.optInt("hidden_uid", 11), vaultList, hostList)
    }

    fun installExisting(pkg: String): JSONObject {
        if (!isValidPkg(pkg)) return JSONObject().put("ok", false).put("error", "invalid_pkg")
        return parseJson(execCtl(listOf("install-existing", pkg), T_INSTALL).second)
    }

    fun installApkPath(path: String): JSONObject {
        return parseJson(execCtl(listOf("install-apk", path), T_INSTALL).second)
    }

    fun uninstallVault(pkg: String): JSONObject {
        if (!isValidPkg(pkg)) return JSONObject().put("ok", false).put("error", "invalid_pkg")
        return parseJson(execCtl(listOf("uninstall-vault", pkg), T_INSTALL).second)
    }

    fun uninstallHost(pkg: String): JSONObject {
        if (!isValidPkg(pkg)) return JSONObject().put("ok", false).put("error", "invalid_pkg")
        return parseJson(execCtl(listOf("uninstall-host", pkg), T_INSTALL).second)
    }

    fun saveSettings(
        context: Context,
        volChord: Boolean,
        lockScreenOff: Boolean,
        lockDelaySec: Int,
        cloak: Boolean,
        secretCode: String
    ): PrivStatus {
        val d = lockDelaySec.coerceIn(0, 3600)
        val args = mutableListOf(
            "set-config",
            "vol_chord=${if (volChord) 1 else 0}",
            "lock_screen_off=${if (lockScreenOff) 1 else 0}",
            "lock_delay_sec=$d",
            "cloak=${if (cloak) 1 else 0}" // per-process switches belong to the WebUI
        )
        if (isValidCode(secretCode)) args += "secret_code=$secretCode"
        return parseStatus(context, execCtl(args, T_UNLOCK))
    }

    fun provision(): JSONObject = parseJson(execCtl(listOf("provision"), T_UNLOCK).second)

    fun restartHome(): JSONObject = parseJson(execCtl(listOf("restart-home", "all"), 15).second)
}
