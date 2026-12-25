package io.syscal.helper

import android.content.Context
import org.json.JSONObject
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

data class PrivStatus(
    val ok: Boolean,
    val hiddenUid: Int,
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

object RootBridge {

    private const val PREFS = "syscal_prefs"
    private const val KEY_CODE = "secret_code"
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

    fun status(context: Context): PrivStatus = parseStatus(context, execCtl("status", 20))

    private fun parseStatus(context: Context, result: Pair<Int, String>): PrivStatus {
        val (rc, out) = result
        val j = parseJson(out)
        val ok = rc == 0 && j.optBoolean("ok", false)
        val code = j.optString("secret_code", getSecretCode(context))
        if (ok && isValidCode(code)) {
            saveSecretCode(context, code)
        }
        return PrivStatus(
            ok = ok,
            hiddenUid = j.optInt("hidden_uid", 11),
            running = j.optBoolean("running", false),
            unlocked = j.optBoolean("unlocked", false),
            quietMode = j.optBoolean("quiet_mode", true),
            ceUnlocked = j.optBoolean("ce_unlocked", false),
            cloak = j.optBoolean("cloak", true),
            volChord = j.optBoolean("vol_chord", true),
            lockScreenOff = j.optBoolean("lock_screen_off", true),
            lockDelaySec = j.optInt("lock_delay_sec", 0),
            secretCode = code,
            appCount = j.optInt("app_count", 0),
            watchRunning = j.optBoolean("watch_running", false),
            nyazygiskOk = j.optBoolean("nyazygisk_ok", false),
            error = j.optString("error", if (ok) "" else out)
        )
    }

    private fun execCtl(subCmd: String, timeoutSec: Long = 15): Pair<Int, String> =
        execCtl(subCmd.split(' ').filter { it.isNotEmpty() }, timeoutSec)

    fun unlock(): JSONObject = parseJson(execCtl(listOf("unlock"), 30).second)

    /** Returns true only when privctl confirmed that the slot's CE storage is locked again. */
    fun lock(): Boolean {
        val j = parseJson(execCtl(listOf("lock", "--from-vault"), 30).second)
        return j.optBoolean("ok", false) && !j.optBoolean("ce_unlocked", true)
    }

    /**
     * Checks a dialed code against config.conf and opens the gate as root when it matches.
     * Null means root or the module could not answer.
     */
    fun dial(code: String): Boolean? {
        val j = parseJson(execCtl(listOf("dial", code), 8).second)
        return if (j.has("match")) j.optBoolean("match") else null
    }

    fun grantPermissions() {
        execCtl(listOf("grant"), 15)
    }

    fun launch(pkg: String): JSONObject {
        if (!isValidPkg(pkg)) return JSONObject().put("ok", false).put("error", "invalid_pkg")
        return parseJson(execCtl(listOf("launch", pkg), 30).second)
    }

    fun listApps(): AppLists {
        val (rc, out) = execCtl(listOf("list-apps"), 15)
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
        return parseJson(execCtl(listOf("install-existing", pkg), 60).second)
    }

    fun installApkPath(path: String): JSONObject {
        return parseJson(execCtl(listOf("install-apk", path), 130).second)
    }

    fun uninstallVault(pkg: String): JSONObject {
        if (!isValidPkg(pkg)) return JSONObject().put("ok", false).put("error", "invalid_pkg")
        return parseJson(execCtl(listOf("uninstall-vault", pkg), 20).second)
    }

    fun uninstallHost(pkg: String): JSONObject {
        if (!isValidPkg(pkg)) return JSONObject().put("ok", false).put("error", "invalid_pkg")
        return parseJson(execCtl(listOf("uninstall-host", pkg), 20).second)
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
        return parseStatus(context, execCtl(args, 30))
    }

    fun provision(): JSONObject = parseJson(execCtl(listOf("provision"), 20).second)

    fun restartHome(): JSONObject = parseJson(execCtl(listOf("restart-home"), 10).second)
}
