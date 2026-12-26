package io.syscal.helper

import android.app.AlarmManager
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import android.os.UserHandle
import android.os.UserManager
import android.provider.Settings
import android.text.Editable
import android.text.TextWatcher
import android.util.LruCache
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.button.MaterialButton
import com.google.android.material.materialswitch.MaterialSwitch
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

class VaultActivity : AppCompatActivity() {

    private companion object {
        const val LISTS_FRESH_MS = 5 * 60_000L

        /** Picked before the process was killed, delivered to a screen that still has to authenticate. */
        @Volatile
        var pendingApk: Uri? = null
    }

    private val io = Executors.newSingleThreadExecutor()     // privctl calls, may block for seconds
    private val metaIo = Executors.newSingleThreadExecutor() // labels and icons
    private val labels = ConcurrentHashMap<String, String>()
    private val icons = LruCache<String, Drawable>(96)

    private lateinit var tvHeaderStatus: TextView
    private lateinit var btnLockAndExit: MaterialButton
    private lateinit var tabVault: View
    private lateinit var tabMigrate: View
    private lateinit var tabSettings: ScrollView
    private lateinit var navVault: MaterialButton
    private lateinit var navMigrate: MaterialButton
    private lateinit var navSettings: MaterialButton

    private lateinit var listVaultContainer: LinearLayout
    private lateinit var listHost: RecyclerView
    private lateinit var tvHostEmpty: TextView
    private lateinit var etSearchHost: EditText

    private lateinit var tvDiagSummary: TextView
    private lateinit var swVolChord: MaterialSwitch
    private lateinit var swLockScreenOff: MaterialSwitch
    private lateinit var swCloak: MaterialSwitch
    private lateinit var etLockDelay: EditText
    private lateinit var etSecretCode: EditText

    private lateinit var cachedLists: AppLists
    private var listsLoadedAt = 0L
    private val hostAdapter = HostAdapter()
    private var hostRowsShown: List<AppRow>? = null // null until the clone tab has been opened
    private var hostTabVisible = false
    private var firstStart = true
    private var shownStatus: PrivStatus? = null
    private var settingsLoaded = false
    private var uiReady = false
    private var gateOpened = false

    private val apkPicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) {
            if (uiReady) installPickedApk(uri) else pendingApk = uri
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        cachedLists = AppLists(false, RootBridge.getSlotId(this), emptyList(), emptyList())
        if (!UnlockActivity.sessionAuthenticated) {
            // Restored after the process was killed, for example while the file picker was open. Stay
            // empty: with the slot still open the gate comes first, see onStart() for what follows.
            if (isSlotUnlocked() == false) finishAndRemoveTask()
            return
        }
        uiReady = true
        setContentView(R.layout.activity_vault)

        tvHeaderStatus = findViewById(R.id.tvHeaderStatus)
        btnLockAndExit = findViewById(R.id.btnLockAndExit)
        tabVault = findViewById(R.id.tabVault)
        tabMigrate = findViewById(R.id.tabMigrate)
        tabSettings = findViewById(R.id.tabSettings)
        navVault = findViewById(R.id.navVault)
        navMigrate = findViewById(R.id.navMigrate)
        navSettings = findViewById(R.id.navSettings)

        listVaultContainer = findViewById(R.id.listVaultContainer)
        tvHostEmpty = findViewById(R.id.tvHostEmpty)
        listHost = findViewById(R.id.listHost)
        listHost.layoutManager = LinearLayoutManager(this)
        listHost.adapter = hostAdapter
        etSearchHost = findViewById(R.id.etSearchHost)

        tvDiagSummary = findViewById(R.id.tvDiagSummary)
        swVolChord = findViewById(R.id.swVolChord)
        swLockScreenOff = findViewById(R.id.swLockScreenOff)
        swCloak = findViewById(R.id.swCloak)
        etLockDelay = findViewById(R.id.etLockDelay)
        etSecretCode = findViewById(R.id.etSecretCode)

        btnLockAndExit.setOnClickListener { lockAndExit() }
        findViewById<MaterialButton>(R.id.btnRefreshVault).setOnClickListener {
            labels.clear()
            icons.evictAll()
            hostRowsShown = null // its labels are gone as well
            if (hostTabVisible) loadHostList()
            reloadAll()
        }
        findViewById<MaterialButton>(R.id.btnPickApk).setOnClickListener {
            apkPicker.launch(arrayOf("application/vnd.android.package-archive", "*/*"))
        }
        findViewById<MaterialButton>(R.id.btnSaveSettings).setOnClickListener { savePolicy() }
        findViewById<MaterialButton>(R.id.btnProvision).setOnClickListener {
            io.execute {
                val r = RootBridge.provision()
                toastOnUi(
                    if (r.optBoolean("ok")) "隔离策略已应用 (禁止跨槽位剪贴板/分享/蓝牙)"
                    else "应用失败: ${RootBridge.describe(r.optString("error"))}"
                )
            }
        }
        findViewById<MaterialButton>(R.id.btnRestartHome).setOnClickListener {
            toast("正在重载，状态栏会闪一下，可能需要重新解锁")
            io.execute { RootBridge.restartHome() }
        }
        tvDiagSummary.setOnClickListener {
            val intent = if (!Settings.canDrawOverlays(this)) {
                Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName"))
            } else {
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"))
            }
            startActivity(intent)
        }

        navVault.setOnClickListener { selectTab(0) }
        navMigrate.setOnClickListener { selectTab(1) }
        navSettings.setOnClickListener { selectTab(2) }

        etSearchHost.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                filterHostList()
            }
            override fun afterTextChanged(s: Editable?) {}
        })
    }

    override fun onStart() {
        super.onStart()
        if (isFinishing) return
        if (!uiReady) {
            when {
                UnlockActivity.sessionAuthenticated -> recreate()
                gateOpened -> finishAndRemoveTask() // came back from the gate without passing it
                else -> {
                    gateOpened = true
                    startActivity(Intent(this, UnlockActivity::class.java))
                }
            }
            return
        }
        if (firstStart) {
            firstStart = false
            reloadAll(UnlockActivity.takeStatus())
            return
        }
        // Coming back from an app: ask the framework directly instead of starting su + ART.
        when (isSlotUnlocked()) {
            true -> if (SystemClock.elapsedRealtime() - listsLoadedAt > LISTS_FRESH_MS) refreshLists()
            false -> exitVault()
            null -> reloadAll()
        }
    }

    override fun onDestroy() {
        // Not shutdownNow(): an APK that is still being installed needs its staged copy.
        io.shutdown()
        metaIo.shutdownNow()
        super.onDestroy()
    }

    /** Null if this user may not query the slot, i.e. it is not a profile of the current user. */
    private fun isSlotUnlocked(): Boolean? = try {
        val slot = UserHandle.getUserHandleForUid(cachedLists.hiddenUid * 100_000)
        getSystemService(UserManager::class.java).isUserUnlocked(slot)
    } catch (_: SecurityException) {
        null
    }

    private fun selectTab(idx: Int) {
        tabVault.visibility = if (idx == 0) View.VISIBLE else View.GONE
        tabMigrate.visibility = if (idx == 1) View.VISIBLE else View.GONE
        tabSettings.visibility = if (idx == 2) View.VISIBLE else View.GONE

        navVault.setTextColor(if (idx == 0) 0xFF4C8DFF.toInt() else 0xFF8B94A8.toInt())
        navMigrate.setTextColor(if (idx == 1) 0xFF4C8DFF.toInt() else 0xFF8B94A8.toInt())
        navSettings.setTextColor(if (idx == 2) 0xFF4C8DFF.toInt() else 0xFF8B94A8.toInt())

        hostTabVisible = (idx == 1)
        if (hostTabVisible) loadHostList()
    }

    /** Asking for the full state costs su + ART. `known` is what unlocking has just reported. */
    private fun reloadAll(known: PrivStatus? = null) {
        io.execute {
            val st = known ?: RootBridge.status(this)
            if (st.ok && (!st.ceUnlocked || !st.unlocked)) {
                runOnUiThread { exitVault() }
                return@execute
            }
            runOnUiThread { if (!isGone()) bindStatus(st) }
            loadLists()
            if (st.ok && (!hasRuntimePermissions() || !RootBridge.isGranted(this))) {
                RootBridge.grantPermissions(this)
                runOnUiThread { if (!isGone()) bindOverlayState() }
            }
            pendingApk?.let { uri ->
                pendingApk = null
                runOnUiThread { if (!isGone()) installPickedApk(uri) }
            }
        }
    }

    private fun refreshLists() {
        io.execute { loadLists() }
    }

    private fun loadLists() {
        val lists = RootBridge.listApps()
        if (!lists.ok) return
        listsLoadedAt = SystemClock.elapsedRealtime()
        for (row in lists.vault) {
            labelOf(row)
            iconOf(row)
        }
        runOnUiThread {
            if (isGone()) return@runOnUiThread
            if (lists == cachedLists && listVaultContainer.childCount > 0) return@runOnUiThread
            cachedLists = lists
            tvHeaderStatus.text = "Slot ${lists.hiddenUid} · 活动态 · 共 ${lists.vault.size} 项"
            renderVaultList()
            if (hostTabVisible) loadHostList()
        }
    }

    private fun isGone(): Boolean = isFinishing || isDestroyed

    // Lost after reinstalling the app, or never granted if it was installed after the module.
    private fun hasRuntimePermissions(): Boolean =
        Settings.canDrawOverlays(this) &&
            getSystemService(AlarmManager::class.java)?.canScheduleExactAlarms() == true

    private fun exitVault() {
        UnlockActivity.endSession()
        labels.clear()
        icons.evictAll()
        finishAndRemoveTask()
        Handler(Looper.getMainLooper()).postDelayed({
            // Not while the gate is open again: killing the process would take it away.
            if (!UnlockActivity.isShowing) Process.killProcess(Process.myPid())
        }, 250)
    }

    private fun bindStatus(st: PrivStatus) {
        if (!st.ok) {
            // Leave the policy form alone: these would be defaults, not the user's settings.
            tvHeaderStatus.text = "Slot ${st.hiddenUid} · 状态读取失败"
            tvHeaderStatus.setTextColor(0xFFF59E0B.toInt())
            tvDiagSummary.text = "状态读取失败: ${RootBridge.describe(st.error)}"
            return
        }
        shownStatus = st
        val count = if (st.appCount >= 0) " · 共 ${st.appCount} 项" else ""
        tvHeaderStatus.text = "Slot ${st.hiddenUid} · 活动态$count"
        tvHeaderStatus.setTextColor(0xFF2AC769.toInt())
        bindOverlayState()
        swVolChord.isChecked = st.volChord
        swLockScreenOff.isChecked = st.lockScreenOff
        swCloak.isChecked = st.cloak
        etLockDelay.setText(st.lockDelaySec.toString())
        etSecretCode.setText(st.secretCode)
        settingsLoaded = true
    }

    private fun bindOverlayState() {
        val st = shownStatus ?: return
        val overlayOk = Settings.canDrawOverlays(this)
        tvDiagSummary.text = buildString {
            append("目标槽位: User ").append(st.hiddenUid).append('\n')
            append("存储分区: 已挂载 (会话活动)\n")
            append("视图过滤: ").append(if (st.nyazygiskOk) "运行中" else "未检测到").append('\n')
            append("后台守护: ").append(if (st.watchRunning) "待命中 (零轮询)" else "已关闭").append('\n')
            append("拨号快捷呼出(悬浮窗): ").append(if (overlayOk) "已允许" else "未开启 · 点击此处配置")
        }
    }

    private fun <T> withAppInfo(row: AppRow, block: (ApplicationInfo) -> T): T? = try {
        block(packageManager.getApplicationInfo(row.pkg, PackageManager.MATCH_UNINSTALLED_PACKAGES))
    } catch (_: Throwable) {
        try {
            // Installed in the slot only: read label and icon straight from the APK.
            packageManager.getPackageArchiveInfo(row.apkPath, 0)?.applicationInfo?.let { ai ->
                ai.sourceDir = row.apkPath
                ai.publicSourceDir = row.apkPath
                block(ai)
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun labelOf(row: AppRow): String = labels[row.pkg]
        ?: (withAppInfo(row) { it.loadLabel(packageManager).toString() } ?: row.pkg)
            .also { labels[row.pkg] = it }

    private fun iconOf(row: AppRow): Drawable? = icons[row.pkg]
        ?: withAppInfo(row) { it.loadIcon(packageManager) }?.also { icons.put(row.pkg, it) }

    private fun renderVaultList() {
        listVaultContainer.removeAllViews()
        if (cachedLists.vault.isEmpty()) {
            val empty = TextView(this).apply {
                text = "容器内暂无第三方应用\n请切换到「部署/克隆」添加应用"
                setTextColor(0xFF8B94A8.toInt())
                setPadding(16, 48, 16, 48)
                textAlignment = View.TEXT_ALIGNMENT_CENTER
            }
            listVaultContainer.addView(empty)
            return
        }

        val inflater = LayoutInflater.from(this)
        for (row in cachedLists.vault) {
            val v = inflater.inflate(R.layout.item_app_row, listVaultContainer, false)
            val label = labels[row.pkg] ?: row.pkg
            v.findViewById<ImageView>(R.id.ivAppIcon).setImageDrawable(icons[row.pkg])
            v.findViewById<TextView>(R.id.tvAppLabel).text = label
            v.findViewById<TextView>(R.id.tvAppPkg).text =
                if (row.inOtherSpace) "${row.pkg} · 双实例共存" else "${row.pkg} · 仅容器内存在"

            val btnLaunch = v.findViewById<MaterialButton>(R.id.btnItemPrimary)
            btnLaunch.text = "打开"
            btnLaunch.setOnClickListener { launchVaultApp(row.pkg, label) }
            v.setOnClickListener { launchVaultApp(row.pkg, label) }

            val btnMore = v.findViewById<MaterialButton>(R.id.btnItemMore)
            btnMore.setOnClickListener { anchor ->
                val pop = PopupMenu(this, anchor)
                pop.menu.add(0, 1, 0, "从容器卸载")
                if (row.inOtherSpace) {
                    pop.menu.add(0, 2, 1, "清理主实例 (User 0) 副本")
                }
                pop.setOnMenuItemClickListener { item ->
                    when (item.itemId) {
                        1 -> confirmUninstallVault(row.pkg, label)
                        2 -> confirmUninstallHost(row.pkg, label)
                    }
                    true
                }
                pop.show()
            }
            listVaultContainer.addView(v)
        }
    }

    /** Labels are needed for search and are cheap; icons are decoded per visible row. */
    private fun loadHostList() {
        val rows = cachedLists.host
        if (hostRowsShown == rows) return
        if (hostRowsShown == null) showHostHint("正在读取本机应用...")
        metaIo.execute {
            rows.forEach { labelOf(it) }
            runOnUiThread {
                if (isGone() || rows != cachedLists.host) return@runOnUiThread
                hostRowsShown = rows
                filterHostList()
            }
        }
    }

    private fun filterHostList() {
        val rows = hostRowsShown ?: return
        val query = etSearchHost.text.toString().trim()
        val shown = if (query.isEmpty()) rows else rows.filter {
            it.pkg.contains(query, ignoreCase = true) ||
                labels[it.pkg]?.contains(query, ignoreCase = true) == true
        }
        showHostHint(if (shown.isEmpty()) "没有匹配的本机应用" else null)
        hostAdapter.submit(shown)
    }

    private fun showHostHint(text: String?) {
        tvHostEmpty.text = text
        tvHostEmpty.visibility = if (text == null) View.GONE else View.VISIBLE
    }

    private class HostHolder(v: View) : RecyclerView.ViewHolder(v) {
        val icon: ImageView = v.findViewById(R.id.ivAppIcon)
        val label: TextView = v.findViewById(R.id.tvAppLabel)
        val pkg: TextView = v.findViewById(R.id.tvAppPkg)
        val action: MaterialButton = v.findViewById(R.id.btnItemPrimary)

        @Volatile
        var boundPkg: String = ""

        init {
            v.findViewById<View>(R.id.btnItemMore).visibility = View.GONE
        }
    }

    private inner class HostAdapter : RecyclerView.Adapter<HostHolder>() {
        private var rows: List<AppRow> = emptyList()

        fun submit(next: List<AppRow>) {
            rows = next
            notifyDataSetChanged()
        }

        override fun getItemCount(): Int = rows.size

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int) =
            HostHolder(LayoutInflater.from(parent.context).inflate(R.layout.item_app_row, parent, false))

        override fun onBindViewHolder(h: HostHolder, position: Int) {
            val row = rows[position]
            h.boundPkg = row.pkg
            h.label.text = labels[row.pkg] ?: row.pkg
            h.pkg.text = if (row.inOtherSpace) "${row.pkg} · 已在容器内" else row.pkg
            h.action.text = if (row.inOtherSpace) "已存在" else "克隆"
            h.action.isEnabled = !row.inOtherSpace
            h.action.setOnClickListener { cloneToSlot(row) }

            val cached = icons[row.pkg]
            h.icon.setImageDrawable(cached)
            if (cached == null) metaIo.execute {
                if (h.boundPkg != row.pkg) return@execute // scrolled away before its turn
                val icon = iconOf(row)
                runOnUiThread { if (h.boundPkg == row.pkg) h.icon.setImageDrawable(icon) }
            }
        }
    }

    private fun cloneToSlot(row: AppRow) {
        toast("正在克隆 ${labels[row.pkg] ?: row.pkg}...")
        io.execute {
            val r = RootBridge.installExisting(row.pkg)
            if (r.optBoolean("ok")) {
                toastOnUi("已克隆到容器，可返回主列表打开")
                loadLists()
            } else {
                toastOnUi("克隆失败: ${failure(r)}")
            }
        }
    }

    private fun launchVaultApp(pkg: String, label: String) {
        toast("正在启动 $label...")
        io.execute {
            val r = RootBridge.launch(pkg)
            if (!r.optBoolean("ok")) {
                toastOnUi("启动失败: ${failure(r)}")
            }
        }
    }

    /** The package manager's own words if there are any, they name the actual reason. */
    private fun failure(r: JSONObject): String =
        r.optString("out").trim().lineSequence().lastOrNull().orEmpty()
            .ifEmpty { RootBridge.describe(r.optString("error")) }

    private fun confirmUninstallVault(pkg: String, label: String) {
        AlertDialog.Builder(this)
            .setTitle("从容器卸载")
            .setMessage("确认从 User ${cachedLists.hiddenUid} 中卸载「$label」并清除该槽位下的应用数据？")
            .setNegativeButton("取消", null)
            .setPositiveButton("卸载") { _, _ ->
                io.execute {
                    val r = RootBridge.uninstallVault(pkg)
                    toastOnUi(if (r.optBoolean("ok")) "已从容器卸载" else "卸载失败: ${failure(r)}")
                    loadLists()
                }
            }.show()
    }

    private fun confirmUninstallHost(pkg: String, label: String) {
        AlertDialog.Builder(this)
            .setTitle("移除主实例副本 (谨慎操作)")
            .setMessage("确认卸载 User 0 (主桌面) 的「$label」？\n\n注意：此操作不可撤销主实例数据，请务必先在容器内打开它，确认登录与数据完好。")
            .setNegativeButton("取消", null)
            .setPositiveButton("确认移除主实例") { _, _ ->
                io.execute {
                    val r = RootBridge.uninstallHost(pkg)
                    toastOnUi(if (r.optBoolean("ok")) "主实例副本已移除" else "操作失败: ${failure(r)}")
                    loadLists()
                }
            }.show()
    }

    private fun installPickedApk(uri: Uri) {
        toast("正在准备安装...")
        io.execute {
            val stage = File(cacheDir, "stage.apk")
            try {
                contentResolver.openInputStream(uri)?.use { input ->
                    FileOutputStream(stage).use { output ->
                        input.copyTo(output)
                    }
                } ?: run {
                    toastOnUi("读取文件失败")
                    return@execute
                }
                val r = RootBridge.installApkPath(stage.absolutePath)
                toastOnUi(if (r.optBoolean("ok")) "安装成功" else "安装失败: ${failure(r)}")
                loadLists()
            } catch (t: Throwable) {
                toastOnUi("安装异常: ${t.message}")
            } finally {
                if (stage.exists()) stage.delete()
            }
        }
    }

    private fun savePolicy() {
        if (!settingsLoaded) {
            toast("尚未读取到当前配置，请先刷新")
            return
        }
        val code = etSecretCode.text.toString().trim()
        if (!RootBridge.isValidCode(code)) {
            toast("拨号代码需为 3~16 位数字")
            return
        }
        val delay = etLockDelay.text.toString().trim().toIntOrNull()?.coerceIn(0, 3600) ?: 0
        val volChord = swVolChord.isChecked
        val lockScreenOff = swLockScreenOff.isChecked
        val cloak = swCloak.isChecked
        io.execute {
            val st = RootBridge.saveSettings(this, volChord, lockScreenOff, delay, cloak, code)
            runOnUiThread {
                if (isGone()) return@runOnUiThread
                if (st.ok) bindStatus(st)
                toast(if (st.ok) "策略已保存并生效" else "保存失败: ${RootBridge.describe(st.error)}")
            }
        }
    }

    private fun lockAndExit() {
        btnLockAndExit.isEnabled = false
        toast("正在挂起并清理工作区...")
        io.execute {
            val result = RootBridge.lock()
            runOnUiThread {
                if (result == LockResult.LOCKED || result == LockResult.GONE) {
                    stopService(Intent(this, SessionGuardService::class.java))
                    Toast.makeText(this, "工作区已挂起 · 状态已重置", Toast.LENGTH_SHORT).show()
                    exitVault()
                } else {
                    // Keep the guard service: it is what locks the slot at the next screen-off.
                    btnLockAndExit.isEnabled = true
                    if (!isGone()) toast("挂起失败，请重试")
                }
            }
        }
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }

    private fun toastOnUi(msg: String) {
        runOnUiThread {
            if (!isGone()) toast(msg)
        }
    }
}
