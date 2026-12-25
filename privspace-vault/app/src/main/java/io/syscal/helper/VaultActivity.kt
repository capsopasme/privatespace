package io.syscal.helper

import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.provider.Settings
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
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
import com.google.android.material.button.MaterialButton
import com.google.android.material.materialswitch.MaterialSwitch
import java.io.File
import java.io.FileOutputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

class VaultActivity : AppCompatActivity() {

    private data class ResolvedMeta(val label: String, val icon: Drawable?)

    private val io = Executors.newSingleThreadExecutor()
    private val metaCache = ConcurrentHashMap<String, ResolvedMeta>()

    private lateinit var tvHeaderStatus: TextView
    private lateinit var btnLockAndExit: MaterialButton
    private lateinit var tabVault: View
    private lateinit var tabMigrate: View
    private lateinit var tabSettings: ScrollView
    private lateinit var navVault: MaterialButton
    private lateinit var navMigrate: MaterialButton
    private lateinit var navSettings: MaterialButton

    private lateinit var listVaultContainer: LinearLayout
    private lateinit var listHostContainer: LinearLayout
    private lateinit var etSearchHost: EditText

    private lateinit var tvDiagSummary: TextView
    private lateinit var swVolChord: MaterialSwitch
    private lateinit var swLockScreenOff: MaterialSwitch
    private lateinit var swCloak: MaterialSwitch
    private lateinit var etLockDelay: EditText
    private lateinit var etSecretCode: EditText

    private var cachedLists = AppLists(false, 11, emptyList(), emptyList())
    @Volatile
    private var skipNextStartReload = false

    private val apkPicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) installPickedApk(uri)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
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
        listHostContainer = findViewById(R.id.listHostContainer)
        etSearchHost = findViewById(R.id.etSearchHost)

        tvDiagSummary = findViewById(R.id.tvDiagSummary)
        swVolChord = findViewById(R.id.swVolChord)
        swLockScreenOff = findViewById(R.id.swLockScreenOff)
        swCloak = findViewById(R.id.swCloak)
        etLockDelay = findViewById(R.id.etLockDelay)
        etSecretCode = findViewById(R.id.etSecretCode)

        btnLockAndExit.setOnClickListener { lockAndExit() }
        findViewById<MaterialButton>(R.id.btnRefreshVault).setOnClickListener { reloadAll() }
        findViewById<MaterialButton>(R.id.btnPickApk).setOnClickListener {
            apkPicker.launch(arrayOf("application/vnd.android.package-archive", "*/*"))
        }
        findViewById<MaterialButton>(R.id.btnSaveSettings).setOnClickListener { savePolicy() }
        findViewById<MaterialButton>(R.id.btnProvision).setOnClickListener {
            io.execute {
                val r = RootBridge.provision()
                toastOnUi(if (r.optBoolean("ok")) "隔离策略已应用 (禁止跨槽位剪贴板/分享/蓝牙)" else "应用失败")
            }
        }
        findViewById<MaterialButton>(R.id.btnRestartHome).setOnClickListener {
            io.execute {
                RootBridge.restartHome()
                toastOnUi("已重载系统桌面与分享弹窗")
            }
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
                renderHostList()
            }
            override fun afterTextChanged(s: Editable?) {}
        })

        skipNextStartReload = true
        reloadAll()
    }

    override fun onStart() {
        super.onStart()
        if (skipNextStartReload) {
            skipNextStartReload = false
            return
        }
        reloadAll()
    }

    override fun onDestroy() {
        io.shutdownNow()
        super.onDestroy()
    }

    private fun selectTab(idx: Int) {
        tabVault.visibility = if (idx == 0) View.VISIBLE else View.GONE
        tabMigrate.visibility = if (idx == 1) View.VISIBLE else View.GONE
        tabSettings.visibility = if (idx == 2) View.VISIBLE else View.GONE

        navVault.setTextColor(if (idx == 0) 0xFF4C8DFF.toInt() else 0xFF8B94A8.toInt())
        navMigrate.setTextColor(if (idx == 1) 0xFF4C8DFF.toInt() else 0xFF8B94A8.toInt())
        navSettings.setTextColor(if (idx == 2) 0xFF4C8DFF.toInt() else 0xFF8B94A8.toInt())
    }

    private fun reloadAll() {
        io.execute {
            val st = RootBridge.status(this)
            val lists = RootBridge.listApps()
            for (row in lists.vault + lists.host) {
                resolveMeta(row)
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                cachedLists = lists
                bindStatus(st)
                renderVaultList()
                renderHostList()
            }
        }
    }

    private fun bindStatus(st: PrivStatus) {
        if (st.ok && (!st.ceUnlocked || !st.unlocked)) {
            metaCache.clear()
            finishAndRemoveTask()
            Process.killProcess(Process.myPid())
            return
        }
        tvHeaderStatus.text = if (st.ceUnlocked) {
            "Slot ${st.hiddenUid} · 活动态 · 共 ${st.appCount} 项"
        } else {
            "Slot ${st.hiddenUid} · 已挂起锁闭"
        }
        tvHeaderStatus.setTextColor(if (st.ceUnlocked) 0xFF2AC769.toInt() else 0xFFF59E0B.toInt())

        val overlayOk = Settings.canDrawOverlays(this)
        tvDiagSummary.text = buildString {
            append("目标槽位: User ").append(st.hiddenUid).append('\n')
            append("存储分区: ").append(if (st.ceUnlocked) "已挂载 (会话活动)" else "已挂起 (CE 已锁闭)").append('\n')
            append("视图过滤: ").append(if (st.nyazygiskOk) "运行中" else "未检测到").append('\n')
            append("按键监听: ").append(if (st.watchRunning) "待命中 (零轮询 poll)" else "已关闭").append('\n')
            append("拨号快捷呼出(悬浮窗): ").append(if (overlayOk) "已允许" else "未开启 · 点击此处配置")
        }
        swVolChord.isChecked = st.volChord
        swLockScreenOff.isChecked = st.lockScreenOff
        swCloak.isChecked = st.cloak
        etLockDelay.setText(st.lockDelaySec.toString())
        etSecretCode.setText(st.secretCode)
    }

    private fun resolveMeta(row: AppRow): ResolvedMeta {
        metaCache[row.pkg]?.let { return it }
        val pm = packageManager
        val resolved = try {
            val ai = pm.getApplicationInfo(row.pkg, PackageManager.MATCH_UNINSTALLED_PACKAGES)
            ResolvedMeta(ai.loadLabel(pm).toString(), ai.loadIcon(pm))
        } catch (_: Throwable) {
            try {
                if (row.apkPath.isNotEmpty()) {
                    val pi = pm.getPackageArchiveInfo(row.apkPath, 0)
                    val ai = pi?.applicationInfo
                    if (ai != null) {
                        ai.sourceDir = row.apkPath
                        ai.publicSourceDir = row.apkPath
                        ResolvedMeta(ai.loadLabel(pm).toString(), ai.loadIcon(pm))
                    } else {
                        ResolvedMeta(row.pkg, null)
                    }
                } else {
                    ResolvedMeta(row.pkg, null)
                }
            } catch (_: Throwable) {
                ResolvedMeta(row.pkg, null)
            }
        }
        metaCache[row.pkg] = resolved
        return resolved
    }

    private fun renderVaultList() {
        listVaultContainer.removeAllViews()
        if (cachedLists.vault.isEmpty()) {
            val empty = TextView(this).apply {
                text = "Slot 11 容器内暂无第三方应用\n请切换到「部署/克隆」添加应用"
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
            val meta = metaCache[row.pkg] ?: ResolvedMeta(row.pkg, null)
            v.findViewById<ImageView>(R.id.ivAppIcon).setImageDrawable(meta.icon)
            v.findViewById<TextView>(R.id.tvAppLabel).text = meta.label
            v.findViewById<TextView>(R.id.tvAppPkg).text =
                if (row.inOtherSpace) "${row.pkg} · 双实例共存" else "${row.pkg} · 仅 Slot 11 存在"

            val btnLaunch = v.findViewById<MaterialButton>(R.id.btnItemPrimary)
            btnLaunch.text = "打开"
            btnLaunch.setOnClickListener { launchVaultApp(row.pkg, meta.label) }
            v.setOnClickListener { launchVaultApp(row.pkg, meta.label) }

            val btnMore = v.findViewById<MaterialButton>(R.id.btnItemMore)
            btnMore.setOnClickListener { anchor ->
                val pop = PopupMenu(this, anchor)
                pop.menu.add(0, 1, 0, "从 Slot 11 卸载")
                if (row.inOtherSpace) {
                    pop.menu.add(0, 2, 1, "清理主实例 (User 0) 副本")
                }
                pop.setOnMenuItemClickListener { item ->
                    when (item.itemId) {
                        1 -> confirmUninstallVault(row.pkg, meta.label)
                        2 -> confirmUninstallHost(row.pkg, meta.label)
                    }
                    true
                }
                pop.show()
            }
            listVaultContainer.addView(v)
        }
    }

    private fun renderHostList() {
        listHostContainer.removeAllViews()
        val query = etSearchHost.text.toString().trim().lowercase()
        val rows = cachedLists.host.filter { row ->
            if (query.isEmpty()) return@filter true
            val label = metaCache[row.pkg]?.label?.lowercase() ?: ""
            row.pkg.lowercase().contains(query) || label.contains(query)
        }

        if (rows.isEmpty()) {
            val empty = TextView(this).apply {
                text = "没有匹配的本机应用"
                setTextColor(0xFF8B94A8.toInt())
                setPadding(16, 40, 16, 40)
                textAlignment = View.TEXT_ALIGNMENT_CENTER
            }
            listHostContainer.addView(empty)
            return
        }

        val inflater = LayoutInflater.from(this)
        for (row in rows) {
            val v = inflater.inflate(R.layout.item_app_row, listHostContainer, false)
            val meta = metaCache[row.pkg] ?: ResolvedMeta(row.pkg, null)
            v.findViewById<ImageView>(R.id.ivAppIcon).setImageDrawable(meta.icon)
            v.findViewById<TextView>(R.id.tvAppLabel).text = meta.label
            v.findViewById<TextView>(R.id.tvAppPkg).text =
                if (row.inOtherSpace) "${row.pkg} · 已在 Slot 11" else row.pkg

            val btnPrimary = v.findViewById<MaterialButton>(R.id.btnItemPrimary)
            val btnMore = v.findViewById<MaterialButton>(R.id.btnItemMore)
            btnMore.visibility = View.GONE

            if (row.inOtherSpace) {
                btnPrimary.text = "已存在"
                btnPrimary.isEnabled = false
            } else {
                btnPrimary.text = "克隆"
                btnPrimary.isEnabled = true
                btnPrimary.setOnClickListener {
                    toast("正在克隆 ${meta.label}...")
                    io.execute {
                        val r = RootBridge.installExisting(row.pkg)
                        runOnUiThread {
                            if (r.optBoolean("ok")) {
                                toast("已克隆至 Slot 11，可返回主列表打开")
                                reloadAll()
                            } else {
                                toast("克隆失败: ${r.optString("out")}")
                            }
                        }
                    }
                }
            }
            listHostContainer.addView(v)
        }
    }

    private fun launchVaultApp(pkg: String, label: String) {
        toast("正在启动 $label...")
        io.execute {
            val r = RootBridge.launch(pkg)
            if (!r.optBoolean("ok")) {
                toastOnUi("启动失败: ${r.optString("error")}")
            }
        }
    }

    private fun confirmUninstallVault(pkg: String, label: String) {
        AlertDialog.Builder(this)
            .setTitle("从 Slot 11 卸载")
            .setMessage("确认从 User ${cachedLists.hiddenUid} 中卸载「$label」并清除该槽位下的应用数据？")
            .setNegativeButton("取消", null)
            .setPositiveButton("卸载") { _, _ ->
                io.execute {
                    val r = RootBridge.uninstallVault(pkg)
                    toastOnUi(if (r.optBoolean("ok")) "已从 Slot 11 卸载" else "卸载失败")
                    reloadAll()
                }
            }.show()
    }

    private fun confirmUninstallHost(pkg: String, label: String) {
        AlertDialog.Builder(this)
            .setTitle("移除主实例副本 (谨慎操作)")
            .setMessage("确认卸载 User 0 (主桌面) 的「$label」？\n\n注意：此操作不可撤销主实例数据，请务必先进入 Slot 11 确认登录与数据完好。")
            .setNegativeButton("取消", null)
            .setPositiveButton("确认移除主实例") { _, _ ->
                io.execute {
                    val r = RootBridge.uninstallHost(pkg)
                    toastOnUi(if (r.optBoolean("ok")) "主实例副本已移除" else "操作失败")
                    reloadAll()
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
                toastOnUi(if (r.optBoolean("ok")) "安装成功" else "安装失败: ${r.optString("out")}")
                reloadAll()
            } catch (t: Throwable) {
                toastOnUi("安装异常: ${t.message}")
            } finally {
                if (stage.exists()) stage.delete()
            }
        }
    }

    private fun savePolicy() {
        val code = etSecretCode.text.toString().trim()
        if (!RootBridge.isValidCode(code)) {
            toast("拨号代码需为 3~16 位数字")
            return
        }
        val delay = etLockDelay.text.toString().trim().toIntOrNull()?.coerceIn(0, 3600) ?: 0
        io.execute {
            val r = RootBridge.saveSettings(
                this,
                volChord = swVolChord.isChecked,
                lockScreenOff = swLockScreenOff.isChecked,
                lockDelaySec = delay,
                cloak = swCloak.isChecked,
                secretCode = code
            )
            toastOnUi(if (r.optBoolean("ok")) "策略已保存并生效" else "保存失败")
            reloadAll()
        }
    }

    private fun lockAndExit() {
        btnLockAndExit.isEnabled = false
        toast("正在挂起并清理工作区...")
        stopService(Intent(this, SessionGuardService::class.java))
        io.execute {
            val r = RootBridge.lock(fromVault = true)
            runOnUiThread {
                val ceLocked = !r.optBoolean("ce_unlocked", true)
                metaCache.clear()
                Toast.makeText(
                    this,
                    if (ceLocked) "工作区已挂起 · 状态已重置" else "挂起异常，请检查状态",
                    Toast.LENGTH_SHORT
                ).show()
                finishAndRemoveTask()
                Handler(Looper.getMainLooper()).postDelayed({
                    Process.killProcess(Process.myPid())
                }, 250)
            }
        }
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }

    private fun toastOnUi(msg: String) {
        runOnUiThread {
            if (!isFinishing && !isDestroyed) toast(msg)
        }
    }
}
