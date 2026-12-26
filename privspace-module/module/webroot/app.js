(function () {
  'use strict';
  let CTL = '/data/adb/modules/privspace/bin/privctl';
  const $ = (id) => document.getElementById(id);
  let lastApps = { vault: [], host: [] };
  let lastStatus = null;

  const ERRORS = {
    user_not_found: '还没有创建槽位',
    unlock_failed: '槽位没有成功启动，已恢复锁定',
    need_credential: '请先锁屏，用锁屏密码（不是指纹）解锁一次手机，再重试',
    still_open: '槽位仍处于打开状态',
    busy: '正在处理上一个操作，请稍后再试',
    state_unknown: '系统暂时没有响应，请稍后再试',
    system_not_ready: '系统暂时没有响应，请稍后再试',
    managed_profile_exists: '系统里已有另一个工作资料，Android 只允许一个',
    create_failed: '系统拒绝创建',
    start_failed: '没有成功启动，请重试',
    save_failed: '配置保存失败',
    remove_failed: '系统拒绝删除'
  };

  function why(r) {
    const text = ERRORS[r && r.error] || (r && (r.error || r.raw)) || '没有返回结果';
    return r && r.out ? `${text}（${String(r.out).trim().split('\n').pop()}）` : text;
  }

  function toast(msg) {
    if (window.ksu && typeof window.ksu.toast === 'function') {
      try { window.ksu.toast(String(msg)); return; } catch (_) {}
    }
    console.log('[SysCal]', msg);
  }

  function exec(cmd) {
    return new Promise((resolve) => {
      if (!window.ksu || typeof window.ksu.exec !== 'function') {
        resolve({ code: -1, out: '', err: 'not in KernelSU WebUI' });
        return;
      }
      const cb = '_prv_' + Date.now() + '_' + Math.floor(Math.random() * 1e6);
      window[cb] = (errno, stdout, stderr) => {
        delete window[cb];
        resolve({ code: Number(errno), out: String(stdout || ''), err: String(stderr || '') });
      };
      try {
        window.ksu.exec(cmd, '{}', cb);
      } catch (e) {
        delete window[cb];
        resolve({ code: -1, out: '', err: String(e) });
      }
    });
  }

  async function resolveCtl() {
    const r = await exec('if [ -x /data/adb/modules_update/privspace/bin/privctl ]; then echo /data/adb/modules_update/privspace/bin/privctl; else echo /data/adb/modules/privspace/bin/privctl; fi');
    if (r.code === 0 && r.out.trim()) CTL = r.out.trim();
  }

  function shQuote(s) {
    return "'" + String(s).replace(/'/g, "'\\''") + "'";
  }

  async function runCtl(cmd, args = []) {
    const argv = [shQuote(CTL), shQuote(cmd), ...args.map(shQuote)].join(' ');
    const r = await exec(argv);
    if (!r.out.trim()) return { ok: false, raw: r.err };
    try { return JSON.parse(r.out.trim()); }
    catch (_) { return { ok: false, raw: r.out }; }
  }

  // Own dialog: window.confirm() depends on how the manager set up its WebView. With `word` the
  // button stays disabled until that word has been typed.
  function confirmBox(title, text, action, word) {
    return new Promise((resolve) => {
      const box = $('confirmBox');
      const input = $('confirmInput');
      const ok = $('confirmOk');
      $('confirmTitle').textContent = title;
      $('confirmText').textContent = text;
      ok.textContent = action;
      input.value = '';
      input.hidden = !word;
      input.placeholder = word ? `输入「${word}」以继续` : '';
      ok.disabled = !!word;
      input.oninput = () => { ok.disabled = input.value.trim() !== word; };
      const done = (v) => { box.hidden = true; resolve(v); };
      ok.onclick = () => done(true);
      $('confirmCancel').onclick = () => done(false);
      box.onclick = (ev) => { if (ev.target === box) done(false); };
      box.hidden = false;
    });
  }

  // One action at a time, and visibly so: some of these take many seconds.
  async function withButton(btn, label, job) {
    if (btn.disabled) return;
    const old = btn.textContent;
    btn.disabled = true;
    btn.textContent = label;
    try { await job(); } finally {
      btn.disabled = false;
      btn.textContent = old;
    }
  }

  function esc(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function renderStatus(st) {
    if (!st || !st.ok) {
      $('stateHeadline').textContent = '无法读取状态';
      $('ceBadge').textContent = '异常';
      $('ceBadge').className = 'pill pill-danger';
      $('stateDetail').textContent = why(st);
      return;
    }
    lastStatus = st;
    const exists = st.user_exists !== false;
    $('slotSetup').hidden = exists;
    $('slotActions').hidden = !exists;
    $('slotDanger').hidden = !exists;
    if (!exists) {
      $('subStatus').textContent = 'HyperOS 3 · 尚未创建槽位';
      $('ceBadge').textContent = '未创建';
      $('ceBadge').className = 'pill pill-warn';
      $('stateHeadline').textContent = '还没有创建槽位';
      $('stateDetail').textContent = '创建后会得到一个独立的应用空间，平时锁闭并隐藏';
    }
    const ceLocked = !st.ce_unlocked;
    if (exists) {
    $('subStatus').textContent = `HyperOS 3 · Slot ${st.hidden_uid} · 已装 ${st.app_count} 项`;
    $('ceBadge').textContent = ceLocked ? 'CE 已挂起锁闭' : '活动态';
    $('ceBadge').className = ceLocked ? 'pill pill-ok' : 'pill pill-warn';
    $('stateHeadline').textContent = ceLocked ? '容器处于彻底静止挂起态' : '容器当前处于运行活动态';
    $('stateDetail').textContent = `运行: ${st.running ? '是' : '否'} · QuietMode: ${st.quiet_mode ? '开启' : '关闭'} · 后台守护: ${st.watch_running ? '待命(零轮询)' : '未运行'}`;
    }

    const chips = [
      `<span class="pill ${st.nyazygisk_ok ? 'pill-ok' : 'pill-warn'}">NyaZygisk: ${st.nyazygisk_ok ? '正常' : '异常'}</span>`,
      `<span class="pill ${st.cloak ? 'pill-ok' : 'pill-muted'}">视图过滤: ${st.cloak ? '开启' : '关闭'}</span>`,
      `<span class="pill ${st.lock_screen_off ? 'pill-ok' : 'pill-muted'}">熄屏挂起: ${st.lock_screen_off ? st.lock_delay_sec + 's' : '关闭'}</span>`,
      `<span class="pill pill-muted">代码: *#*#${esc(st.secret_code)}#*#*</span>`
    ];
    $('statusChips').innerHTML = chips.join('');

    $('swVolChord').checked = !!st.vol_chord;
    $('swLockScreen').checked = !!st.lock_screen_off;
    $('inputDelay').value = st.lock_delay_sec;
    $('inputCode').value = st.secret_code;
    $('swCloak').checked = !!st.cloak;
    $('swCloakHome').checked = !!st.cloak_home;
    $('swCloakResolver').checked = !!st.cloak_resolver;
    $('swCloakInstaller').checked = !!st.cloak_installer;
    $('swCloakSystemUI').checked = !!st.cloak_systemui;
    $('swCloakSecCenter').checked = !!st.cloak_seccenter;
  }

  async function refreshStatus() {
    renderStatus(await runCtl('status'));
  }

  async function loadApps() {
    const res = await runCtl('list-apps');
    if (!res.ok) return;
    lastApps = res;
    renderApps();
  }

  function renderApps() {
    const vaultBox = $('vaultAppsBox');
    const hostBox = $('hostAppsBox');
    const q = ($('searchHost').value || '').trim().toLowerCase();

    if (!lastApps.vault || lastApps.vault.length === 0) {
      vaultBox.innerHTML = '<div class="empty-state">容器内暂未安装应用</div>';
    } else {
      vaultBox.innerHTML = lastApps.vault.map((a) => `
        <div class="app-item">
          <div class="app-pkg">${esc(a.pkg)}</div>
          <div class="app-acts">
            <button class="btn btn-primary btn-sm" data-launch="${esc(a.pkg)}">启动</button>
            <button class="btn btn-danger btn-sm" data-uninst-v="${esc(a.pkg)}">卸载</button>
          </div>
        </div>`).join('');
    }

    const hosts = (lastApps.host || []).filter((a) => !q || a.pkg.toLowerCase().includes(q));
    if (hosts.length === 0) {
      hostBox.innerHTML = '<div class="empty-state">无匹配的主空间应用</div>';
    } else {
      hostBox.innerHTML = hosts.map((a) => `
        <div class="app-item">
          <div class="app-pkg">${esc(a.pkg)} ${a.in_vault ? '<span class="pill pill-ok">已在容器</span>' : ''}</div>
          <div class="app-acts">
            ${a.in_vault
              ? `<button class="btn btn-danger btn-sm" data-uninst-h="${esc(a.pkg)}">删主实例</button>`
              : `<button class="btn btn-secondary btn-sm" data-clone="${esc(a.pkg)}">克隆到容器</button>`}
          </div>
        </div>`).join('');
    }
  }

  document.addEventListener('click', async (ev) => {
    const t = ev.target;
    if (t.dataset.launch) {
      await withButton(t, '启动中…', async () => {
        const r = await runCtl('launch', [t.dataset.launch]);
        if (!r.ok) toast('启动失败: ' + why(r));
      });
      refreshStatus();
    } else if (t.dataset.clone) {
      await withButton(t, '克隆中…', async () => {
        const r = await runCtl('install-existing', [t.dataset.clone]);
        toast(r.ok ? '克隆成功' : '克隆失败: ' + why(r));
        await loadApps();
      });
      refreshStatus();
    } else if (t.dataset.uninstV) {
      const pkg = t.dataset.uninstV;
      if (!await confirmBox('从容器卸载', `${pkg}\n\n它在容器里的数据会一起删除。`, '卸载')) return;
      await withButton(t, '卸载中…', async () => {
        const r = await runCtl('uninstall-vault', [pkg]);
        toast(r.ok ? '已从容器卸载' : '卸载失败: ' + why(r));
        await loadApps();
      });
      refreshStatus();
    } else if (t.dataset.uninstH) {
      const pkg = t.dataset.uninstH;
      if (!await confirmBox('删除主空间里的应用', `${pkg}\n\n主空间里的应用和全部数据会被删除，无法恢复。请先在容器里打开它，确认已登录、数据完好。`, '删除主实例')) return;
      await withButton(t, '删除中…', async () => {
        const r = await runCtl('uninstall-host', [pkg]);
        toast(r.ok ? '已移除主实例副本' : (r.error === 'not_in_vault_yet' ? '请先确认容器内存在该应用' : '删除失败: ' + why(r)));
        await loadApps();
      });
    }
  });

  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      $('tab-' + btn.dataset.tab).classList.add('active');
      if (btn.dataset.tab === 'apps') loadApps();
    });
  });

  $('searchHost').addEventListener('input', renderApps);
  $('btnRefresh').addEventListener('click', refreshStatus);
  $('btnReloadApps').addEventListener('click', loadApps);
  $('btnOpenVault').addEventListener('click', async () => { await runCtl('open'); });
  $('btnUnlock').addEventListener('click', async () => {
    const r = await runCtl('unlock');
    toast(r.ok ? '已唤醒' : '唤醒失败: ' + why(r));
    refreshStatus();
  });
  $('btnLock').addEventListener('click', async () => {
    const r = await runCtl('lock');
    toast(r.ok ? `已挂起锁闭 (清理任务 ${r.tasks_removed || 0})` : '挂起失败: ' + why(r));
    refreshStatus();
  });
  $('btnApplyRestrictions').addEventListener('click', async () => {
    const r = await runCtl('provision');
    toast(r.ok ? '剪贴板/分享/蓝牙隔离已固化' : '设置失败: ' + why(r));
  });
  $('btnSavePolicy').addEventListener('click', async () => {
    const code = $('inputCode').value.trim();
    if (!/^\d{3,16}$/.test(code)) {
      toast('代码需为 3~16 位纯数字');
      return;
    }
    const delay = Math.max(0, Math.min(3600, parseInt($('inputDelay').value || '0', 10)));
    const args = [
      `vol_chord=${$('swVolChord').checked ? 1 : 0}`,
      `lock_screen_off=${$('swLockScreen').checked ? 1 : 0}`,
      `lock_delay_sec=${delay}`,
      `secret_code=${code}`,
      `cloak=${$('swCloak').checked ? 1 : 0}`,
      `cloak_home=${$('swCloakHome').checked ? 1 : 0}`,
      `cloak_resolver=${$('swCloakResolver').checked ? 1 : 0}`,
      `cloak_installer=${$('swCloakInstaller').checked ? 1 : 0}`,
      `cloak_systemui=${$('swCloakSystemUI').checked ? 1 : 0}`,
      `cloak_seccenter=${$('swCloakSecCenter').checked ? 1 : 0}`
    ];
    const st = await runCtl('set-config', args);
    renderStatus(st);
    toast(st.ok ? '策略已保存' : '保存失败: ' + why(st));
  });
  $('btnRestartHome').addEventListener('click', async () => {
    toast('正在重载，状态栏会闪一下，可能需要重新解锁');
    await runCtl('restart-home', ['all']);
  });
  $('btnCreateSlot').addEventListener('click', async () => {
    if (lastStatus && lastStatus.nyazygisk_ok === false &&
        !await confirmBox('未检测到 NyaZygisk', '没有它，新空间会直接显示在桌面上。', '仍然创建')) return;
    await withButton($('btnCreateSlot'), '正在创建，约需半分钟…', async () => {
      const r = await runCtl('create-slot');
      if (r.ok) toast(`已创建，编号 User ${r.hidden_uid}`);
      else await confirmBox('创建没有完成', why(r), '知道了');
    });
    refreshStatus();
  });
  $('btnRemoveSlot').addEventListener('click', async () => {
    const uid = lastStatus && lastStatus.hidden_uid;
    if (!uid) return;
    if (!await confirmBox('删除整个槽位', `User ${uid} 里的所有应用、账号和文件都会被删除，无法恢复。`, '永久删除', '删除')) return;
    await withButton($('btnRemoveSlot'), '正在删除…', async () => {
      const r = await runCtl('remove-slot', [String(uid)]);
      if (r.ok) toast('槽位已删除');
      else await confirmBox('删除没有完成', why(r), '知道了');
    });
    lastApps = { vault: [], host: [] };
    refreshStatus();
  });

  (async function init() {
    await resolveCtl();
    await refreshStatus();
  })();
})();
