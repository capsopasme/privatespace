(function () {
  'use strict';
  let CTL = '/data/adb/modules/privspace/bin/privctl';
  const $ = (id) => document.getElementById(id);
  let lastApps = { vault: [], host: [] };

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

  function esc(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function renderStatus(st) {
    if (!st || !st.ok) {
      $('stateHeadline').textContent = '无法读取状态';
      $('ceBadge').textContent = '异常';
      $('ceBadge').className = 'pill pill-danger';
      return;
    }
    const ceLocked = !st.ce_unlocked;
    $('subStatus').textContent = `HyperOS 3 · Slot ${st.hidden_uid} · 已装 ${st.app_count} 项`;
    $('ceBadge').textContent = ceLocked ? 'CE 已挂起锁闭' : '活动态';
    $('ceBadge').className = ceLocked ? 'pill pill-ok' : 'pill pill-warn';
    $('stateHeadline').textContent = ceLocked ? '容器处于彻底静止挂起态' : '容器当前处于运行活动态';
    $('stateDetail').textContent = `运行: ${st.running ? '是' : '否'} · QuietMode: ${st.quiet_mode ? '开启' : '关闭'} · 按键监听: ${st.watch_running ? '待命(零轮询)' : '未运行'}`;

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
      vaultBox.innerHTML = '<div class="empty-state">Slot 11 容器内暂未安装应用</div>';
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
              : `<button class="btn btn-secondary btn-sm" data-clone="${esc(a.pkg)}">克隆至 Slot 11</button>`}
          </div>
        </div>`).join('');
    }
  }

  document.addEventListener('click', async (ev) => {
    const t = ev.target;
    if (t.dataset.launch) {
      toast('正在启动 ' + t.dataset.launch);
      await runCtl('launch', [t.dataset.launch]);
      refreshStatus();
    } else if (t.dataset.clone) {
      toast('已部署至 Slot 11...');
      const r = await runCtl('install-existing', [t.dataset.clone]);
      toast(r.ok ? '克隆成功' : '克隆失败');
      await loadApps();
      refreshStatus();
    } else if (t.dataset.uninstV) {
      const r = await runCtl('uninstall-vault', [t.dataset.uninstV]);
      toast(r.ok ? '已从 Slot 11 卸载' : '卸载失败');
      await loadApps();
      refreshStatus();
    } else if (t.dataset.uninstH) {
      const r = await runCtl('uninstall-host', [t.dataset.uninstH]);
      toast(r.ok ? '已移除主实例副本' : '请先确认 Slot 11 内存在该应用');
      await loadApps();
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
    toast(r.ok ? '已唤醒' : '唤醒失败');
    refreshStatus();
  });
  $('btnLock').addEventListener('click', async () => {
    const r = await runCtl('lock');
    toast(r.ok ? `已挂起锁闭 (清理任务 ${r.tasks_removed || 0})` : '挂起失败');
    refreshStatus();
  });
  $('btnApplyRestrictions').addEventListener('click', async () => {
    const r = await runCtl('provision');
    toast(r.ok ? '剪贴板/分享/蓝牙隔离已固化' : '设置失败');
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
    toast(st.ok ? '策略已保存' : '保存失败');
  });
  $('btnRestartHome').addEventListener('click', async () => {
    await runCtl('restart-home');
    toast('已重载桌面与分享组件');
  });

  (async function init() {
    await resolveCtl();
    await refreshStatus();
  })();
})();
