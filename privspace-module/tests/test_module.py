#!/usr/bin/env python3
"""End-to-end tests of privctl, privwatch and PrivTool against a simulated Android (see fake/).

Uses the module's real paths (/data/adb, /dev, /system/bin), so it needs root on a throwaway Linux
machine: sudo python3 test_module.py
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MOD = os.path.dirname(HERE)
SYS = "/tmp/fakesys"
BIN = "/data/adb/modules/privspace/bin"
CTL = BIN + "/privctl"
CONF = "/data/adb/privspace/config.conf"
MARK = "/dev/.priv_active"
ENV = {"PATH": f"{SYS}/bin:/usr/sbin:/usr/bin:/sbin:/bin", "FAKESYS": SYS}
MANAGED, QUIET = 0x1030, 0x80


def build():
    if os.path.exists("/system/bin/app_process") and not os.path.islink("/system/bin/app_process"):
        sys.exit("this looks like a real Android system")
    shutil.rmtree(SYS, ignore_errors=True)
    for d in (SYS + "/bin", SYS + "/classes", SYS + "/props", "/system/bin", BIN):
        os.makedirs(d, exist_ok=True)
    flags = ["-std=c++20", "-O1", "-Wall", "-Wextra", "-U_FORTIFY_SOURCE", "-pthread"]
    src = MOD + "/native/src"
    subprocess.check_call(["g++", *flags, "-o", CTL, src + "/privctl.cpp"])
    subprocess.check_call(["g++", *flags, "-I", HERE + "/shim", "-o", BIN + "/privwatch", src + "/privwatch.cpp"])
    subprocess.check_call(["gcc", "-shared", "-fPIC", "-o", SYS + "/wl.so", HERE + "/shim/wakelock_preload.c", "-ldl"])
    java = [os.path.join(r, f) for r, _, fs in os.walk(HERE + "/fake") for f in fs if f.endswith(".java")]
    subprocess.check_call(["javac", "-nowarn", "-d", SYS + "/classes", *java, MOD + "/privtool/PrivTool.java"],
                          stderr=subprocess.DEVNULL)
    for name in ("pm", "am", "cmd", "settings"):
        shutil.copy(HERE + "/fake/fakesys.py", f"{SYS}/bin/{name}")
        os.chmod(f"{SYS}/bin/{name}", 0o755)
    for name in ("app_process", "dumpsys", "am"):
        shutil.copy(HERE + "/fake/fakesys.py", f"{SYS}/bin/{name}")
        os.chmod(f"{SYS}/bin/{name}", 0o755)
        if os.path.lexists("/system/bin/" + name):
            os.remove("/system/bin/" + name)
        os.symlink(f"{SYS}/bin/{name}", "/system/bin/" + name)


class Base(unittest.TestCase):
    watch = None

    def setUp(self):
        # Also daemons that `init` started in an earlier test: they would react to this screen, too.
        subprocess.run(["pkill", "-9", "-x", "privwatch"])
        shutil.rmtree("/data/adb/privspace", ignore_errors=True)
        for f in (MARK, "/dev/privwatch.pid", "/dev/privctl.lock", "/dev/.privtool.dex",
                  SYS + "/wake_lock", SYS + "/wake_unlock", "/data/adb/modules/privspace/disable"):
            if os.path.exists(f):
                os.remove(f)
        with open(BIN + "/privtool.dex", "w") as f:
            f.write("dex-1")
        self.state({"user.0.flags": 0x4c13, "user.0.name": "机主", "user.0.started": 1,
                    "user.999.flags": 0x801010, "user.999.name": "XSpace", "user.999.started": 1,
                    "user.999.ce": 1, "user.999.unlocked": 1, "credential_cached": 1}, fresh=True)
        with open(SYS + "/log", "w"):
            pass
        for f in ("log", "state"):
            os.chmod(f"{SYS}/{f}", 0o666)
        self.screen(2)

    def tearDown(self):
        if self.watch:
            self.watch.kill()
            self.watch.wait()
        # privwatch starts privctl detached; let it finish before the next test resets the phone
        end = time.time() + 30
        while time.time() < end and subprocess.run(["pgrep", "-x", "privctl"], stdout=subprocess.DEVNULL).returncode == 0:
            time.sleep(0.1)

    # --- the simulated phone
    def state(self, values=None, fresh=False):
        d = {}
        if not fresh:
            with open(SYS + "/state", encoding="utf-8") as f:
                d = dict(l.rstrip("\n").split("=", 1) for l in f if "=" in l)
        if values:
            d.update({k: str(v) for k, v in values.items()})
            with open(SYS + "/state", "w", encoding="utf-8") as f:
                f.writelines(f"{k}={v}\n" for k, v in d.items())
        return d

    def slot(self, uid=10, opened=False, **extra):
        """A phone on which the slot already exists."""
        flags = MANAGED if opened else MANAGED | QUIET
        up = int(opened)
        self.state({f"user.{uid}.flags": flags, f"user.{uid}.name": "syscal_slot",
                    f"user.{uid}.started": up, f"user.{uid}.unlocked": up, f"user.{uid}.ce": up, **extra})
        os.makedirs("/data/adb/privspace", exist_ok=True)
        with open(CONF, "w") as f:
            f.write(f"hidden_uid={uid}\n")
        if opened:
            with open(MARK, "w") as f:
                f.write("1")

    def u(self, key, uid=10):
        return int(self.state().get(f"user.{uid}.{key}", 0))

    def screen(self, value):
        tmp = SYS + "/props/tmp"
        with open(tmp, "w") as f:
            f.write(str(value))
        os.rename(tmp, SYS + "/props/debug.tracing.screen_state")
        self.state({"wakefulness": "Awake" if value == 2 else "Asleep"})

    def log(self, needle=""):
        with open(SYS + "/log", encoding="utf-8") as f:
            return [l.split(" ", 1)[1].strip() for l in f if needle in l]

    def ctl(self, *args):
        r = subprocess.run([CTL, *args], env=ENV, stdout=subprocess.PIPE, timeout=90, text=True)
        return json.loads(r.stdout), r.returncode

    def start_watch(self):
        self.watch = subprocess.Popen([BIN + "/privwatch"], env={**ENV, "LD_PRELOAD": SYS + "/wl.so"})
        self.until(lambda: os.path.exists("/dev/privwatch.pid"), 2)
        time.sleep(0.2)

    def until(self, cond, sec):
        end = time.time() + sec
        while time.time() < end:
            if cond():
                return time.time()
            time.sleep(0.05)
        self.fail(f"not within {sec} s; log: {self.log()}")

    def conf(self):
        with open(CONF) as f:
            return dict(l.strip().split("=", 1) for l in f)


class CreateSlot(Base):
    def test_creates_and_remembers_the_assigned_id(self):
        r, rc = self.ctl("create-slot")
        self.assertEqual((r["ok"], r["hidden_uid"], r["existed"], r["restricted"], rc), (True, 10, False, True, 0))
        self.assertEqual(self.conf()["hidden_uid"], "10")
        self.assertEqual(self.u("no_sharing_into_profile"), 1)
        self.assertTrue(os.path.exists(MARK))
        self.assertTrue(self.log("start-foreground-service"))
        self.assertTrue(self.log("--user 10 put secure user_setup_complete 1"))

    def test_is_repeatable(self):
        self.ctl("create-slot")
        r, _ = self.ctl("create-slot")
        self.assertTrue(r["ok"] and r["existed"])
        self.assertEqual(len(self.log("create-user")), 1)

    def test_lost_answer_is_recovered(self):
        self.state({"create_answer_lost": 1})
        r, _ = self.ctl("create-slot")
        self.assertEqual((r["ok"], r["hidden_uid"]), (True, 10))

    def test_failure_is_reported_with_the_reason(self):
        self.state({"create_fails": 1})
        r, _ = self.ctl("create-slot")
        self.assertEqual(r["error"], "create_failed")
        self.assertIn("couldn't create", r["out"])

    def test_foreign_work_profile_is_not_taken_over(self):
        self.state({"user.10.flags": MANAGED, "user.10.name": "Island", "user.10.started": 1})
        r, _ = self.ctl("create-slot")
        self.assertEqual((r["error"], r["uid"]), ("managed_profile_exists", 10))
        self.assertEqual(self.u("started"), 1)

    def test_unknown_user_list_does_not_create(self):
        self.state({"pm_fails": 9})
        r, _ = self.ctl("create-slot")
        self.assertEqual(r["error"], "system_not_ready")
        self.assertFalse(self.log("create-user"))

    def test_remove(self):
        self.slot(opened=True)
        r, _ = self.ctl("remove-slot", "999")
        self.assertEqual(r["error"], "user_not_found")
        r, _ = self.ctl("remove-slot", "10")
        self.assertTrue(r["ok"])
        self.assertFalse(os.path.exists(MARK))
        self.assertNotIn("user.10.flags", self.state())


class Session(Base):
    def test_unlock_answers_with_the_full_state(self):
        self.slot()
        r, rc = self.ctl("unlock")
        self.assertEqual((r["ok"], r["ce_unlocked"], r["user_exists"], r["lock_delay_sec"], rc), (True, True, True, 0, 0))
        self.assertIn("nyazygisk_ok", r)
        self.assertEqual(self.state()["user.10.mode"], "visible")
        self.assertTrue(os.path.exists(MARK))
        self.assertEqual(len(self.log("app_process")), 1, self.log())

    def test_unlock_without_quiet_mode_starts_the_profile_visible(self):
        self.slot(**{"user.10.flags": MANAGED})
        self.assertTrue(self.ctl("unlock")[0]["ok"])
        self.assertEqual(self.state()["user.10.mode"], "visible")

    def test_failed_unlock_is_rolled_back(self):
        self.slot(unlock_stuck=1)
        r, rc = self.ctl("unlock")
        self.assertEqual((r["ok"], r["error"], rc), (False, "unlock_failed", 1))
        self.assertEqual((self.u("ce"), self.u("started")), (0, 0))
        self.assertFalse(os.path.exists(MARK))

    def test_failed_rollback_leaves_the_guards_on(self):
        self.slot(unlock_stuck=1, stop_fails=99)
        self.assertFalse(self.ctl("unlock")[0]["ok"])
        self.assertTrue(os.path.exists(MARK))
        self.assertTrue(self.log("start-foreground-service"))

    def test_missing_credential_never_shows_androids_own_prompt(self):
        self.slot(credential_cached=0)
        r, _ = self.ctl("unlock")
        self.assertEqual(r["error"], "need_credential")
        self.assertNotIn("system_prompt_shown", self.state())
        self.assertFalse(self.log("start-user"))
        self.assertEqual(self.u("ce"), 0)

    def test_lock(self):
        self.slot(opened=True)
        r, rc = self.ctl("lock")
        self.assertEqual((r["ok"], r["ce_unlocked"], rc), (True, False, 0))
        self.assertTrue(self.u("flags") & QUIET)
        self.assertFalse(os.path.exists(MARK))
        self.assertEqual(len(self.log("app_process")), 1, self.log())
        self.assertFalse(self.log("list users"))

    def test_lock_works_while_pm_does_not(self):
        self.slot(opened=True, pm_fails=99)
        self.assertTrue(self.ctl("lock")[0]["ok"])
        self.assertEqual(self.u("ce"), 0)

    def test_lock_survives_a_crashed_tool_and_a_silent_pm(self):
        self.slot(opened=True, privtool_hang=1, pm_fails=99)
        self.assertTrue(self.ctl("lock")[0]["ok"])

    def test_failed_lock_keeps_the_session(self):
        self.slot(opened=True, stop_fails=99)
        r, rc = self.ctl("lock")
        self.assertEqual((r["ok"], r["error"], rc), (False, "still_open", 1))
        self.assertTrue(os.path.exists(MARK))

    def test_lock_stays_within_the_callers_timeout(self):
        self.slot(opened=True, privtool_hang=9, stop_fails=99)
        t = time.time()
        r, _ = self.ctl("lock", "--from-vault")
        self.assertLess(time.time() - t, 28)
        self.assertFalse(r["ok"])
        self.assertTrue(os.path.exists(MARK))

    def test_storage_left_open_by_a_soft_reboot(self):
        self.slot(**{"user.10.ce": 1, "user.10.flags": MANAGED})
        r, _ = self.ctl("boot-guard")
        self.assertTrue(r["ok"])
        self.assertEqual((self.u("ce"), self.state()["ce_locked_directly"]), (0, "1"))

    def test_boot_guard(self):
        self.slot(opened=True)
        self.assertEqual(self.ctl("boot-guard")[0]["guarded"], False)  # a real session
        self.assertEqual(self.u("ce"), 1)
        os.remove(MARK)
        self.state({"stop_fails": 9})
        self.assertEqual(self.ctl("boot-guard")[1], 1)  # service.sh tries again
        self.state({"stop_fails": 0})
        self.assertEqual(self.ctl("boot-guard")[1], 0)
        self.assertEqual(self.u("ce"), 0)

    def test_deleted_slot_ends_the_session(self):
        self.slot(uid=11)
        with open(MARK, "w"):
            pass
        s = {k: v for k, v in self.state().items() if not k.startswith("user.11.")}
        self.state(s, fresh=True)
        self.assertEqual(self.ctl("lock")[0]["error"], "user_not_found")
        self.assertFalse(os.path.exists(MARK))
        r, _ = self.ctl("status")
        self.assertEqual((r["ok"], r["user_exists"], r["app_count"]), (True, False, 0))
        self.assertEqual(self.ctl("unlock")[0]["error"], "user_not_found")

    def test_other_users_are_never_touched(self):
        self.slot(uid=999)
        self.state({"user.999.flags": 0x801010, "user.999.name": "XSpace", "user.999.started": 1, "user.999.ce": 1,
                    "user.999.unlocked": 1})
        for cmd in ("lock", "boot-guard", "unlock", "provision", "init"):
            self.ctl(cmd)
        self.assertEqual((self.u("started", 999), self.u("ce", 999), self.u("flags", 999)), (1, 1, 0x801010))
        self.assertNotIn("user.999.no_wallpaper", self.state())
        subprocess.run([CTL, "set-config", "vol_chord=0", "lock_screen_off=0"], env=ENV, stdout=subprocess.DEVNULL)

    def test_unknown_state_is_not_reported_as_locked(self):
        self.slot(opened=True, privtool_hang=1)
        r, _ = self.ctl("status")
        self.assertEqual((r["ok"], r["error"]), (False, "state_unknown"))

    def test_launch(self):
        self.slot(opened=True)
        self.assertTrue(self.ctl("launch", "com.example.chat")[0]["ok"])
        self.assertFalse(self.log("app_process"))
        self.assertTrue(self.log("start -n com.example.chat/.Main --user 10"))


class Config(Base):
    def test_open(self):
        self.slot()
        self.assertEqual(self.ctl("open"), ({"ok": True, "component": "io.syscal.helper/.UnlockActivity"}, 0))
        self.assertTrue(self.log("start -n io.syscal.helper/.UnlockActivity --user 0 -f 0x14000000"))
        self.assertEqual(self.u("ce"), 0) # opening the gate unlocks nothing
        self.state({"start_fails": 1})
        self.assertEqual(self.ctl("open")[1], 1)

    def test_leftovers_of_the_dialer_entry_are_dropped_once(self):
        self.slot()
        with open(CONF, "a") as f:
            f.write("secret_code=7748\nvol_chord=0\nlock_screen_off=0\nlock_delay_sec=7\n")
        self.ctl("init")
        for op in ("SYSTEM_ALERT_WINDOW", "10021"):
            self.assertEqual(len(self.log(f"appops set --user 0 io.syscal.helper {op} default")), 1)
        with open(CONF) as f:
            saved = f.read()
        self.assertNotIn("secret_code", saved)
        for line in ("hidden_uid=10", "vol_chord=0", "lock_screen_off=0", "lock_delay_sec=7"):
            self.assertIn(line, saved.split("\n"))
        self.ctl("init")
        self.assertEqual(len(self.log("appops set --user 0 io.syscal.helper 10021")), 1)
        self.assertFalse(self.log("SYSTEM_ALERT_WINDOW allow"))
        self.assertNotIn("secret_code", self.ctl("status")[0])

    def test_dex_copy_follows_an_update_of_the_same_size(self):
        self.slot(opened=True)
        self.ctl("lock")
        st = os.stat(BIN + "/privtool.dex")
        with open(BIN + "/privtool.dex", "w") as f:
            f.write("dex-2")
        os.utime(BIN + "/privtool.dex", ns=(st.st_atime_ns, st.st_mtime_ns))
        self.ctl("lock")
        with open("/dev/.privtool.dex") as f:
            self.assertEqual(f.read(), "dex-2")

    def test_hidden_uid_must_be_a_managed_profile(self):
        self.slot()
        self.assertEqual(self.ctl("set-config", "hidden_uid=999")[0]["error"], "not_a_slot")
        self.assertEqual(self.conf()["hidden_uid"], "10")

    def test_master_switch_restores_the_filters(self):
        self.slot()
        with open(CONF, "a") as f:
            f.write("cloak=0\ncloak_home=0\ncloak_resolver=0\ncloak_installer=0\ncloak_systemui=0\ncloak_seccenter=0\n"
                    "vol_chord=0\nlock_screen_off=0\n")
        r, _ = self.ctl("set-config", "cloak=1")
        self.assertTrue(r["ok"] and r["cloak_home"] and r["cloak_systemui"])


class Watch(Base):
    """privwatch on its own: SessionGuardService does not exist here, as if the ROM had killed it."""

    def test_locks_after_the_screen_went_dark(self):
        self.slot(opened=True)
        self.start_watch()
        time.sleep(3)
        self.assertEqual(self.u("ce"), 1)
        self.screen(1)
        self.until(lambda: self.u("ce") == 0 and not os.path.exists(MARK), 8)
        self.until(lambda: os.path.exists(SYS + "/wake_unlock"), 1)
        time.sleep(6)
        self.assertEqual(len(self.log("app_process")), 1, self.log())
        self.assertIsNone(self.watch.poll())

    def test_retries_a_failed_lock(self):
        self.slot(opened=True, stop_fails=5)
        self.start_watch()
        self.screen(1)
        self.until(lambda: self.u("ce") == 0 and not os.path.exists(MARK), 30)

    def test_screen_back_on_cancels(self):
        self.slot(opened=True)
        self.start_watch()
        self.screen(3)
        time.sleep(1)
        self.screen(2)
        time.sleep(4)
        self.assertEqual(self.u("ce"), 1)

    def test_proximity_sensor_during_a_call(self):
        self.slot(opened=True)
        self.start_watch()
        self.screen(1)
        self.state({"wakefulness": "Awake"})
        time.sleep(4.5)
        self.assertEqual(self.u("ce"), 1)

    def test_silent_power_service_neither_blocks_nor_cancels(self):
        self.slot(opened=True, dumpsys_hang=1)
        self.start_watch()
        self.screen(1)
        time.sleep(7)
        self.assertEqual(self.u("ce"), 1)
        self.state({"dumpsys_hang": 0})
        self.until(lambda: self.u("ce") == 0, 12)

    def test_disabled_module_locks_first_and_then_quits(self):
        self.slot(opened=True)
        self.start_watch()
        with open("/data/adb/modules/privspace/disable", "w"):
            pass
        self.screen(1)
        self.until(lambda: self.watch.poll() is not None, 10)
        self.assertEqual(self.u("ce"), 0)

    def test_idle_costs_nothing(self):
        self.slot()
        self.start_watch()

        def ticks():
            with open(f"/proc/{self.watch.pid}/stat") as f:
                return sum(map(int, f.read().rsplit(")", 1)[1].split()[11:13]))

        before = ticks()
        for s in (1, 2, 1, 2):
            self.screen(s)
            time.sleep(0.5)
        self.assertLessEqual(ticks() - before, 1)
        self.assertFalse(self.log())
        self.watch.send_signal(signal.SIGTERM)
        self.assertEqual(self.watch.wait(2), 0)


if __name__ == "__main__":
    build()
    unittest.main(verbosity=2)
