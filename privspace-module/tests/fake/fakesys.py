#!/usr/bin/env python3
"""Stands in for pm, am, cmd, settings, dumpsys and app_process. Shares its state with FakeSystem.java."""
import fcntl
import os
import sys
import time

ROOT = os.environ["FAKESYS"]


class State:
    def __enter__(self):
        self.f = open(ROOT + "/state", "r+", encoding="utf-8")
        fcntl.lockf(self.f, fcntl.LOCK_EX)
        self.d = dict(l.rstrip("\n").split("=", 1) for l in self.f if "=" in l)
        return self

    def __exit__(self, *_):
        self.f.seek(0)
        self.f.truncate()
        self.f.writelines(f"{k}={v}\n" for k, v in self.d.items())
        self.f.close()

    def num(self, k, default=0):
        return int(self.d.get(k, default))

    def users(self):
        return sorted(int(k.split(".")[1]) for k in self.d if k.startswith("user.") and k.endswith(".flags"))


def main():
    name, args = os.path.basename(sys.argv[0]), sys.argv[1:]
    with open(ROOT + "/log", "a", encoding="utf-8") as f:
        f.write(f"{time.monotonic():.3f} {name} {' '.join(args)}\n")

    if name == "app_process":
        with State() as s:
            hang = s.num("privtool_hang")
            if hang:
                s.d["privtool_hang"] = str(hang - 1)
        if hang:
            time.sleep(100)
        env = {k: v for k, v in os.environ.items() if k not in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS")}
        os.execvpe("java", ["java", "-XX:TieredStopAtLevel=1", "-XX:+UseSerialGC", "-cp",
                            ROOT + "/classes"] + args[1:], env)

    with State() as s:
        if name == "dumpsys":
            if s.num("dumpsys_hang"):
                hang = True
            else:
                hang = False
                print("POWER MANAGER (dumpsys power)\n  mWakefulness=%s\n" % s.d.get("wakefulness", "Awake"))
        else:
            hang = False
    if name == "dumpsys":
        if hang:
            time.sleep(100)
        return 0

    cmd = args[0] if args else ""
    if name == "pm" and args[:2] == ["list", "users"]:
        with State() as s:
            if s.num("pm_fails"):
                s.d["pm_fails"] = str(s.num("pm_fails") - 1)
                print("cmd: Can't find service: package", file=sys.stderr)
                return 20
            print("Users:")
            for u in s.users():
                run = " running" if s.num(f"user.{u}.started") else ""
                print("\tUserInfo{%d:%s:%x}%s" % (u, s.d[f"user.{u}.name"], s.num(f"user.{u}.flags"), run))
        return 0
    if name == "pm" and args[:2] == ["list", "packages"]:
        print("package:/data/app/~~a==/com.example.chat-b==/base.apk=com.example.chat")
        return 0
    if name == "pm" and cmd == "create-user":
        with State() as s:
            if s.num("create_fails"):
                print("Error: couldn't create User.", file=sys.stderr)
                return 1
            new = next(i for i in range(10, 99) if i not in s.users())
            s.d.update({f"user.{new}.flags": str(0x1030), f"user.{new}.name": args[-1]})
            quiet_answer = s.num("create_answer_lost")
        if quiet_answer:
            return 1
        print(f"Success: created user id {new}")
        return 0
    if name == "pm" and cmd == "remove-user":
        with State() as s:
            for k in [k for k in s.d if k.startswith(f"user.{args[-1]}.")]:
                del s.d[k]
        print("Success: removed user")
        return 0
    if name == "am" and cmd == "start-user":
        with State() as s:
            u = args[-1]
            if s.num(f"user.{u}.started") == 0:
                s.d[f"user.{u}.mode"] = "visible"
            s.d.update({f"user.{u}.started": "1", f"user.{u}.ce": "1"})
            if not s.num("unlock_stuck"):
                s.d[f"user.{u}.unlocked"] = "1"
        print("Success: user started")
        return 0
    if name == "am" and cmd == "stop-user":
        with State() as s:
            u = args[-1]
            if s.num(f"user.{u}.started"):
                if s.num("stop_fails"):
                    s.d["stop_fails"] = str(s.num("stop_fails") - 1)
                else:
                    s.d.update({f"user.{u}.started": "0", f"user.{u}.ce": "0", f"user.{u}.unlocked": "0"})
        return 0
    if name == "am" and cmd == "get-started-user-state":
        with State() as s:
            u = args[-1]
            print("RUNNING_UNLOCKED" if s.num(f"user.{u}.unlocked") else "User is not started: " + u)
        return 0
    if name == "cmd" and args[:2] == ["package", "resolve-activity"]:
        print(args[-1] + "/.Main")
        return 0
    if name == "am" and cmd == "start":
        with State() as s:
            if s.num("start_fails"):
                print("Error: Activity class does not exist.", file=sys.stderr)
                return 0
        print("Starting: Intent { }")
    return 0


sys.exit(main())
