#!/system/bin/sh
MODDIR=${0%/*}
CTL="$MODDIR/bin/privctl"
[ -x "$CTL" ] || exit 0

# 上次关机时会话没关的话，槽位会随主空间一起启动。尽量赶在解锁手机之前把它锁回去；
# 已有会话时 boot-guard 自己会跳过。
guarded=false
i=0
while [ $i -lt 60 ]; do
  case "$(pm list users 2>/dev/null)" in
    *"UserInfo{0:"*)
      "$CTL" boot-guard >/dev/null 2>&1 && guarded=true
      break
      ;;
  esac
  i=$((i + 1))
  sleep 1
done

while [ "$(getprop sys.boot_completed)" != "1" ]; do
  sleep 2
done

# 启动早期系统服务可能还没就绪，那次没锁成就在开机完成后补上。
i=0
while [ "$guarded" = false ] && [ $i -lt 5 ]; do
  "$CTL" boot-guard >/dev/null 2>&1 && guarded=true && break
  i=$((i + 1))
  sleep 5
done

"$CTL" init >/dev/null 2>&1
