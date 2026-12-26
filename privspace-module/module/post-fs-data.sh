#!/system/bin/sh
MODDIR=${0%/*}
mkdir -p /data/adb/privspace
chmod 0700 /data/adb/privspace

# 冷启动时下面都是空操作。KernelSU 的软重启不清空 /dev、也不结束守护进程，但会重新执行本脚本；
# 此刻用户空间尚未启动，不可能存在有效会话，残留的标记会让 boot-guard 误判而跳过锁闭。
pid=$(cat /dev/privwatch.pid 2>/dev/null)
case "$(readlink "/proc/${pid:-0}/exe" 2>/dev/null)" in
  */privwatch*) kill -9 "$pid" 2>/dev/null ;;
esac
rm -f /dev/.priv_active /dev/privwatch.pid /dev/.privtool.dex
