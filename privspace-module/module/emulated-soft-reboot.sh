#!/system/bin/sh
# KernelSU 软重启停止系统之前执行（最多等待 5 秒）。框架重启后，未运行用户的存储无法再按正常流程
# 锁闭，所以趁系统还在先锁好；守护进程也不会随软重启退出，要自己停。
MODDIR=${0%/*}
[ -e /dev/.priv_active ] && "$MODDIR/bin/privctl" lock >/dev/null 2>&1
pid=$(cat /dev/privwatch.pid 2>/dev/null)
case "$(readlink "/proc/${pid:-0}/exe" 2>/dev/null)" in
  */privwatch*) kill "$pid" 2>/dev/null ;;
esac
