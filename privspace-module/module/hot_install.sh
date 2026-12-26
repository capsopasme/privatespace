#!/system/bin/sh
# 由支持热安装的 KernelSU 在换上新版本后执行。init 会把仍在运行的旧版 privwatch 换掉。
MODDIR=${0%/*}
if "$MODDIR/bin/privctl" init >/dev/null 2>&1; then
  echo "- 新版守护进程已生效"
else
  echo "! 守护进程启动失败，请重启手机"
fi
