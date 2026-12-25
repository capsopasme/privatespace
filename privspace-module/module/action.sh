#!/system/bin/sh
MODDIR=${0%/*}
if [ ! -x "$MODDIR/bin/privctl" ]; then
  echo "! 未找到 privctl"
  exit 1
fi

st=$("$MODDIR/bin/privctl" status)
echo "- 当前状态: $st"
case "$st" in
  *'"ce_unlocked":true'*)
    echo "- 检测到容器处于活动态，正在挂起并清理最近任务..."
    "$MODDIR/bin/privctl" lock
    ;;
  *)
    echo "- 正在打开 SysCal 参数验证界面..."
    "$MODDIR/bin/privctl" open
    ;;
esac
