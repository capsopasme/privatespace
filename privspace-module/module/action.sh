#!/system/bin/sh
MODDIR=${0%/*}
if [ ! -x "$MODDIR/bin/privctl" ]; then
  echo "! 未找到 privctl"
  exit 1
fi

st=$("$MODDIR/bin/privctl" status)
case "$st" in
  *'"ok":false'*)
    echo "! 无法读取状态: $st"
    exit 1
    ;;
  *'"user_exists":false'*)
    echo "- 还没有创建槽位，请打开模块的 WebUI，点「创建槽位」"
    ;;
  *'"ce_unlocked":true'*)
    echo "- 容器处于活动态，正在挂起并清理最近任务..."
    case "$("$MODDIR/bin/privctl" lock)" in
      *'"ok":true'*) echo "- 已挂起" ;;
      *) echo "! 挂起失败，请重试"; exit 1 ;;
    esac
    ;;
  *)
    echo "- 正在打开 SysCal 参数验证界面..."
    "$MODDIR/bin/privctl" open
    ;;
esac
