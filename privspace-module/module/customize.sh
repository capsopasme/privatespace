#!/system/bin/sh
SKIPUNZIP=0

ui_print "- SysCal 容器引擎安装检查"
if [ "$ARCH" != "arm64" ]; then
  abort "! 当前模块面向 arm64 设备 (fuxi)，检测到架构: $ARCH"
fi

if [ "$KSU" != "true" ]; then
  ui_print "! 未检测到 KernelSU 环境变量，请确认在 KernelSU Next 下安装"
fi

mkdir -p /data/adb/privspace
chmod 0700 /data/adb/privspace

set_perm_recursive "$MODPATH" 0 0 0755 0644
if [ -d "$MODPATH/bin" ]; then
  set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
  [ -f "$MODPATH/bin/privtool.dex" ] && set_perm "$MODPATH/bin/privtool.dex" 0 0 0644
fi
if [ -d "$MODPATH/zygisk" ]; then
  set_perm_recursive "$MODPATH/zygisk" 0 0 0755 0644
fi
for shf in "$MODPATH/post-fs-data.sh" "$MODPATH/service.sh" "$MODPATH/action.sh" "$MODPATH/uninstall.sh"; do
  [ -f "$shf" ] && set_perm "$shf" 0 0 0755
done

ui_print "- 组件部署完成"
