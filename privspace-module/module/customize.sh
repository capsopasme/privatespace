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
for shf in "$MODPATH"/*.sh; do
  [ -f "$shf" ] && set_perm "$shf" 0 0 0755
done

# NyaZygisk 在 zygote 启动时把各模块的 .so 读进内存，之后换文件不起作用。
# 所以只有过滤库没变、且旧版本正在运行时，更新才可以立即生效；其余情况必须重启。
LIVE=/data/adb/modules/privspace
SO=zygisk/arm64-v8a.so
if [ -f "$LIVE/$SO" ] && [ ! -e "$LIVE/disable" ] && [ ! -e "$LIVE/remove" ] &&
   [ "$(sha256sum < "$LIVE/$SO")" = "$(sha256sum < "$MODPATH/$SO")" ]; then
  if [ "$KSU_HAS_HOT_INSTALL" = "true" ]; then
    export MODULE_HOT_INSTALL_REQUEST=true
    export MODULE_HOT_RUN_SCRIPT=hot_install.sh
  elif "$MODPATH/bin/privctl" init >/dev/null 2>&1; then
    ui_print "- 过滤库未变化，新版守护进程已生效"
    ui_print "- 可以稍后再重启"
  else
    ui_print "- 重启手机后生效"
  fi
else
  ui_print "- 重启手机后生效（不要用软重启）"
fi

ui_print "- 组件部署完成"
