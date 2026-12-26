#!/system/bin/sh
pid=$(cat /dev/privwatch.pid 2>/dev/null)
case "$(readlink "/proc/${pid:-0}/exe" 2>/dev/null)" in
  */privwatch*) kill -9 "$pid" 2>/dev/null ;;
esac
rm -f /dev/.priv_active /dev/privwatch.pid /dev/.privtool.dex /dev/privctl.lock
rm -rf /data/adb/privspace
