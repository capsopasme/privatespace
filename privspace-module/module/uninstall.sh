#!/system/bin/sh
if [ -f /dev/privwatch.pid ]; then
  kill "$(cat /dev/privwatch.pid 2>/dev/null)" 2>/dev/null || true
  rm -f /dev/privwatch.pid
fi
rm -rf /data/adb/privspace
