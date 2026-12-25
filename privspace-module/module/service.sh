#!/system/bin/sh
MODDIR=${0%/*}

# Early guard before keyguard unlock: re-lock slot if dirty reboot left it awake
i=0
while [ $i -lt 30 ]; do
  if pm list users >/dev/null 2>&1; then
    break
  fi
  i=$((i + 1))
  sleep 1
done
if [ -x "$MODDIR/bin/privctl" ] && [ ! -e /dev/.priv_active ]; then
  "$MODDIR/bin/privctl" boot-guard >/dev/null 2>&1
fi

while [ "$(getprop sys.boot_completed)" != "1" ]; do
  sleep 2
done

if [ -x "$MODDIR/bin/privctl" ]; then
  "$MODDIR/bin/privctl" init >/dev/null 2>&1
fi
