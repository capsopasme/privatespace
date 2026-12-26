"""Packs module/ into dist/PrivSpace-<version>.zip with Unix modes and LF scripts.

usage: package_module.py <module dir> <dist dir>
"""
import os
import sys
import zipfile

EXECUTABLES = {"update-binary", "privctl", "privwatch"}
LF_ONLY = {"module.prop", "update-binary", "updater-script"}
REQUIRED = {
    "module.prop", "service.sh", "customize.sh", "bin/privctl", "bin/privwatch",
    "bin/privtool.dex", "zygisk/arm64-v8a.so", "webroot/index.html",
    "META-INF/com/google/android/update-binary",
}

mod_dir, dist_dir = sys.argv[1], sys.argv[2]
with open(os.path.join(mod_dir, "module.prop"), encoding="utf-8") as f:
    prop = dict(line.strip().split("=", 1) for line in f if "=" in line)
os.makedirs(dist_dir, exist_ok=True)
out = os.path.join(dist_dir, f"PrivSpace-{prop['version']}.zip")
if os.path.exists(out):
    os.remove(out)

names = set()
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for root, dirs, files in os.walk(mod_dir):
        dirs.sort()
        for name in sorted(files):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, mod_dir).replace(os.sep, "/")
            with open(full, "rb") as f:
                data = f.read()
            if name.endswith(".sh") or name in LF_ONLY:
                data = data.replace(b"\r\n", b"\n")
            mode = 0o755 if name.endswith(".sh") or name in EXECUTABLES else 0o644
            info = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))  # reproducible
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o100000 | mode) << 16
            zf.writestr(info, data)
            names.add(rel)

missing = sorted(REQUIRED - names)
if missing:
    os.remove(out)
    sys.exit("missing from the package: " + ", ".join(missing))
print("PACKAGED:", out, os.path.getsize(out))
