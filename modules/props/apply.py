#!/usr/bin/env python3
"""
ColorOS-XZ2C Props Module (order=40)
Injects neva_info.json metadata, config.json build_prop_tweaks, ADB debug flags,
and 64-bit Zygote props (when donor is 64-bit-only) into system-side build.prop files.
"""

import json
import re
import time
from pathlib import Path
from engine.fs_utils import patch_file_content


def _upsert_props(pf: Path, pairs):
    with open(pf, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()

    to_append = []
    for key, val in pairs:
        pattern = rf"^{re.escape(key)}=.*$"
        if re.search(pattern, content, flags=re.MULTILINE):
            content = re.sub(pattern, f"{key}={val}", content, flags=re.MULTILINE)
        else:
            to_append.append(f"{key}={val}")

    if to_append:
        if content and not content.endswith("\n"):
            content += "\n"
        content += "\n# ColorOS-XZ2C Properties\n" + "\n".join(to_append) + "\n"

    with open(pf, "w", encoding="utf-8") as f:
        f.write(content)


def apply(context):
    fs_dir = Path(context["fs_dir"])
    base_dir = Path(context["base_dir"])
    config = context.get("config", {})
    logger = context["logger"]

    logger.info("Applying ColorOS-XZ2C build properties & ADB debug tweaks...")

    info_path = base_dir / "neva_info.json"
    info = json.loads(info_path.read_text(encoding="utf-8")) if info_path.exists() else {}

    rom_version = info.get("rom_version", "17.0.1")
    build_date = info.get("build_date") or time.strftime("%Y%m%d")
    build_type = info.get("build_type", "Alpha")
    maintainer = info.get("maintainer", "tozn")
    device_codename = info.get("device_codename", "xz2c")
    device_name = info.get("device_name", "Sony Xperia XZ2 Compact")
    timestamp = str(int(time.time()))

    neva_props = [
        ("ro.neva.version", rom_version),
        ("ro.neva.build_date", build_date),
        ("ro.neva.device", device_codename),
        ("ro.neva.device_name", device_name),
        ("ro.neva.maintainer", maintainer),
        ("ro.neva.build_type", build_type),
        ("ro.neva.timestamp", timestamp),
    ]

    tweak_pairs = []
    for line in config.get("build_prop_tweaks", []):
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        tweak_pairs.append((k.strip(), v.strip()))

    # Detect if system is 64-bit-only (32-bit /system/lib/ is preserved for vendor HALs,
    # while apps remain 64-bit-only when app_process32 is absent)
    sys_inner = fs_dir / "system" / "system" / "system"
    if not sys_inner.exists():
        sys_inner = fs_dir / "system" / "system"
    if not (sys_inner / "bin" / "app_process32").exists():
        tweak_pairs.extend([
            ("ro.zygote", "zygote64"),
            ("ro.mediaserver.64b.enable", "true"),
            ("dalvik.vm.dex2oat64.enabled", "true"),
            ("ro.product.cpu.abilist", "arm64-v8a"),
            ("ro.product.cpu.abilist64", "arm64-v8a"),
            ("ro.product.cpu.abilist32", ""),
        ])

    in_place_rules = [
        (r"^persist\.sys\.usb\.config=.*$", "persist.sys.usb.config=adb,mtp"),
        (r"^ro\.adb\.secure=.*$", "ro.adb.secure=0"),
        (r"^ro\.secure=.*$", "ro.secure=0"),
        (r"^ro\.debuggable=.*$", "ro.debuggable=1"),
        (r"^traced\.relay_producer_port=.*\n?", ""),
    ]

    prop_files = sorted(set(
        list(fs_dir.glob("**/build.prop"))
        + list(fs_dir.glob("**/default.prop"))
        + list(fs_dir.glob("**/prop.default"))
    ))
    for pf in prop_files:
        if not pf.is_file() or any(p in pf.parts for p in ("vendor", "odm")):
            continue
        for pat, rep in in_place_rules:
            patch_file_content(pf, pat, rep)
        _upsert_props(pf, neva_props + tweak_pairs)
        logger.info(f"  [-] Patched {pf.relative_to(fs_dir)}")

    plat_prop_ctx = sys_inner / "etc" / "selinux" / "plat_property_contexts"
    if plat_prop_ctx.exists():
        txt = plat_prop_ctx.read_text(encoding="utf-8", errors="ignore")
        if "ro.neva." not in txt:
            with open(plat_prop_ctx, "a", encoding="utf-8") as f:
                f.write("\n# ColorOS-XZ2C properties\nro.neva.                 u:object_r:build_prop:s0 exact string\n")

    logger.success("Build properties patched.")
    return True
