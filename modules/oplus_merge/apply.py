#!/usr/bin/env python3
"""
OPLUS Partition Merge & A/B Cleanup Module (order=10)
Merges ColorOS system_ext, product, and my_* partitions into a single SAR system tree
for XZ2C's 6144 MiB system partition, merges my_* build.props, and strips A/B OTA files.
"""

import os
import re
import shutil
from pathlib import Path
from engine.fs_utils import copy_tree_merge


def _resolve_part_root(fs_dir: Path, part: str) -> Path:
    base = fs_dir / part
    nested = base / part
    if nested.exists() and nested.is_dir():
        return nested
    return base


def _drop_prop_keys(prop_file: Path, keys):
    if not prop_file.exists():
        return
    with open(prop_file, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()
    out = []
    for line in lines:
        s = line.strip()
        if any(s.startswith(f"{k}=") or s.startswith(k) and "=" in s and s.split("=", 1)[0] == k for k in keys):
            continue
        out.append(line)
    with open(prop_file, "w", encoding="utf-8") as f:
        f.writelines(out)


def _merge_tree_fast(src: Path, dst: Path):
    """Move or merge src directory into dst cleanly."""
    if not src.exists():
        return
    if not dst.exists():
        shutil.move(str(src), str(dst))
    else:
        copy_tree_merge(src, dst, overwrite=True)
        shutil.rmtree(src, ignore_errors=True)


def apply(context):
    fs_dir = Path(context["fs_dir"])
    logger = context["logger"]

    sar_root = _resolve_part_root(fs_dir, "system")
    sys_inner = sar_root / "system"
    if not sys_inner.exists():
        logger.error(f"Expected SAR system directory at {sys_inner}")
        return False

    logger.info("Merging ColorOS partitions into SAR system root...")

    # 1. Merge system_ext and product into /system/system_ext and /system/product with root symlinks
    for part in ("system_ext", "product"):
        part_root = _resolve_part_root(fs_dir, part)
        if not part_root.exists() or not any(part_root.iterdir()):
            continue

        target_dir = sys_inner / part
        if target_dir.is_symlink():
            target_dir.unlink()
        elif target_dir.exists():
            shutil.rmtree(target_dir, ignore_errors=True)

        _merge_tree_fast(part_root, target_dir)

        root_link = sar_root / part
        if root_link.is_symlink() or root_link.exists():
            if root_link.is_dir() and not root_link.is_symlink():
                shutil.rmtree(root_link, ignore_errors=True)
            else:
                root_link.unlink(missing_ok=True)
        os.symlink(f"/system/{part}", root_link)
        logger.info(f"  [+] Merged {part} -> /system/{part} (symlink /{part} -> /system/{part})")

    # 2. Merge my_* partitions into top-level /my_* inside SAR root
    my_parts = sorted(p.name for p in fs_dir.iterdir() if p.is_dir() and p.name.startswith("my_"))
    sys_build_prop = sys_inner / "build.prop"

    drop_keys = {
        "ro.product.odm.model",
        "ro.product.first_api_level",
        "ro.product.model",
        "ro.product.name",
        "ro.product.vendor.name",
        "ro.product.device",
        "ro.product.vendor.model",
        "ro.product.odm.name",
        "ro.product.bootimage.model",
        "ro.product.bootimage.name",
        "ro.vendor.oplus.market.name",
        "ro.vendor.oplus.market.enname",
        "ro.product.marketname",
        "ro.oplus.display.screenSizeInches.primary",
        "ro.zygote",
        "ro.build.ab_update",
        "ro.frp.pst",
        "ro.sf.lcd_density",
        "ro.oplus.density.fhd_default",
        "ro.oplus.density.qhd_default",
        "ro.density.screenzoom.fdh",
        "ro.density.screenzoom.qdh",
        "ro.oplus.resolution.low",
        "ro.oplus.resolution.high",
        "ro.oplus.display.screenhole.positon",
        "ro.oplus.display.screen.heteromorphism",
        "ro.display.underscreen.lightsensor.support",
        "ro.display.underscreen.lightsensor.screenshot.period",
        "ro.lcd.display.screen.underlightsensor.region",
        "ro.oplus.lcd.display.screen.underlightsensor.region",
        "persist.oplus.display.vrr",
        "persist.oplus.display.vrr.adfr",
        "persist.oplus.display.vrr.adfr.scale",
        "persist.oplus.display.vrr.pdfr",
        "persist.oplus.display.vrr.high.load.refresh.rate",
        "persist.oplus.display.ogfr.exclusive",
        "ro.oplus.display.density.screenzoom.fdh",
        "ro.oplus.display.density.screenzoom.qdh",
        "ro.oplus.display.wm_size_resolution_switch.support",
        "persist.oplus.software.alertslider.location",
        "ro.oplus.audio.alertslider.position",
        "traced.relay_producer_port",
        "ro.oplus.key.actionbutton",
        "ro.vendor.oplus.radio.satellite_tt_support",
        "ro.oplus.radio.satellite_camera_support",
        "ro.oplus.radio.satellite_audio_route",
        "persist.bluetooth.satellite_coex.support",
        "ro.oplus.radio.dual_nr_toggle_enabled",
        "ro.oplus.radio.sub_slot_support_sa",
        "ro.oplus.radio.dual_nr_enabled",
        "ro.oplus.haptic.lra_value_set",
        "ro.oplus.haptic.lra_level_high",
        "ro.oplus.haptic.lra_level_low",
        "ro.oplus.haptic.lra_level_middle",
        "ro.oplus.haptic.lra_level_middle1",
        "ro.oplus.haptic.lra_level_middle2",
        "ro.oplus.haptic.lra_range_gap1",
        "ro.oplus.haptic.lra_range_gap2",
        "ro.oplus.haptic.lra_range_gap3",
        "ro.oplus.haptic.lra_range_gap4",
        "ro.oplus.haptic.lra_range_max",
        "ro.oplus.haptic.lra_range_min",
        "ro.oplus.audio.dolby_multi_config",
        "ro.oplus.audio.effect.type",
        "ro.oplus.audio.hdr_switch",
        "ro.vendor.dolby.brand",
        "ro.vendor.dolby.dax.version",
        "ro.vendor.dolby.device",
        "ro.vendor.dolby.manufacturer",
        "ro.vendor.dolby.model",
        "persist.sys.feature.dolby_vision",
        "persist.sys.feature.dolby_vision_app",
        "persist.sys.feature.hdr_vision_app",
        "persist.sys.feature.localhdr_version",
        "persist.sys.feature.uhdr.support",
        "ro.oplus.wcg1.customized_hdr",
        "ro.audio.spatializer_headtracking_support_hogp",
        "ro.build.version.oplusrom.display",
    }

    for part in my_parts:
        part_root = _resolve_part_root(fs_dir, part)
        if not part_root.exists() or not any(part_root.iterdir()):
            continue

        # Merge my_* build.prop into /system/build.prop
        for prop_rel in ("build.prop", "etc/build.prop"):
            pf = part_root / prop_rel
            if pf.is_file():
                _drop_prop_keys(pf, drop_keys)
                content = pf.read_text(encoding="utf-8", errors="ignore").strip()
                if content and sys_build_prop.exists():
                    with open(sys_build_prop, "a", encoding="utf-8") as out_f:
                        out_f.write(f"\n# Merged from {part}/{prop_rel}\n{content}\n")
                logger.info(f"  [+] Merged {part}/{prop_rel} into system/build.prop")
                break

        dst_my = sar_root / part
        if dst_my.is_symlink():
            dst_my.unlink()
        elif dst_my.exists():
            shutil.rmtree(dst_my, ignore_errors=True)
        _merge_tree_fast(part_root, dst_my)
        logger.info(f"  [+] Merged {part} -> /{part}")

    # 3. Clean A/B OTA & recovery-from-boot artifacts
    ab_targets = [
        "etc/init/bufferhubd.rc",
        "etc/init/cppreopts.rc",
        "etc/init/otapreopt.rc",
        "etc/init/performanced.rc",
        "etc/init/recovery-persist.rc",
        "etc/init/recovery-refresh.rc",
        "etc/init/update_verifier.rc",
        "etc/init/virtual_touchpad.rc",
        "etc/init/update_engine.rc",
        "bin/update_verifier",
        "bin/update_engine",
        "bin/install-recovery.sh",
    ]
    removed = 0
    for rel in ab_targets:
        p = sys_inner / rel
        if p.exists() or p.is_symlink():
            p.unlink(missing_ok=True)
            removed += 1

    for pat in ("verity_key", "init.recovery*", "recovery-from-boot.*"):
        for root_base in (sar_root, sys_inner):
            for match in root_base.glob(pat):
                if match.is_dir() and not match.is_symlink():
                    shutil.rmtree(match, ignore_errors=True)
                else:
                    match.unlink(missing_ok=True)
                removed += 1

    logger.success(f"OPLUS merge complete; removed {removed} A/B & verity artifacts.")
    return True
