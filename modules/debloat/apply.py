#!/usr/bin/env python3
"""
ColorOS Debloat & ART Cache Cleanup Module (order=20)
Trims heavy preinstalled apps in my_stock, my_product, my_heytap, my_bigball,
system_ext, and system, and purges stale dexpreopt/oat/vdex caches so the
merged image fits within XZ2C's 8192 MiB system partition.
"""

import glob
import os
import shutil
import zipfile
from pathlib import Path


def _dir_size_mb(path: Path) -> float:
    total = 0
    for root, _, files in os.walk(path, followlinks=False):
        for fn in files:
            fp = Path(root) / fn
            if not fp.is_symlink():
                try:
                    total += fp.stat().st_size
                except OSError:
                    pass
    return total / (1024 * 1024)


def _resolve_sar_root(fs_dir: Path) -> Path:
    base = fs_dir / "system"
    nested = base / "system"
    if nested.exists() and (nested / "system").is_dir():
        return nested
    return base


def apply(context):
    fs_dir = Path(context["fs_dir"])
    config = context.get("config", {})
    logger = context["logger"]

    sar_root = _resolve_sar_root(fs_dir)
    sys_inner = sar_root / "system"

    before_mb = _dir_size_mb(sar_root)
    logger.info(f"Starting ColorOS debloat (current SAR tree: {before_mb:.1f} MB)...")

    part_roots = {
        "system": sys_inner,
        "system_ext": sys_inner / "system_ext",
        "product": sys_inner / "product",
    }
    for d in sar_root.iterdir():
        if d.is_dir() and d.name.startswith("my_"):
            part_roots[d.name] = d

    restored = 0
    for cat, app_names in config.get("restore_del_apps", {}).items():
        base_dir = part_roots.get(cat)
        if not base_dir or not base_dir.exists():
            continue
        app_dir = base_dir / "app"
        app_dir.mkdir(parents=True, exist_ok=True)
        for app_name in app_names:
            for del_sub in ("del-app", "del-app-pre"):
                src_app = base_dir / del_sub / app_name
                if src_app.exists():
                    dst_app = app_dir / app_name
                    if dst_app.exists():
                        shutil.rmtree(dst_app, ignore_errors=True)
                    shutil.move(str(src_app), str(dst_app))
                    restored += 1
                    logger.info(f"  [+] Restored {cat}/{del_sub}/{app_name} -> {cat}/app/{app_name}")
                    # Extract compressed arm64 .so libs so system apps can dlopen them
                    if not (dst_app / "lib" / "arm64").exists():
                        for apk in dst_app.glob("*.apk"):
                            with zipfile.ZipFile(apk) as zf:
                                so_infos = [
                                    i for i in zf.infolist()
                                    if i.filename.startswith("lib/arm64-v8a/") and i.filename.endswith(".so")
                                ]
                                if any(i.compress_type != 0 for i in so_infos):
                                    lib_out = dst_app / "lib" / "arm64"
                                    lib_out.mkdir(parents=True, exist_ok=True)
                                    for i in so_infos:
                                        out_so = lib_out / Path(i.filename).name
                                        out_so.write_bytes(zf.read(i.filename))
                                        out_so.chmod(0o644)
                                    logger.info(f"  [+] Extracted {len(so_infos)} compressed arm64 lib(s) for {app_name}")
                    break
    if restored:
        logger.success(f"Restored {restored} essential ColorOS app(s) from del-app.")

    purged = 0
    for cat, patterns in config.get("debloat", {}).items():
        base_dir = part_roots.get(cat)
        if not base_dir or not base_dir.exists():
            continue
        cat_count = 0
        for pat in patterns:
            for m in glob.glob(str(base_dir / pat)):
                mp = Path(m)
                if mp.exists() or mp.is_symlink():
                    if mp.is_dir() and not mp.is_symlink():
                        shutil.rmtree(mp, ignore_errors=True)
                    else:
                        mp.unlink(missing_ok=True)
                    cat_count += 1
                    purged += 1
        if cat_count:
            logger.info(f"  [-] Debloated {cat_count} items from {cat}")

    # Purge stale dexpreopt caches & oat/vdex/art artifacts
    logger.info("  [*] Purging stale dexpreopt boot caches and oat directories...")
    fw_dir = sys_inner / "framework"
    if fw_dir.exists():
        for sub in ("arm", "arm64"):
            shutil.rmtree(fw_dir / sub, ignore_errors=True)
        for ext in ("*.vdex", "*.art", "*.oat"):
            for cf in fw_dir.glob(ext):
                cf.unlink(missing_ok=True)

    etc_dir = sys_inner / "etc"
    if etc_dir.exists():
        (etc_dir / "boot-image.prof").unlink(missing_ok=True)
        (etc_dir / "boot-image.bprof").unlink(missing_ok=True)

    for oat_dir in sar_root.glob("**/oat"):
        if oat_dir.is_dir() and not oat_dir.is_symlink():
            shutil.rmtree(oat_dir, ignore_errors=True)
            purged += 1

    after_mb = _dir_size_mb(sar_root)
    saved_mb = before_mb - after_mb
    logger.success(
        f"Debloat complete: removed {purged} items, saved {saved_mb:.1f} MB "
        f"(uncompressed SAR tree: {after_mb:.1f} MB)."
    )
    return True
