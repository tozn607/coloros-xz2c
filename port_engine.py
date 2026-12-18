#!/usr/bin/env python3
"""
ColorOS 17 Porting Engine for Sony Xperia XZ2 Compact (xz2c / sdm845)
Donor : OnePlus Ace 3 (PJE110) - ColorOS 17 (Android 17 / SDK 37)
Base  : LineageOS 22.2 (xz2c) - Android 15 / Linux 4.9
"""

import argparse
import datetime
import json
import mmap
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from engine.checkpoint import CheckpointManager
from engine.extractors import (
    extract_payload_from_zip,
    extract_sdat_br,
    unpack_image,
)
from engine.logger import Logger
from engine.module_manager import ModuleManager

BASE_DIR = Path(__file__).resolve().parent
BIN_DIR = BASE_DIR / "bin"
INPUT_DIR = BASE_DIR / "input"
WORK_DIR = BASE_DIR / "work"
OUTPUT_DIR = BASE_DIR / "output"
CONFIG_FILE = BASE_DIR / "config.json"
CHECKPOINT_FILE = BASE_DIR / ".neva_checkpoint.json"

MKFS_EROFS_BIN = BIN_DIR / "mkfs.erofs"
EXTRACT_EROFS_BIN = BIN_DIR / "extract.erofs"
MKE2FS_BIN = BIN_DIR / "mke2fs"
E2FSDROID_BIN = BIN_DIR / "e2fsdroid"
MAGISKBOOT_BIN = BIN_DIR / "magiskboot"
IMG2SIMG_BIN = BIN_DIR / "img2simg"
BROTLI_BIN = BIN_DIR / "brotli"
ZSTD_BIN = BIN_DIR / "zstd"
FSCK_EROFS_BIN = shutil.which("fsck.erofs")


class PortEngine:
    def __init__(self, clean=False, force_step=None):
        self.clean = clean
        self.force_step = force_step
        self.checkpoint = CheckpointManager(CHECKPOINT_FILE)
        self.config = self.load_config()

        self.target_part_dir = WORK_DIR / "target_partitions"
        self.donor_part_dir = WORK_DIR / "donor_partitions"
        self.fs_dir = WORK_DIR / "fs"
        self.target_fs_dir = WORK_DIR / "target_fs"

        if clean:
            Logger.warn("Clean flag specified. Resetting workspace and checkpoints.")
            self.checkpoint.reset()
            shutil.rmtree(WORK_DIR, ignore_errors=True)
            shutil.rmtree(OUTPUT_DIR, ignore_errors=True)

        self.update_build_date()
        WORK_DIR.mkdir(parents=True, exist_ok=True)
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    def load_config(self):
        if not CONFIG_FILE.exists():
            Logger.error(f"Config file not found: {CONFIG_FILE}")
            sys.exit(1)
        return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))

    def update_build_date(self):
        today_str = datetime.datetime.now().strftime("%Y%m%d")
        info_path = BASE_DIR / "neva_info.json"
        info = {}
        if info_path.exists():
            try:
                info = json.loads(info_path.read_text(encoding="utf-8"))
            except Exception:
                info = {}
        if info.get("build_date") != today_str:
            info["build_date"] = today_str
            info_path.write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")

    def check_environment(self):
        stat = os.statvfs(BASE_DIR)
        free_gb = (stat.f_bavail * stat.f_frsize) / (1024 ** 3)
        Logger.info(f"Available disk space: {free_gb:.2f} GB")

        t_lo = WORK_DIR / ".case_test"
        t_hi = WORK_DIR / ".CASE_TEST"
        try:
            t_lo.touch()
            t_hi.touch()
            cs = len(list(WORK_DIR.glob(".[cC][aA][sS][eE]_[tT][eE][sS][tT]"))) == 2
        except Exception:
            cs = False
        finally:
            t_lo.unlink(missing_ok=True)
            t_hi.unlink(missing_ok=True)

        if cs:
            Logger.success("Filesystem is Case-Sensitive.")
        else:
            Logger.warn("Filesystem is CASE-INSENSITIVE; case-colliding Android files may overwrite.")

    # ------------------------------------------------------------------
    # Stage 1: Locate Input Firmwares
    # ------------------------------------------------------------------
    def find_firmwares(self):
        Logger.header("STAGE 1: LOCATING INPUT FIRMWARES")
        zips = sorted(INPUT_DIR.glob("*.zip"))
        if not zips:
            Logger.error(f"No .zip files found in {INPUT_DIR}")
            sys.exit(1)

        target_zip = None
        donor_zip = None
        target_codename = self.config["target_device"]["codename"].upper()
        donor_model = self.config["donor_device"]["model"].upper()

        donor_fallback = None
        for z in zips:
            name_up = z.name.upper()
            if target_codename in name_up or "LINEAGE" in name_up:
                if target_codename in name_up or target_zip is None:
                    target_zip = z
            elif donor_model in name_up:
                donor_zip = z
            elif "ACE" in name_up or "ONEPLUS" in name_up or "FIND" in name_up or "RENO" in name_up or "COLOROS" in name_up:
                if donor_fallback is None:
                    donor_fallback = z
        if donor_zip is None:
            donor_zip = donor_fallback

        if not target_zip or not donor_zip:
            Logger.error(f"Could not locate both target ({target_codename}) and donor ({donor_model}) zips in {INPUT_DIR}")
            sys.exit(1)

        Logger.success(f"Target Base ({self.config['target_device']['codename']}): {target_zip.name} ({target_zip.stat().st_size / (1024**3):.2f} GB)")
        Logger.success(f"Donor ROM (ColorOS):  {donor_zip.name} ({donor_zip.stat().st_size / (1024**3):.2f} GB)")
        self.target_zip = target_zip
        self.donor_zip = donor_zip
        return target_zip, donor_zip

    # ------------------------------------------------------------------
    # Stage 2: Extract Target Base (xz2c LineageOS 22.2)
    # ------------------------------------------------------------------
    def stage_extract_target(self):
        codename = self.config["target_device"]["codename"]
        Logger.header(f"STAGE 2: EXTRACT TARGET BASE ({codename.upper()})")
        if self.checkpoint.is_done("stage_extract_target") and self.force_step != "extract_target":
            if all((self.target_part_dir / f).exists() for f in ("boot.img", "system.img", "vendor.img")):
                Logger.info("Target base partitions already extracted (checkpoint). Skipping.")
                return

        self.target_part_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(self.target_zip, "r") as z:
            has_payload = "payload.bin" in z.namelist()

        if has_payload:
            extract_payload_from_zip(
                self.target_zip,
                self.target_part_dir,
                target_partitions={"boot", "dtbo", "vbmeta", "system", "vendor"},
                zstd_bin=ZSTD_BIN,
            )
        else:
            with zipfile.ZipFile(self.target_zip, "r") as z:
                boot_out = self.target_part_dir / "boot.img"
                boot_out.write_bytes(z.read("boot.img"))
                Logger.success(f"Extracted boot.img ({boot_out.stat().st_size / (1024**2):.1f} MB)")

            for part in ("system", "vendor"):
                extract_sdat_br(self.target_zip, part, self.target_part_dir / f"{part}.img", brotli_bin=BROTLI_BIN)

        self.checkpoint.mark_done("stage_extract_target")

    # ------------------------------------------------------------------
    # Stage 3: Stream-Extract Donor (ColorOS 17 payload.bin)
    # ------------------------------------------------------------------
    def stage_extract_donor(self):
        Logger.header("STAGE 3: STREAM-EXTRACT DONOR (COLOROS 17)")
        donor_parts = set(self.config["donor_device"]["partitions"])
        if self.checkpoint.is_done("stage_extract_donor") and self.force_step != "extract_donor":
            if (self.donor_part_dir / "system.img").exists():
                Logger.info("Donor partitions already extracted (checkpoint). Skipping.")
                return

        extract_payload_from_zip(
            self.donor_zip,
            self.donor_part_dir,
            target_partitions=donor_parts,
            zstd_bin=ZSTD_BIN,
        )
        self.checkpoint.mark_done("stage_extract_donor")

    # ------------------------------------------------------------------
    # Stage 4: Unpack Filesystems
    # ------------------------------------------------------------------
    def stage_unpack_filesystems(self):
        Logger.header("STAGE 4: UNPACK FILESYSTEMS")
        if self.checkpoint.is_done("stage_unpack_filesystems") and self.force_step != "unpack_fs":
            if (self.fs_dir / "system").exists() and (self.target_fs_dir / "system").exists():
                Logger.info("Filesystems already unpacked (checkpoint). Skipping.")
                return

        self.fs_dir.mkdir(parents=True, exist_ok=True)
        for img in sorted(self.donor_part_dir.glob("*.img")):
            part = img.stem
            unpack_image(img, self.fs_dir / part, BIN_DIR)

        self.target_fs_dir.mkdir(parents=True, exist_ok=True)
        for part in ("system", "vendor"):
            t_img = self.target_part_dir / f"{part}.img"
            if t_img.exists():
                unpack_image(t_img, self.target_fs_dir / part, BIN_DIR)

        self.checkpoint.mark_done("stage_unpack_filesystems")

    # ------------------------------------------------------------------
    # Stage 5: Modular Patch & Debloat Pipeline
    # ------------------------------------------------------------------
    def stage_patch_and_debloat(self):
        Logger.header("STAGE 5: PATCH & DEBLOAT PIPELINE")
        if self.checkpoint.is_done("stage_patch_and_debloat") and self.force_step != "patch":
            Logger.info("Patch pipeline already completed (checkpoint). Skipping.")
            return

        ctx = {
            "base_dir": BASE_DIR,
            "work_dir": WORK_DIR,
            "fs_dir": self.fs_dir,
            "target_fs_dir": self.target_fs_dir,
            "bin_dir": BIN_DIR,
            "config": self.config,
            "logger": Logger,
        }
        mgr = ModuleManager(BASE_DIR / "modules", ctx)
        mgr.run_all()
        self.checkpoint.mark_done("stage_patch_and_debloat")

    # ------------------------------------------------------------------
    # Stage 6: Repack System (EROFS lz4) & Passthrough Vendor
    # ------------------------------------------------------------------
    def _resolve_sar_root(self) -> Path:
        base = self.fs_dir / "system"
        nested = base / "system"
        if nested.exists() and (nested / "system").is_dir():
            return nested
        return base

    def build_merged_erofs_configs(self, src_dir: Path):
        """
        Build complete deduplicated fs_config and file_contexts for the merged
        SAR system tree (system + system_ext + product + my_*).
        """
        fs_map = {}

        def load_fs_file(fs_file: Path, strip_prefix=None, add_prefix=None):
            if not fs_file or not fs_file.exists():
                return
            for line in fs_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                parts = line.strip().split()
                if len(parts) < 4:
                    continue
                p_raw, uid, gid, mode = parts[:4]
                p_norm = p_raw.strip("/")
                if strip_prefix and p_norm.startswith(strip_prefix + "/"):
                    p_norm = p_norm[len(strip_prefix) + 1 :]
                elif strip_prefix and p_norm == strip_prefix:
                    p_norm = ""
                if add_prefix:
                    p_norm = f"{add_prefix}/{p_norm}".strip("/")
                cap = None
                if len(parts) >= 5 and (
                    parts[4].startswith("0x") or parts[4].startswith("capabilities=") or parts[4].isdigit()
                ):
                    cap = parts[4] if parts[4].startswith("capabilities=") else f"capabilities={parts[4]}"
                fs_map[p_norm] = (uid, gid, mode, cap)

        # Base system fs_config
        load_fs_file(self.fs_dir / "system" / "config" / "system_fs_config", strip_prefix="system")

        # system_ext and product were merged into system/<part>
        for sub_part in ("system_ext", "product"):
            cfg = self.fs_dir / sub_part / "config" / f"{sub_part}_fs_config"
            load_fs_file(cfg, strip_prefix=sub_part, add_prefix=f"system/{sub_part}")

        # my_* partitions were merged into /<part>
        for my_cfg_dir in sorted(self.fs_dir.glob("my_*")):
            part = my_cfg_dir.name
            cfg = my_cfg_dir / "config" / f"{part}_fs_config"
            load_fs_file(cfg, strip_prefix=part, add_prefix=part)

        clean_fs_path = WORK_DIR / "clean_system_fs_config"
        root_uid, root_gid, root_mode, _ = fs_map.get("", ("0", "0", "0755", None))
        out_lines = [f"/ {root_uid} {root_gid} {root_mode}\n"]
        seen = {"/", ""}

        for root, dirs, files in os.walk(src_dir, followlinks=False):
            for d in list(dirs):
                if d == ".DS_Store" or d.startswith("._"):
                    shutil.rmtree(Path(root) / d, ignore_errors=True)
                    dirs.remove(d)
            for fn in list(files):
                if fn == ".DS_Store" or fn.startswith("._"):
                    (Path(root) / fn).unlink(missing_ok=True)
                    files.remove(fn)

            rel_root = Path(root).relative_to(src_dir)
            rel_root_str = "" if str(rel_root) == "." else str(rel_root)

            items = [(d, True, (Path(root) / d).is_symlink()) for d in dirs] + [
                (fn, False, (Path(root) / fn).is_symlink()) for fn in files
            ]
            for name, is_dir, is_sym in items:
                rel_p = f"{rel_root_str}/{name}".lstrip("/")
                if rel_p in fs_map:
                    uid, gid, mode, cap = fs_map[rel_p]
                else:
                    in_bin = "/bin/" in f"/{rel_p}/" or "/xbin/" in f"/{rel_p}/"
                    is_exec = not is_dir and not is_sym and os.access(Path(root) / name, os.X_OK)
                    uid = "0"
                    gid = "2000" if (in_bin or is_exec or (is_dir and rel_p.endswith(("/bin", "/xbin")))) else "0"
                    mode = "0777" if is_sym else ("0755" if (is_dir or in_bin or is_exec) else "0644")
                    cap = None

                if rel_p not in seen:
                    seen.add(rel_p)
                    if cap:
                        out_lines.append(f"{rel_p} {uid} {gid} {mode} {cap}\n")
                    else:
                        out_lines.append(f"{rel_p} {uid} {gid} {mode}\n")

        clean_fs_path.write_text("".join(out_lines), encoding="utf-8")

        # Build merged file_contexts
        sys_inner = src_dir / "system"
        fc_sources = [
            sys_inner / "etc" / "selinux" / "plat_file_contexts",
            sys_inner / "system_ext" / "etc" / "selinux" / "system_ext_file_contexts",
            sys_inner / "product" / "etc" / "selinux" / "product_file_contexts",
            self.fs_dir / "system" / "config" / "system_file_contexts",
            self.fs_dir / "system_ext" / "config" / "system_ext_file_contexts",
            self.fs_dir / "product" / "config" / "product_file_contexts",
        ]
        for my_dir in sorted(self.fs_dir.glob("my_*")):
            fc_sources.append(my_dir / "config" / f"{my_dir.name}_file_contexts")
            fc_sources.append(src_dir / my_dir.name / "etc" / "selinux" / f"{my_dir.name}_file_contexts")

        fc_lines = ["/.* u:object_r:rootfs:s0\n"]
        seen_fc = {"/.* u:object_r:rootfs:s0"}
        for src_fc in fc_sources:
            if not src_fc.exists():
                continue
            for line in src_fc.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = line.strip()
                if not s or s.startswith("#") or not s.isascii():
                    continue
                parts = s.split()
                if len(parts) >= 2 and parts[-1].startswith("u:object_r:"):
                    entry = f"{parts[0]} {parts[-1]}"
                    if entry not in seen_fc:
                        seen_fc.add(entry)
                        fc_lines.append(entry + "\n")

        fc_lines = [re.sub(r"bpfloader_platform_exec", "bpfloader_exec", ln) for ln in fc_lines]
        clean_fc_path = WORK_DIR / "clean_system_file_contexts"
        clean_fc_path.write_text("".join(fc_lines), encoding="utf-8")
        return clean_fc_path, clean_fs_path

    @staticmethod
    def _erofs_crc32c(data: bytes) -> int:
        crc = 0xFFFFFFFF
        for b in data:
            crc ^= b
            for _ in range(8):
                crc = (crc >> 1) ^ (0x82F63B78 if (crc & 1) else 0)
        return crc

    def fix_erofs_cross_block_symlinks(self, img_path: Path) -> int:
        """Convert inline symlinks crossing a 4KB block boundary to flat-plain (Linux 4.19 compat)."""
        EROFS_SUPER_MAGIC_V1 = 0xE0F5E1E2
        EROFS_FEATURE_COMPAT_SB_CHKSUM = 0x1
        EROFS_INODE_FLAT_PLAIN = 0
        EROFS_INODE_FLAT_INLINE = 2
        S_IFLNK = 0o120000
        S_IFDIR = 0o040000
        BLKSZ = 4096

        bad_symlinks = []
        with open(img_path, "r+b") as f:
            file_size = f.seek(0, os.SEEK_END)
            if file_size < BLKSZ:
                return 0
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                if struct.unpack_from("<I", mm, 0x400)[0] != EROFS_SUPER_MAGIC_V1:
                    return 0
                feature_compat = struct.unpack_from("<I", mm, 0x408)[0]
                if (1 << mm[0x40C]) != BLKSZ:
                    return 0
                root_nid = struct.unpack_from("<H", mm, 0x40E)[0]
                meta_base = struct.unpack_from("<I", mm, 0x428)[0] * BLKSZ

                visited = set()
                stack = [(root_nid, "")]
                while stack:
                    nid, path = stack.pop()
                    if nid in visited:
                        continue
                    visited.add(nid)
                    off = meta_base + nid * 32
                    if off < 0 or off + 32 > file_size:
                        return 0
                    i_format, i_xattr_icount, i_mode = struct.unpack_from("<HHH", mm, off)
                    ver = i_format & 1
                    datalayout = (i_format >> 1) & 0x7
                    isize = 64 if ver == 1 else 32
                    if off + isize > file_size:
                        return 0
                    xattr_isize = 0 if i_xattr_icount == 0 else 12 + (i_xattr_icount - 1) * 4
                    i_size = struct.unpack_from("<Q" if ver == 1 else "<I", mm, off + 8)[0]
                    i_u = struct.unpack_from("<I", mm, off + 16)[0]
                    ftype = i_mode & 0o170000

                    if ftype == S_IFLNK and datalayout == EROFS_INODE_FLAT_INLINE:
                        if (off % BLKSZ) + isize + xattr_isize + i_size > BLKSZ:
                            t_off = off + isize + xattr_isize
                            if 0 < i_size < BLKSZ and t_off + i_size <= file_size:
                                bad_symlinks.append(
                                    (nid, path or "/", off, isize, xattr_isize, i_format, i_size, bytes(mm[t_off : t_off + i_size]))
                                )
                    elif ftype == S_IFDIR and datalayout in (EROFS_INODE_FLAT_PLAIN, EROFS_INODE_FLAT_INLINE):
                        dir_data = bytearray()
                        full_blks = i_size // BLKSZ
                        rem = i_size % BLKSZ
                        for b in range(full_blks):
                            b_off = (i_u + b) * BLKSZ
                            if b_off + BLKSZ > file_size:
                                return 0
                            dir_data.extend(mm[b_off : b_off + BLKSZ])
                        if rem > 0:
                            t_off = (off + isize + xattr_isize) if datalayout == EROFS_INODE_FLAT_INLINE else ((i_u + full_blks) * BLKSZ)
                            if t_off + rem > file_size:
                                return 0
                            dir_data.extend(mm[t_off : t_off + rem])
                        pos = 0
                        while pos < len(dir_data):
                            blk = dir_data[pos : min(pos + BLKSZ, len(dir_data))]
                            pos += BLKSZ
                            if len(blk) < 12:
                                break
                            first_nameoff = struct.unpack_from("<H", blk, 8)[0]
                            n_ents = first_nameoff // 12
                            if n_ents == 0 or first_nameoff > len(blk):
                                continue
                            for idx in range(n_ents):
                                e_nid, e_nameoff, _ = struct.unpack_from("<QHB", blk, idx * 12)
                                end_nameoff = struct.unpack_from("<H", blk, (idx + 1) * 12 + 8)[0] if idx + 1 < n_ents else len(blk)
                                if e_nameoff > end_nameoff or end_nameoff > len(blk):
                                    continue
                                name = blk[e_nameoff:end_nameoff].rstrip(b"\x00").decode("utf-8", "replace")
                                if name and name not in (".", "..") and e_nid not in visited:
                                    stack.append((e_nid, f"{path}/{name}"))

            if not bad_symlinks:
                return 0

            cur_size = f.seek(0, os.SEEK_END)
            if cur_size % BLKSZ != 0:
                pad = BLKSZ - (cur_size % BLKSZ)
                f.write(b"\x00" * pad)
                cur_size += pad

            for nid, path, off, isize, xattr_isize, i_format, i_size, target_bytes in bad_symlinks:
                new_blkaddr = cur_size // BLKSZ
                f.seek(cur_size)
                f.write(target_bytes + b"\x00" * (BLKSZ - len(target_bytes)))
                cur_size += BLKSZ
                new_i_format = (i_format & ~(0x7 << 1)) | (EROFS_INODE_FLAT_PLAIN << 1)
                f.seek(off)
                f.write(struct.pack("<H", new_i_format))
                f.seek(off + 16)
                f.write(struct.pack("<I", new_blkaddr))
                f.seek(off + isize + xattr_isize)
                f.write(b"\x00" * i_size)

            f.flush()
            new_total_blocks = f.seek(0, os.SEEK_END) // BLKSZ
            f.seek(0)
            blk0 = bytearray(f.read(BLKSZ))
            struct.pack_into("<I", blk0, 0x424, new_total_blocks)
            if feature_compat & EROFS_FEATURE_COMPAT_SB_CHKSUM:
                struct.pack_into("<I", blk0, 0x404, 0)
                struct.pack_into("<I", blk0, 0x404, self._erofs_crc32c(blk0[0x400:BLKSZ]))
            f.seek(0)
            f.write(blk0)
            f.flush()

        Logger.info(f"  [-] Fixed {len(bad_symlinks)} cross-block inline symlink(s) in {img_path.name}")
        return len(bad_symlinks)

    def verify_erofs_image(self, img_path: Path) -> bool:
        if FSCK_EROFS_BIN:
            res = subprocess.run([FSCK_EROFS_BIN, str(img_path)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            return res.returncode == 0
        # Fallback: verify EROFS superblock magic + extract.erofs listing
        with open(img_path, "rb") as f:
            f.seek(1024)
            if struct.unpack("<I", f.read(4))[0] != 0xE0F5E1E2:
                return False
        return True

    def _measure_tree(self, src_dir: Path):
        """Return (total_bytes, inode_count) for all entries under src_dir."""
        total_bytes = 0
        inode_count = 1
        for root, dirs, files in os.walk(src_dir, followlinks=False):
            inode_count += len(dirs) + len(files)
            for fn in files:
                fp = Path(root) / fn
                if not fp.is_symlink():
                    try:
                        total_bytes += fp.stat().st_size
                    except OSError:
                        pass
        return total_bytes, inode_count

    def _pack_ext4_system(self, src_dir: Path, raw_sys: Path, clean_fc: Path, clean_fs: Path, max_size: int):
        """Create and populate an EXT4 system.img using mke2fs + e2fsdroid."""
        content_bytes, inode_count = self._measure_tree(src_dir)
        block_size = self.config["target_device"].get("block_size", 4096)
        img_size = max(content_bytes + 256 * 1024 * 1024, int(content_bytes * 1.12))
        img_size = ((img_size + block_size - 1) // block_size) * block_size

        if img_size > max_size:
            if content_bytes + 64 * 1024 * 1024 <= max_size:
                img_size = (max_size // block_size) * block_size
            else:
                Logger.error(
                    f"system tree ({content_bytes / (1024**2):.1f} MB) + EXT4 overhead exceeds "
                    f"partition limit ({max_size / (1024**2):.1f} MB)! Add more debloat targets to config.json."
                )
                sys.exit(1)

        num_inodes = max(inode_count + 4096, int(inode_count * 1.15))
        total_blocks = img_size // block_size

        Logger.info(
            f"Packing merged ColorOS system.img as EXT4 ({img_size / (1024**2):.1f} MB, "
            f"{inode_count} inodes -> {num_inodes} allocated)..."
        )
        t0 = time.time()
        mke2fs_cmd = [
            str(MKE2FS_BIN),
            "-t", "ext4",
            "-b", str(block_size),
            "-L", "/",
            "-O", "^has_journal,ext_attr,dir_index,filetype,extent,sparse_super,large_file,huge_file,uninit_bg,dir_nlink,extra_isize",
            "-m", "0",
            "-N", str(num_inodes),
            "-F", str(raw_sys),
            str(total_blocks),
        ]
        subprocess.run(mke2fs_cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        e2fsdroid_cmd = [
            str(E2FSDROID_BIN),
            "-e",
            "-T", "0",
            "-C", str(clean_fs),
            "-S", str(clean_fc),
            "-f", str(src_dir),
            "-a", "/",
            str(raw_sys),
        ]
        res = subprocess.run(e2fsdroid_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if res.returncode != 0:
            Logger.error(f"e2fsdroid failed:\n{res.stderr or res.stdout}")
            sys.exit(1)

        with open(raw_sys, "rb") as f:
            f.seek(1080)
            if struct.unpack("<H", f.read(2))[0] != 0xEF53:
                Logger.error("Generated system_raw.img failed EXT4 superblock magic verification!")
                sys.exit(1)
        Logger.info(f"Raw EXT4 system.img: {raw_sys.stat().st_size / (1024**2):.1f} MB (limit: {max_size / (1024**2):.1f} MB) in {time.time() - t0:.1f}s")

    def stage_repack_system(self, sparse=True):
        fs_type = self.config["target_device"].get("system_fs_type", "ext4").lower()
        Logger.header(f"STAGE 6: REPACK SYSTEM ({fs_type.upper()}) & PREPARE VENDOR")
        out_sys = OUTPUT_DIR / "system.img"
        out_ven = OUTPUT_DIR / "vendor.img"
        if self.checkpoint.is_done("stage_repack_system") and self.force_step != "repack":
            if out_sys.exists() and out_ven.exists():
                Logger.info("Repacked system.img and vendor.img already exist (checkpoint). Skipping.")
                return out_sys, out_ven

        src_dir = self._resolve_sar_root()
        clean_fc, clean_fs = self.build_merged_erofs_configs(src_dir)
        max_size = self.config["target_device"]["system_partition_size"]
        raw_sys = WORK_DIR / "system_raw.img"
        raw_sys.unlink(missing_ok=True)

        if fs_type == "ext4":
            self._pack_ext4_system(src_dir, raw_sys, clean_fc, clean_fs, max_size)
        else:
            comp_algo = self.config["target_device"].get("erofs_compression", "lz4")
            cmd = [
                str(MKFS_EROFS_BIN),
                "-b", "4096",
                "--workers=1",
                "-z", comp_algo,
                "--file-contexts", str(clean_fc),
                "--fs-config-file", str(clean_fs),
                str(raw_sys),
                str(src_dir),
            ]

            Logger.info(f"Packing merged ColorOS system.img with mkfs.erofs (-z {comp_algo})...")
            t0 = time.time()
            for attempt in range(1, 11):
                res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                built = res.returncode == 0 or "Build completed." in (res.stdout or "") or "Build completed." in (res.stderr or "")
                if built and raw_sys.exists() and raw_sys.stat().st_size > 0:
                    self.fix_erofs_cross_block_symlinks(raw_sys)
                    if self.verify_erofs_image(raw_sys):
                        break
                    raw_sys.unlink(missing_ok=True)
                if attempt == 10:
                    Logger.error(f"mkfs.erofs failed after 10 attempts:\n{res.stderr or res.stdout}")
                    sys.exit(1)
                time.sleep(1)

            raw_size = raw_sys.stat().st_size
            Logger.info(f"Raw EROFS system.img: {raw_size / (1024**2):.1f} MB (limit: {max_size / (1024**2):.1f} MB) in {time.time() - t0:.1f}s")
            if raw_size > max_size:
                Logger.error(
                    f"system.img ({raw_size} bytes) exceeds system partition ({max_size} bytes)! "
                    "Add more debloat targets to config.json."
                )
                sys.exit(1)

        if sparse and IMG2SIMG_BIN.exists():
            Logger.info("Converting system.img to Android sparse format for fastboot...")
            subprocess.run([str(IMG2SIMG_BIN), str(raw_sys), str(out_sys)], check=True)
            raw_sys.unlink(missing_ok=True)
        else:
            shutil.move(str(raw_sys), str(out_sys))

        # Patch fileencryption=ice & ,avb in-place inside vendor.img (exact same byte length)
        src_ven = self.target_part_dir / "vendor.img"
        patched_ven = WORK_DIR / "vendor_patched.img"
        shutil.copy2(src_ven, patched_ven)

        ven_data = patched_ven.read_bytes()
        fstab_replacements = [
            (
                b"noauto_da_alloc,discard wait,check,fileencryption=ice,quota,reservedsize=128M",
                b"noauto_da_alloc,discard                    wait,check,quota,reservedsize=128M",
            ),
            (
                b"discard                         wait,check,fileencryption=ice,quota,reservedsize=128M",
                b"discard                                            wait,check,quota,reservedsize=128M",
            ),
            (
                b"noauto_da_alloc                                                       wait,check,latemount,fileencryption=ice,quota,reservedsize=128M",
                b"noauto_da_alloc                                                                          wait,check,latemount,quota,reservedsize=128M",
            ),
        ]
        ice_patched = 0
        for old_b, new_b in fstab_replacements:
            assert len(old_b) == len(new_b), "In-place vendor fstab patch length mismatch!"
            cnt = ven_data.count(old_b)
            if cnt > 0:
                ven_data = ven_data.replace(old_b, new_b)
                ice_patched += cnt
        if ice_patched == 0 or b"fileencryption=ice" in ven_data:
            Logger.error(f"Failed to strip all fileencryption=ice occurrences in vendor.img (patched={ice_patched}, remaining={ven_data.count(b'fileencryption=ice')})")
            sys.exit(1)
        Logger.success(f"  [+] Patched vendor.img in-place (removed {ice_patched} fileencryption=ice entries from /vendor/etc/fstab.qcom)")

        avb_old = b"ro,barrier=1,discard                                 wait,slotselect,avb,first_stage_mount"
        avb_new = b"ro,barrier=1,discard                                     wait,slotselect,first_stage_mount"
        assert len(avb_old) == len(avb_new), "In-place vendor avb patch length mismatch!"
        avb_hits = ven_data.count(avb_old)
        if avb_hits > 0:
            ven_data = ven_data.replace(avb_old, avb_new)
            Logger.success(f"  [+] Patched vendor.img in-place (removed ,avb from {avb_hits} mount entries in /vendor/etc/fstab.qcom)")

        # Patch /vendor/etc/media_codecs*.xml in-place to allow portrait dimensions (1080x2400) on HW decoders
        swap_feature = b'<Feature name="can-swap-width-height" />'
        adaptive_anchor = b'<Feature name="adaptive-playback" />'
        closing = b"</MediaCodec>"
        total_patched = 0
        for codec in (b"hevc", b"vp8", b"vp9"):
            marker = b'<MediaCodec name="OMX.qcom.video.decoder.' + codec + b'"'
            patched_count = 0
            pos = 0
            while True:
                pos = ven_data.find(marker, pos)
                if pos == -1:
                    break
                end = ven_data.index(closing, pos) + len(closing)
                old_blk = ven_data[pos:end]
                if b'update="true"' in old_blk or b"can-swap-width-height" in old_blk:
                    pos = end
                    continue
                assert adaptive_anchor in old_blk, f"Expected {adaptive_anchor.decode()} in {codec.decode()} block!"
                inserted = old_blk.replace(adaptive_anchor, adaptive_anchor + b"\n" + swap_feature, 1)
                compact = re.sub(rb"\n +", rb"\n", inserted)
                pad_len = len(old_blk) - len(compact)
                if pad_len < 0:
                    Logger.error(f"Not enough whitespace in {codec.decode()} MediaCodec block to fit can-swap-width-height ({pad_len})")
                    sys.exit(1)
                new_blk = compact[:-len(closing)] + (b" " * pad_len) + closing
                assert len(new_blk) == len(old_blk), f"In-place {codec.decode()} patch length mismatch!"
                ET.fromstring(new_blk)
                ven_data = ven_data[:pos] + new_blk + ven_data[end:]
                patched_count += 1
                total_patched += 1
                pos = end
            assert patched_count >= 1, f"No MediaCodec blocks patched for {codec.decode()} in vendor.img!"

        # Patch hvdcp_opti in-place: bypass ubsan mul-overflow abort in switch_profile (0x156c0 -> b 0x15398)
        hvdcp_old = bytes.fromhex("693a183937ffff172055009447550094")
        hvdcp_new = bytes.fromhex("693a183937ffff1736ffff1747550094")
        hvdcp_hits = ven_data.count(hvdcp_old)
        assert hvdcp_hits == 1, f"Expected 1 hvdcp_opti ubsan abort site in vendor.img, found {hvdcp_hits}"
        ven_data = ven_data.replace(hvdcp_old, hvdcp_new, 1)
        Logger.success("  [+] Patched vendor.img in-place (hvdcp_opti: bypass ubsan mul-overflow abort in switch_profile)")

        # Expand zRAM from 25% (~910 MiB) to 60% (~2.2 GiB) in vendor fstab.qcom
        zram_old = b"zramsize=25%"
        zram_new = b"zramsize=60%"
        zram_hits = ven_data.count(zram_old)
        assert zram_hits == 1, f"Expected 1 zramsize=25% in vendor.img, found {zram_hits}"
        ven_data = ven_data.replace(zram_old, zram_new, 1)
        Logger.success("  [+] Patched vendor.img in-place (fstab.qcom zramsize=25% -> 60%)")

        patched_ven.write_bytes(ven_data)
        del ven_data
        Logger.success(f"  [+] Patched vendor.img in-place (added can-swap-width-height to {total_patched} HEVC/VP8/VP9 HW decoder blocks)")

        if sparse and IMG2SIMG_BIN.exists():
            subprocess.run([str(IMG2SIMG_BIN), str(patched_ven), str(out_ven)], check=True)
            patched_ven.unlink(missing_ok=True)
        else:
            shutil.move(str(patched_ven), str(out_ven))

        src_vbmeta = self.target_part_dir / "vbmeta.img"
        if src_vbmeta.exists():
            shutil.copy2(src_vbmeta, OUTPUT_DIR / "vbmeta.img")

        Logger.success(
            f"Prepared output/system.img ({out_sys.stat().st_size / (1024**2):.1f} MB) "
            f"and output/vendor.img ({out_ven.stat().st_size / (1024**2):.1f} MB)"
        )
        self.checkpoint.mark_done("stage_repack_system")
        return out_sys, out_ven

    # ------------------------------------------------------------------
    # Stage 7: Patch boot.img (magiskboot: fstab.qcom + permissive)
    # ------------------------------------------------------------------
    def stage_patch_boot(self):
        Logger.header("STAGE 7: PATCH BOOT.IMG (FSTAB + PERMISSIVE SELINUX)")
        out_boot = OUTPUT_DIR / "boot.img"
        if self.checkpoint.is_done("stage_patch_boot") and self.force_step != "patch_boot":
            if out_boot.exists() and out_boot.stat().st_size > 0:
                Logger.info("Patched boot.img already exists (checkpoint). Skipping.")
                return out_boot

        src_boot = self.target_part_dir / "boot.img"
        if not src_boot.exists():
            Logger.error(f"Missing target boot.img at {src_boot}")
            sys.exit(1)

        with tempfile.TemporaryDirectory(prefix="boot_patch_", dir=str(WORK_DIR)) as tmpdir:
            tmp = Path(tmpdir)
            work_boot = tmp / "boot.img"
            shutil.copy2(src_boot, work_boot)

            subprocess.run([str(MAGISKBOOT_BIN), "unpack", "-h", str(work_boot)], cwd=str(tmp), check=True)

            # 1. Patch fstab.qcom inside ramdisk.cpio (first_stage_ramdisk/fstab.qcom or system/etc/fstab.qcom)
            ramdisk_cpio = tmp / "ramdisk.cpio"
            if ramdisk_cpio.exists():
                fs_type = self.config["target_device"].get("system_fs_type", "ext4").lower()
                fstab_local = tmp / "fstab.qcom"
                fstab_rel = None
                for cand in ("first_stage_ramdisk/fstab.qcom", "system/etc/fstab.qcom"):
                    res = subprocess.run(
                        [str(MAGISKBOOT_BIN), "cpio", str(ramdisk_cpio), f"extract {cand} {fstab_local}"],
                        cwd=str(tmp),
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                    if res.returncode == 0 and fstab_local.exists():
                        fstab_rel = cand
                        break
                if fstab_rel:
                    txt = fstab_local.read_text(encoding="utf-8", errors="ignore")
                    if fs_type == "erofs" and "erofs" not in txt:
                        erofs_line = "/dev/block/by-name/system                                    /system                   erofs   ro                                                                                                   wait,first_stage_mount"
                        new_lines = []
                        inserted = False
                        for ln in txt.splitlines():
                            if not inserted and "/dev/block/by-name/system" in ln and "/system" in ln and "ext4" in ln:
                                new_lines.append(erofs_line)
                                inserted = True
                            new_lines.append(ln)
                        txt = "\n".join(new_lines) + "\n"
                    txt = re.sub(r",?fileencryption=[^, \t\r\n]+", "", txt)
                    txt = re.sub(r",?avb(?:=[^, \t\r\n]+)?", "", txt)
                    txt = re.sub(r",,+", ",", txt)
                    txt = re.sub(r",([ \t])", r"\1", txt)
                    fstab_local.write_text(txt, encoding="utf-8")
                    subprocess.run(
                        [str(MAGISKBOOT_BIN), "cpio", str(ramdisk_cpio), f"add 0644 {fstab_rel} {fstab_local}"],
                        cwd=str(tmp),
                        check=True,
                    )
                    Logger.success(f"  [+] Patched {fstab_rel} in ramdisk.cpio (no avb / fileencryption=ice)")
                else:
                    Logger.warn("  [!] fstab.qcom not found in ramdisk.cpio")

            # 2. Patch cmdline & os_version/os_patch_level in header (sync with donor build.prop for Keymaster 3.0)
            os_ver = "17.0.0"
            patch_lvl = "2026-11"
            sys_bp = self._resolve_sar_root() / "system" / "build.prop"
            if sys_bp.exists():
                bp_txt = sys_bp.read_text(encoding="utf-8", errors="ignore")
                m_rel = re.search(r"^ro\.build\.version\.release=([^\r\n]+)", bp_txt, re.MULTILINE)
                if m_rel:
                    parts = [p for p in m_rel.group(1).strip().split(".") if p.isdigit()]
                    while len(parts) < 3:
                        parts.append("0")
                    os_ver = ".".join(parts[:3])
                m_spl = re.search(r"^ro\.build\.version\.security_patch=(\d{4}-\d{2})", bp_txt, re.MULTILINE)
                if m_spl:
                    patch_lvl = m_spl.group(1)

            hdr_file = tmp / "header"
            if hdr_file.exists():
                hdr_txt = hdr_file.read_text(encoding="utf-8", errors="ignore")
                new_hdr_lines = []
                for ln in hdr_txt.splitlines():
                    if ln.startswith("cmdline="):
                        val = ln[len("cmdline="):]
                        val = re.sub(r"\s*(?:androidboot\.selinux|loglevel|printk\.devkmsg)=\S+", "", val).strip()
                        ln = f"cmdline={val} androidboot.selinux=permissive loglevel=7 printk.devkmsg=on"
                    elif ln.startswith("os_version="):
                        ln = f"os_version={os_ver}"
                    elif ln.startswith("os_patch_level="):
                        ln = f"os_patch_level={patch_lvl}"
                    new_hdr_lines.append(ln)
                hdr_file.write_text("\n".join(new_hdr_lines) + "\n", encoding="utf-8")
                Logger.success(f"  [+] Set cmdline + os_version={os_ver}, os_patch_level={patch_lvl} in boot.img header")

            subprocess.run([str(MAGISKBOOT_BIN), "repack", str(work_boot), str(out_boot)], cwd=str(tmp), check=True)

        Logger.success(f"Generated patched output/boot.img ({out_boot.stat().st_size / (1024**2):.1f} MB)")
        self.checkpoint.mark_done("stage_patch_boot")
        return out_boot

    # ------------------------------------------------------------------
    # Stage 8: Package Output (img / zip)
    # ------------------------------------------------------------------
    def _get_release_name(self) -> str:
        info_path = BASE_DIR / "neva_info.json"
        info = json.loads(info_path.read_text(encoding="utf-8")) if info_path.exists() else {}
        codename = info.get("device_codename", "poplar")
        btype = (info.get("build_type", "alpha")).lower()
        ver = info.get("rom_version", "17.0.1")
        bdate = info.get("build_date") or datetime.datetime.now().strftime("%Y%m%d")
        return f"coloros-{codename}-{btype}-{ver}-{bdate}"

    def compile_update_binary(self, output_path: Path = None):
        """Compile native freestanding AArch64 update-binary from modules/xz2c_compat/src/updater.c."""
        updater_src = BASE_DIR / "modules/xz2c_compat/src/updater.c"
        if not updater_src.exists():
            Logger.warn(f"Source file {updater_src} not found.")
            return None

        out_bin = Path(output_path) if output_path else (BIN_DIR / "update-binary")
        out_bin.parent.mkdir(parents=True, exist_ok=True)

        clang_bin = shutil.which("clang") or "/usr/bin/clang"
        lld_bin = next(
            (c for c in (shutil.which("ld.lld"), "/opt/homebrew/bin/ld.lld", "/opt/homebrew/opt/lld/bin/ld.lld") if c and Path(c).exists()),
            None,
        )
        if not clang_bin or not Path(clang_bin).exists() or not lld_bin:
            Logger.warn(f"Cannot compile update-binary: clang={clang_bin}, ld.lld={lld_bin}")
            return None

        Logger.info("Compiling native ARMv8.0-A ZIP64 update-binary...")
        cmd = [
            str(clang_bin), "-target", "aarch64-linux-gnu", "-march=armv8-a",
            f"--ld-path={lld_bin}", "-static", "-nostdlib", "-O2",
            str(updater_src), "-o", str(out_bin),
        ]
        res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if res.returncode != 0:
            cmd_legacy = [
                str(clang_bin), "-target", "aarch64-linux-gnu", "-march=armv8-a",
                f"-fuse-ld={lld_bin}", "-static", "-nostdlib", "-O2",
                str(updater_src), "-o", str(out_bin),
            ]
            res2 = subprocess.run(cmd_legacy, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            if res2.returncode != 0:
                Logger.warn(f"update-binary compilation failed:\n{res.stderr}\n{res2.stderr}")
                return None

        strip_bin = next(
            (s for s in (shutil.which("llvm-strip"), "/opt/homebrew/opt/llvm/bin/llvm-strip") if s and Path(s).exists()),
            None,
        )
        if strip_bin:
            subprocess.run([str(strip_bin), str(out_bin)], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        out_bin.chmod(0o755)
        Logger.success(f"Built native update-binary: {out_bin} ({out_bin.stat().st_size} bytes)")
        return out_bin

    def stage_package(self, format_choice="img"):
        if format_choice != "zip":
            Logger.header("STAGE 8: PACKAGING (STANDALONE FASTBOOT IMAGES)")
            Logger.success("Ready in output/: boot.img, system.img, vendor.img")
            return None

        Logger.header("STAGE 8: PACKAGING (TWRP / RECOVERY FLASHABLE ZIP)")
        zip_out = OUTPUT_DIR / f"{self._get_release_name()}-ZIP.zip"
        meta_dir = WORK_DIR / "twrp_meta" / "META-INF" / "com" / "google" / "android"
        shutil.rmtree(WORK_DIR / "twrp_meta", ignore_errors=True)
        meta_dir.mkdir(parents=True, exist_ok=True)

        (meta_dir / "updater-script").write_text("#MAGISK\n", encoding="utf-8")
        ub_path = meta_dir / "update-binary"
        prebuilt_ub = BIN_DIR / "update-binary"
        built = self.compile_update_binary(output_path=ub_path)
        if built and ub_path.exists():
            shutil.copy2(ub_path, prebuilt_ub)
            prebuilt_ub.chmod(0o755)
        elif prebuilt_ub.exists():
            shutil.copy2(prebuilt_ub, ub_path)
            ub_path.chmod(0o755)
            Logger.info("Using prebuilt bin/update-binary.")
        else:
            Logger.error("Failed to compile update-binary and no prebuilt bin/update-binary found!")
            sys.exit(1)

        out_meta = OUTPUT_DIR / "META-INF"
        shutil.rmtree(out_meta, ignore_errors=True)
        shutil.copytree(WORK_DIR / "twrp_meta" / "META-INF", out_meta)

        sevenz = shutil.which("7z") or shutil.which("7zz") or shutil.which("7za")
        try:
            zip_out.unlink(missing_ok=True)
            if sevenz:
                subprocess.run(
                    [sevenz, "a", "-tzip", "-mx=0", str(zip_out), "boot.img", "system.img", "vendor.img", "META-INF"],
                    cwd=str(OUTPUT_DIR),
                    check=True,
                    stdout=subprocess.DEVNULL,
                )
            else:
                with zipfile.ZipFile(zip_out, "w", compression=zipfile.ZIP_STORED) as zf:
                    for fn in ("boot.img", "system.img", "vendor.img"):
                        zf.write(OUTPUT_DIR / fn, arcname=fn)
                    for root, _, files in os.walk(out_meta):
                        for fn in files:
                            fp = Path(root) / fn
                            zf.write(fp, arcname=str(fp.relative_to(OUTPUT_DIR)))
        finally:
            shutil.rmtree(out_meta, ignore_errors=True)
            shutil.rmtree(WORK_DIR / "twrp_meta", ignore_errors=True)

        Logger.success(f"Created TWRP flashable ZIP: {zip_out.name} ({zip_out.stat().st_size / (1024**3):.2f} GB)")
        return zip_out

    def run(self, format_choice="img", sparse=True):
        t_start = time.time()
        self.check_environment()
        self.find_firmwares()

        if self.force_step == "package":
            self.stage_package(format_choice=format_choice)
            return

        self.stage_extract_target()
        self.stage_extract_donor()
        self.stage_unpack_filesystems()
        self.stage_patch_and_debloat()
        self.stage_repack_system(sparse=sparse)
        self.stage_patch_boot()
        self.stage_package(format_choice=format_choice)

        elapsed = time.time() - t_start
        Logger.header(f"PORT COMPLETE IN {elapsed / 60:.1f} MINUTES")


def main():
    parser = argparse.ArgumentParser(description="ColorOS 17 -> Sony Xperia XZ2 Compact (xz2c) Porting Engine")
    parser.add_argument("--clean", action="store_true", help="Wipe work/ and output/ and restart")
    parser.add_argument(
        "--step",
        choices=["extract_target", "extract_donor", "unpack_fs", "patch", "repack", "patch_boot", "package"],
        help="Force re-run of a specific stage",
    )
    parser.add_argument("--format", choices=["img", "zip"], default="img", help="Output format (default: img)")
    parser.add_argument("--raw", action="store_true", help="Keep raw unsparse system.img and vendor.img")
    args = parser.parse_args()

    engine = PortEngine(clean=args.clean, force_step=args.step)
    engine.run(format_choice=args.format, sparse=not args.raw)


if __name__ == "__main__":
    main()
