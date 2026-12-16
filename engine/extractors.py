#!/usr/bin/env python3
"""
Zero-dependency firmware & filesystem extractors for ColorOS-XZ2C.
- Stream-extracts partitions from A/B OTA payload.bin inside an uncompressed ZIP
- Reconstructs A-only block OTA .new.dat.br + .transfer.list into raw ext4 .img
- Auto-detects EROFS vs ext4 and unpacks partitions cleanly on macOS
"""

import bz2
import lzma
import os
import shutil
import struct
import subprocess
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import List, Optional, Set, Tuple

from engine.ext4 import extract_ext4
from engine.logger import Logger

PAYLOAD_MAGIC = b"CrAU"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
BZ2_MAGIC = b"BZh"
XZ_MAGIC = b"\xfd7zXZ\x00"

OP_REPLACE = 0
OP_REPLACE_BZ = 1
OP_ZERO = 6
OP_DISCARD = 7
OP_REPLACE_XZ = 8
OP_REPLACE_ZSTD = 14
FULL_OPS = {OP_REPLACE, OP_REPLACE_BZ, OP_ZERO, OP_DISCARD, OP_REPLACE_XZ, OP_REPLACE_ZSTD}

BLOCK_SIZE = 4096
MB = 1024 * 1024


# ---------------------------------------------------------------------------
# Minimal pure-Python protobuf wire decoder for update_metadata.proto
# ---------------------------------------------------------------------------

def _read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def _iter_fields(buf: bytes):
    pos = 0
    end = len(buf)
    while pos < end:
        tag, pos = _read_varint(buf, pos)
        field = tag >> 3
        wire = tag & 7
        if wire == 0:
            val, pos = _read_varint(buf, pos)
        elif wire == 1:
            val = buf[pos : pos + 8]
            pos += 8
        elif wire == 2:
            ln, pos = _read_varint(buf, pos)
            val = buf[pos : pos + ln]
            pos += ln
        elif wire == 5:
            val = buf[pos : pos + 4]
            pos += 4
        else:
            raise ValueError(f"Unsupported protobuf wire type: {wire}")
        yield field, wire, val


def _parse_extent(buf: bytes) -> Tuple[int, int]:
    start_block = 0
    num_blocks = 0
    for f, w, v in _iter_fields(buf):
        if f == 1 and w == 0:
            start_block = v
        elif f == 2 and w == 0:
            num_blocks = v
    return start_block, num_blocks


def _parse_install_op(buf: bytes) -> dict:
    op = {"type": None, "data_offset": 0, "data_length": 0, "dst_extents": [], "has_src": False}
    for f, w, v in _iter_fields(buf):
        if f == 1 and w == 0:
            op["type"] = v
        elif f == 2 and w == 0:
            op["data_offset"] = v
        elif f == 3 and w == 0:
            op["data_length"] = v
        elif f == 4 and w == 2:
            op["has_src"] = True
        elif f == 6 and w == 2:
            op["dst_extents"].append(_parse_extent(v))
    return op


def _parse_partition_update(buf: bytes) -> dict:
    part = {"name": "", "size": 0, "operations": []}
    for f, w, v in _iter_fields(buf):
        if f == 1 and w == 2:
            part["name"] = v.decode("utf-8", errors="replace")
        elif f == 7 and w == 2:
            for inf, inw, inv in _iter_fields(v):
                if inf == 1 and inw == 0:
                    part["size"] = inv
        elif f == 8 and w == 2:
            part["operations"].append(_parse_install_op(v))
    return part


def _parse_manifest(buf: bytes) -> Tuple[int, List[dict]]:
    block_size = BLOCK_SIZE
    partitions = []
    for f, w, v in _iter_fields(buf):
        if f == 3 and w == 0:
            block_size = v
        elif f == 13 and w == 2:
            partitions.append(_parse_partition_update(v))
    return block_size, partitions


def _get_zip_entry_offset(zip_path: Path, entry_name: str) -> Tuple[int, int]:
    """Return (data_offset, file_size) for an uncompressed (STORED) entry inside a ZIP."""
    with zipfile.ZipFile(zip_path, "r") as z:
        info = z.getinfo(entry_name)
        if info.compress_type != zipfile.ZIP_STORED:
            raise RuntimeError(
                f"{entry_name} in {zip_path.name} is compressed (method={info.compress_type}); "
                "cannot stream directly by offset."
            )
        hdr_off = info.header_offset
        size = info.file_size
    with open(zip_path, "rb") as f:
        f.seek(hdr_off)
        lhdr = f.read(30)
        if lhdr[:4] != b"PK\x03\x04":
            raise RuntimeError(f"Invalid ZIP local file header at {hdr_off}")
        fname_len, extra_len = struct.unpack("<HH", lhdr[26:30])
        return hdr_off + 30 + fname_len + extra_len, size


def _zstd_decompress(data: bytes, zstd_bin: Path) -> bytes:
    res = subprocess.run([str(zstd_bin), "-dc", "--no-check"], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if res.returncode != 0:
        raise RuntimeError(f"zstd decompression failed: {res.stderr.decode('utf-8', 'replace')}")
    return res.stdout


def _decode_op_data(op_type: int, data: bytes, zstd_bin: Path) -> bytes:
    if op_type == OP_REPLACE:
        if data.startswith(ZSTD_MAGIC):
            return _zstd_decompress(data, zstd_bin)
        if data.startswith(BZ2_MAGIC):
            return bz2.decompress(data)
        if data.startswith(XZ_MAGIC):
            return lzma.decompress(data)
        return data
    if op_type == OP_REPLACE_BZ:
        return bz2.decompress(data)
    if op_type == OP_REPLACE_XZ:
        return lzma.decompress(data)
    if op_type == OP_REPLACE_ZSTD:
        return _zstd_decompress(data, zstd_bin)
    raise RuntimeError(f"Unsupported payload op type: {op_type}")


def extract_payload_from_zip(
    zip_path: Path,
    out_dir: Path,
    target_partitions: Optional[Set[str]] = None,
    zstd_bin: Optional[Path] = None,
) -> List[Path]:
    """Stream-extract selected partitions directly from payload.bin inside an OTA ZIP."""
    out_dir.mkdir(parents=True, exist_ok=True)
    zstd_exe = zstd_bin or Path(shutil.which("zstd") or "zstd")
    payload_offset, _ = _get_zip_entry_offset(zip_path, "payload.bin")

    targets = {p.lower() for p in target_partitions} if target_partitions else None
    extracted: List[Path] = []
    workers = min(8, os.cpu_count() or 4)

    with open(zip_path, "rb") as f:
        f.seek(payload_offset)
        magic = f.read(4)
        if magic != PAYLOAD_MAGIC:
            raise RuntimeError(f"Invalid payload.bin magic at offset {payload_offset}: {magic!r}")
        version, manifest_size = struct.unpack(">QQ", f.read(16))
        sig_size = struct.unpack(">I", f.read(4))[0] if version >= 2 else 0
        manifest_raw = f.read(manifest_size)
        f.read(sig_size)
        data_offset = f.tell()

        block_size, partitions = _parse_manifest(manifest_raw)
        Logger.info(f"Payload v{version}: {len(partitions)} partitions (block_size={block_size})")

        with ThreadPoolExecutor(max_workers=workers) as pool:
            for part in partitions:
                name = part["name"]
                if targets is not None and name.lower() not in targets:
                    continue

                out_img = out_dir / f"{name}.img"
                expected_size = part["size"]
                if out_img.exists() and expected_size and out_img.stat().st_size == expected_size:
                    Logger.info(f"  [=] Skipping {name}.img (already extracted: {expected_size / (1024**2):.1f} MB)")
                    extracted.append(out_img)
                    continue

                Logger.info(f"  [*] Extracting {name}.img ({expected_size / (1024**2):.1f} MB)...")
                for op in part["operations"]:
                    if op["has_src"] or op["type"] not in FULL_OPS:
                        raise RuntimeError(f"Partition {name} contains incremental op ({op['type']}); full OTA required.")

                with open(out_img, "wb") as out_f:
                    end = 0
                    pending = []
                    for op in part["operations"]:
                        for sb, nb in op["dst_extents"]:
                            end = max(end, (sb + nb) * block_size)
                        if op["type"] in (OP_ZERO, OP_DISCARD):
                            continue
                        f.seek(data_offset + op["data_offset"])
                        raw_chunk = f.read(op["data_length"])
                        fut = pool.submit(_decode_op_data, op["type"], raw_chunk, zstd_exe)
                        pending.append((op, fut))

                        if len(pending) >= workers * 2:
                            done_op, done_fut = pending.pop(0)
                            dec = done_fut.result()
                            pos = 0
                            for sb, nb in done_op["dst_extents"]:
                                sz = nb * block_size
                                out_f.seek(sb * block_size)
                                out_f.write(dec[pos : pos + sz].ljust(sz, b"\x00"))
                                pos += sz

                    for done_op, done_fut in pending:
                        dec = done_fut.result()
                        pos = 0
                        for sb, nb in done_op["dst_extents"]:
                            sz = nb * block_size
                            out_f.seek(sb * block_size)
                            out_f.write(dec[pos : pos + sz].ljust(sz, b"\x00"))
                            pos += sz

                    if expected_size > 0:
                        end = expected_size
                    out_f.truncate(end)

                extracted.append(out_img)
                Logger.success(f"  [+] Extracted {name}.img ({out_img.stat().st_size / (1024**2):.1f} MB)")

    return extracted


# ---------------------------------------------------------------------------
# A-only block OTA (.new.dat.br + .transfer.list) extractor
# ---------------------------------------------------------------------------

def _parse_rangeset(src: str) -> List[Tuple[int, int]]:
    vals = [int(x) for x in src.split(",")]
    if len(vals) != vals[0] + 1:
        raise ValueError(f"Invalid rangeset: {src}")
    return [(vals[i], vals[i + 1]) for i in range(1, len(vals), 2)]


def extract_sdat_br(zip_path: Path, part_name: str, out_img: Path, brotli_bin: Optional[Path] = None) -> Path:
    """Reconstruct raw ext4 image from <part_name>.transfer.list + <part_name>.new.dat.br inside ZIP."""
    brotli_exe = brotli_bin or Path(shutil.which("brotli") or "brotli")
    out_img.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(zip_path, "r") as z:
        tl_lines = z.read(f"{part_name}.transfer.list").decode("utf-8", errors="ignore").splitlines()
        tl_lines = [l.strip() for l in tl_lines if l.strip()]
        cmd_start = 4 if int(tl_lines[0]) >= 2 else 2
        commands = []
        max_block = 0
        for line in tl_lines[cmd_start:]:
            parts = line.split(" ")
            if parts[0] in ("new", "erase", "zero"):
                rngs = _parse_rangeset(parts[1])
                commands.append((parts[0], rngs))
                for _, e in rngs:
                    max_block = max(max_block, e)

        Logger.info(f"Reconstructing {part_name}.img ({max_block * BLOCK_SIZE / (1024**2):.1f} MB) via brotli...")
        with tempfile.TemporaryDirectory(prefix=f"sdat_{part_name}_", dir=str(out_img.parent)) as tmpdir:
            br_path = Path(tmpdir) / f"{part_name}.new.dat.br"
            with z.open(f"{part_name}.new.dat.br") as src, open(br_path, "wb") as dst:
                shutil.copyfileobj(src, dst, length=4 * MB)

            proc = subprocess.Popen([str(brotli_exe), "-dc", str(br_path)], stdout=subprocess.PIPE)
            try:
                tmp_img = Path(tmpdir) / f"{part_name}.img"
                with open(tmp_img, "wb") as out_f:
                    for cmd, rngs in commands:
                        if cmd != "new":
                            continue
                        for begin, end in rngs:
                            out_f.seek(begin * BLOCK_SIZE)
                            remaining = (end - begin) * BLOCK_SIZE
                            while remaining > 0:
                                chunk = proc.stdout.read(min(remaining, MB))
                                if not chunk:
                                    raise RuntimeError(f"Unexpected EOF in brotli stream for {part_name}")
                                out_f.write(chunk)
                                remaining -= len(chunk)
                    out_f.truncate(max_block * BLOCK_SIZE)

                proc.stdout.close()
                rc = proc.wait()
                if rc != 0:
                    raise RuntimeError(f"brotli -dc failed with exit code {rc}")
                os.replace(tmp_img, out_img)
            except Exception:
                proc.kill()
                proc.wait()
                raise

    Logger.success(f"Reconstructed {out_img.name} ({out_img.stat().st_size / (1024**2):.1f} MB)")
    return out_img


# ---------------------------------------------------------------------------
# Filesystem detection & unpacking
# ---------------------------------------------------------------------------

def detect_fs_type(img_path: Path) -> str:
    """Detect EROFS or ext4 from superblock magic."""
    with open(img_path, "rb") as f:
        f.seek(1024)
        erofs_magic = struct.unpack("<I", f.read(4))[0]
        if erofs_magic == 0xE0F5E1E2:
            return "erofs"
        f.seek(1080)
        ext4_magic = struct.unpack("<H", f.read(2))[0]
        if ext4_magic == 0xEF53:
            return "ext4"
    return "unknown"


def unpack_image(img_path: Path, out_dir: Path, bin_dir: Path) -> str:
    """Unpack an EROFS or ext4 partition image into out_dir."""
    if out_dir.exists():
        shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    fs_type = detect_fs_type(img_path)
    Logger.info(f"Unpacking {img_path.name} ({fs_type}) -> {out_dir}")

    if fs_type == "erofs":
        extract_erofs = bin_dir / "extract.erofs"
        for threads in ("4", "1"):
            cmd = [str(extract_erofs), "-i", str(img_path), "-x", "-o", str(out_dir), "-T", threads]
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if res.returncode == 0:
                return fs_type
            Logger.warn(f"extract.erofs (-T {threads}) returned {res.returncode} for {img_path.name}, retrying...")
            shutil.rmtree(out_dir, ignore_errors=True)
            out_dir.mkdir(parents=True, exist_ok=True)
        raise RuntimeError(f"extract.erofs failed for {img_path.name}: {res.stderr or res.stdout}")

    if fs_type == "ext4":
        ok = extract_ext4(str(img_path), str(out_dir), logger=Logger.warn)
        if ok:
            return fs_type
        raise RuntimeError(f"extract_ext4 failed for {img_path.name}")

    raise RuntimeError(f"Unknown filesystem in {img_path.name} (expected EROFS or ext4)")
