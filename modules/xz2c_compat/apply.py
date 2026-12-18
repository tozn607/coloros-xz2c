#!/usr/bin/env python3
"""
Sony Xperia XZ2 Compact (xz2c / sdm845) Compatibility Module (order=30)
1. ARMv8.2-A ISA audit & base substitution from xz2c LineageOS 22.2
2. 32-bit Bionic runtime preservation for xz2c's 32-bit vendor HALs
3. OPLUS binder monitor / audio / root symlink alignment
4. SELinux context & CIL alignment + diagnostic secilc check
5. Persistent early-init boot logger (/data/neva/boot.log)
"""

import hashlib
import lzma
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from engine.extractors import unpack_image
from engine.fs_utils import copy_tree_merge, patch_file_content
from engine.isa_check import audit_and_substitute


CORE_ELF_PATHS = [
    "bin/init",
    "bin/bootstrap/linker64",
    "bin/linker64",
    "bin/app_process64",
    "bin/servicemanager",
    "bin/hwservicemanager",
    "bin/surfaceflinger",
    "bin/netd",
    "bin/vold",
    "bin/lmkd",
    "lib64/libc.so",
    "lib64/bootstrap/libc.so",
    "lib64/libm.so",
    "lib64/bootstrap/libm.so",
    "lib64/libdl.so",
    "lib64/bootstrap/libdl.so",
    "lib64/libart.so",
    "lib64/libbinder.so",
    "lib64/libgui.so",
    "lib64/libui.so",
]


def _resolve_sar_root(fs_dir: Path) -> Path:
    base = fs_dir / "system"
    nested = base / "system"
    if nested.exists() and (nested / "system").is_dir():
        return nested
    return base


def _resolve_target_sys_inner(target_fs_dir: Path) -> Path:
    for cand in (
        target_fs_dir / "system" / "system" / "system",
        target_fs_dir / "system" / "system",
        target_fs_dir / "system",
    ):
        if (cand / "bin").is_dir() and (cand / "lib64").is_dir():
            return cand
    return target_fs_dir / "system" / "system"


def _drop_lines_containing(path: Path, needles):
    if not path.exists() or not path.is_file():
        return
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()
    filtered = [ln for ln in lines if not any(n in ln for n in needles)]
    if len(filtered) != len(lines):
        with open(path, "w", encoding="utf-8") as f:
            f.writelines(filtered)


def _read_uleb128(buf: bytes, pos: int):
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7


def _patch_dex_methods(dex_bytes: bytes, patches: dict[tuple[str, str], bytes], logger) -> tuple[bytes, list[tuple[str, str]]]:
    """
    Patch Dalvik bytecode of specific (class_descriptor, method_name) entries in a DEX buffer.
    Preserves outs_size/tries_size, pads remaining insns with NOPs, and updates DEX SHA-1 + Adler32.
    """
    if len(dex_bytes) < 112 or dex_bytes[:4] != b"dex\n":
        return dex_bytes, []

    data = bytearray(dex_bytes)
    (
        string_ids_size, string_ids_off,
        type_ids_size, type_ids_off,
        _proto_ids_size, _proto_ids_off,
        _field_ids_size, _field_ids_off,
        method_ids_size, method_ids_off,
        class_defs_size, class_defs_off,
    ) = struct.unpack_from("<IIIIIIIIIIII", data, 56)

    def get_string(idx: int) -> str:
        if idx >= string_ids_size:
            return ""
        str_off = struct.unpack_from("<I", data, string_ids_off + idx * 4)[0]
        _, p = _read_uleb128(data, str_off)
        end = data.find(b"\x00", p)
        return data[p:end].decode("utf-8", errors="ignore") if end != -1 else ""

    def get_type(idx: int) -> str:
        if idx >= type_ids_size:
            return ""
        s_idx = struct.unpack_from("<I", data, type_ids_off + idx * 4)[0]
        return get_string(s_idx)

    target_classes = {cls for (cls, _) in patches}
    applied = []

    for i in range(class_defs_size):
        c_off = class_defs_off + i * 32
        class_idx, _acc, _sup, _ifaces, _src, _ann, class_data_off, _sval = struct.unpack_from("<IIIIIIII", data, c_off)
        if class_data_off == 0:
            continue
        cls_desc = get_type(class_idx)
        if cls_desc not in target_classes:
            continue

        pos = class_data_off
        static_fields_sz, pos = _read_uleb128(data, pos)
        instance_fields_sz, pos = _read_uleb128(data, pos)
        direct_methods_sz, pos = _read_uleb128(data, pos)
        virtual_methods_sz, pos = _read_uleb128(data, pos)

        for _ in range(static_fields_sz + instance_fields_sz):
            _, pos = _read_uleb128(data, pos)
            _, pos = _read_uleb128(data, pos)

        for count in (direct_methods_sz, virtual_methods_sz):
            m_idx = 0
            for _ in range(count):
                delta, pos = _read_uleb128(data, pos)
                _, pos = _read_uleb128(data, pos)
                code_off, pos = _read_uleb128(data, pos)
                m_idx += delta
                if code_off == 0 or m_idx >= method_ids_size:
                    continue
                _c_idx, _p_idx, name_idx = struct.unpack_from("<HHI", data, method_ids_off + m_idx * 8)
                m_name = get_string(name_idx)
                key = (cls_desc, m_name)
                if key in patches:
                    spec = patches[key]
                    regs_sz, _ins, _outs, _tries, _dbg, insns_size = struct.unpack_from("<HHHHII", data, code_off)
                    ins_start = code_off + 16
                    if isinstance(spec, tuple) and len(spec) == 3 and spec[0] == "replace":
                        _, old_b, new_b = spec
                        ins_end = ins_start + insns_size * 2
                        ins_slice = bytes(data[ins_start:ins_end])
                        if len(old_b) == len(new_b) and ins_slice.count(old_b) == 1:
                            pos_in_ins = ins_slice.index(old_b)
                            data[ins_start + pos_in_ins:ins_start + pos_in_ins + len(new_b)] = new_b
                            applied.append(key)
                    elif isinstance(spec, tuple):
                        expected_prefix, new_prefix = spec
                        if insns_size * 2 >= len(expected_prefix) and len(expected_prefix) == len(new_prefix):
                            if data[ins_start:ins_start + len(expected_prefix)] == expected_prefix:
                                data[ins_start:ins_start + len(new_prefix)] = new_prefix
                                applied.append(key)
                    elif insns_size * 2 >= len(spec) and (regs_sz >= 1 or spec == b"\x0e\x00"):
                        padded = spec + b"\x00" * (insns_size * 2 - len(spec))
                        if data[ins_start:ins_start + len(padded)] != padded:
                            data[ins_start:ins_start + len(padded)] = padded
                        applied.append(key)

    if applied:
        sig = hashlib.sha1(data[32:]).digest()
        data[12:32] = sig
        cksum = zlib.adler32(data[12:]) & 0xFFFFFFFF
        struct.pack_into("<I", data, 8, cksum)
        return bytes(data), applied
    return dex_bytes, []


def _patch_jar_methods(jar_path: Path, patches: dict, logger):
    """Patch Dalvik bytecode methods inside a framework JAR while preserving 4-byte ZIP_STORED alignment."""
    if not jar_path.exists():
        return

    total_applied = []
    tmp_jar = jar_path.with_suffix(".jar.tmp")
    with zipfile.ZipFile(jar_path, "r") as zin, zipfile.ZipFile(tmp_jar, "w") as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            if info.filename.startswith("classes") and info.filename.endswith(".dex"):
                new_dex, applied = _patch_dex_methods(raw, patches, logger)
                raw = new_dex
                total_applied.extend(applied)
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            if info.compress_type == zipfile.ZIP_STORED:
                cur_off = zout.fp.tell()
                header_len = 30 + len(info.filename.encode("utf-8"))
                pad = (4 - ((cur_off + header_len) % 4)) % 4
                zi.extra = b"\x00" * pad
            else:
                zi.extra = b""
            zout.writestr(zi, raw)

    # Verify 4-byte alignment of all ZIP_STORED entries
    with open(tmp_jar, "rb") as f:
        with zipfile.ZipFile(f, "r") as zchk:
            for info in zchk.infolist():
                if info.compress_type == zipfile.ZIP_STORED:
                    f.seek(info.header_offset + 26)
                    fn_len, ex_len = struct.unpack("<HH", f.read(4))
                    data_off = info.header_offset + 30 + fn_len + ex_len
                    if data_off % 4 != 0:
                        raise RuntimeError(f"Unaligned ZIP_STORED entry {info.filename} at {data_off}")

    shutil.move(str(tmp_jar), str(jar_path))
    jar_path.with_name(jar_path.name + ".fsv_meta").unlink(missing_ok=True)
    if total_applied:
        names = ", ".join(f"{c.split('/')[-1][:-1]}.{m}" for c, m in total_applied)
        logger.info(f"  [+] Patched {len(total_applied)} method(s) in {jar_path.name}: {names}")


def _patch_oplus_services_jar(sys_inner: Path, logger):
    """Patch OPLUS framework hooks in /system/framework/oplus-services.jar."""
    # Dalvik opcodes:
    #   0e 00       = return-void
    #   12 00 0f 00 = const/4 v0, 0; return v0
    #   12 10 0f 00 = const/4 v0, 1; return v0
    patches = {
        ("Lcom/android/server/OplusBatteryServiceFeature;", "connectIChargerService"): bytes.fromhex("0e00"),
        ("Lcom/android/server/OplusBatteryServiceFeature;", "getPsyBatteryNotify"): bytes.fromhex("12000f00"),
        ("Lcom/android/server/OplusBatteryServiceFeature;", "getNodeData"): bytes.fromhex("12100f00"),
        ("Lcom/android/server/OplusBatteryService;", "getDataFromHalByOldInterface"): bytes.fromhex("0e00"),
        ("Lcom/android/server/OplusBatteryService;", "getBroadcastDataFromHal"): bytes.fromhex("0e00"),
        ("Lcom/android/server/OplusBatteryService;", "getDataFromHalByUpdate"): bytes.fromhex("0e00"),
        ("Lcom/android/server/LedExtImpl;", "isIgnoreUpdateLights"): bytes.fromhex("12000f00"),
        ("Lcom/android/server/theia/TheiaUtil;", "notePowerkeyProcessStagePoint"): bytes.fromhex("0e00"),
        ("Lcom/android/server/theia/TheiaUtil;", "notePowerkeyProcessEvent"): bytes.fromhex("0e00"),
        ("Lcom/android/server/app/features/GameGpuControlPanel;", "onBootCompleted"): bytes.fromhex("0e00"),
        ("Lcom/android/server/am/AppErrorsExtImpl;", "notifyZygoteProcessAppCrashed"): bytes.fromhex("0e00"),
        ("Lcom/android/server/display/color/ColorDisplayServiceExtImpl;", "setColorModeExt"): bytes.fromhex("0e00"),
        ("Lcom/android/server/display/color/feature/OplusFeatureColorMode;", "updateColorMode"): bytes.fromhex("0e00"),
        # Normalize ColorOS 0..8191 perceptual OLED brightness to [0.016f, 1.0f] with gamma 2.0
        # for XZ2c's linear LCD / SDM845 HWC 2.3 (preserves -1.0f OFF, 0.0f, NaN, and <= 1.0f):
        #   const v0, 0x3f800000          # 1.0f
        #   cmpl-float v1, v4, v0
        #   if-lez v1, +20                # -> return v4
        #   const v1, 0x45fff800          # 8191.0f
        #   div-float/2addr v4, v1
        #   cmpl-float v1, v4, v0
        #   if-lez v1, +3                 # -> mul-float/2addr v4, v4
        #   move v4, v0                   # clamp to 1.0f
        #   mul-float/2addr v4, v4        # gamma 2.0 curve
        #   const v0, 0x3c83126f          # 0.016f min LCD backlight
        #   cmpg-float v1, v4, v0
        #   if-gez v1, +3                 # -> return v4
        #   move v4, v0                   # clamp floor to 0.016f
        #   return v4
        ("Lcom/android/server/display/LocalDisplayDeviceExtImpl;", "getBacklightFromBrightness"): bytes.fromhex(
            "14000000803f"
            "2d010400"
            "3d011400"
            "140100f8ff45"
            "c914"
            "2d010400"
            "3d010300"
            "0104"
            "c844"
            "14006f12833c"
            "2e010400"
            "3b010300"
            "0104"
            "0f04"
        ),
    }
    _patch_jar_methods(sys_inner / "framework" / "oplus-services.jar", patches, logger)


def _patch_oplus_wifi_service_jar(sys_inner: Path, logger):
    """Silence OplusWifiServiceImpl.notifyBatteryInfoChanged logcat spam."""
    patches = {
        ("Lcom/oplus/server/wifi/OplusWifiServiceImpl;", "notifyBatteryInfoChanged"): bytes.fromhex("0e00"),
    }
    _patch_jar_methods(sys_inner / "system_ext" / "framework" / "oplus-wifi-service.jar", patches, logger)


def _patch_framework_jar(sys_inner: Path, logger):
    """Stub PerformanceManager.getPerformanceService() -> null and allow ONE_SHOT pickup sensor via registerListener."""
    patches = {
        ("Landroid/os/PerformanceManager;", "getPerformanceService"): bytes.fromhex("12001100"),
        ("Landroid/hardware/SystemSensorManager;", "registerListenerImpl"): (
            "replace",
            bytes.fromhex("0a06122733760a001a06"),
            bytes.fromhex("0a06127733760a001a06"),
        ),
        ("Landroid/hardware/SystemSensorManager;", "unregisterListenerImpl"): (
            "replace",
            bytes.fromhex("0a001221331003000e00"),
            bytes.fromhex("0a001271331003000e00"),
        ),
    }
    _patch_jar_methods(sys_inner / "framework" / "framework.jar", patches, logger)


def _patch_oplus_framework_jar(sys_inner: Path, logger):
    """Stub missing OplusFaceManager HAL lookups in oplus-framework.jar to stop SystemUI NPE log spam."""
    patches = {
        ("Landroid/hardware/face/OplusFaceManager$1;", "create"): bytes.fromhex("12001100"),
        ("Landroid/hardware/face/OplusFaceManager;", "getLockoutAttemptDeadline"): bytes.fromhex("160000001000"),
    }
    _patch_jar_methods(sys_inner / "framework" / "oplus-framework.jar", patches, logger)


def _dex_resolve(dex: bytes, types=(), methods=(), fields=()):
    """Resolve type, method, and field indices by descriptor/name/proto in a DEX buffer."""
    str_off = struct.unpack_from("<I", dex, 60)[0]
    typ_sz, typ_off = struct.unpack_from("<II", dex, 64)
    pro_off = struct.unpack_from("<I", dex, 76)[0]
    fld_sz, fld_off = struct.unpack_from("<II", dex, 80)
    met_sz, met_off = struct.unpack_from("<II", dex, 88)

    def gs(idx):
        off = struct.unpack_from("<I", dex, str_off + idx * 4)[0]
        _, pos = _read_uleb128(dex, off)
        return dex[pos:dex.index(b"\x00", pos)].decode("utf-8", "replace")

    def gt(idx):
        return gs(struct.unpack_from("<I", dex, typ_off + idx * 4)[0])

    def gp(idx):
        _, ret_idx, params_off = struct.unpack_from("<III", dex, pro_off + idx * 12)
        params = []
        if params_off:
            cnt = struct.unpack_from("<I", dex, params_off)[0]
            for k in range(cnt):
                params.append(gt(struct.unpack_from("<H", dex, params_off + 4 + k * 2)[0]))
        return f"({''.join(params)}){gt(ret_idx)}"

    t_map = {t: None for t in types}
    if t_map:
        for i in range(typ_sz):
            name = gt(i)
            if name in t_map:
                t_map[name] = i

    m_map = {m: None for m in methods}
    if m_map:
        for i in range(met_sz):
            c_idx, p_idx, n_idx = struct.unpack_from("<HHI", dex, met_off + i * 8)
            key = (gt(c_idx), gs(n_idx), gp(p_idx))
            if key in m_map:
                m_map[key] = i

    f_map = {f: None for f in fields}
    if f_map:
        for i in range(fld_sz):
            c_idx, ft_idx, n_idx = struct.unpack_from("<HHI", dex, fld_off + i * 8)
            key = (gt(c_idx), gs(n_idx), gt(ft_idx))
            if key in f_map:
                f_map[key] = i

    return t_map, m_map, f_map


def _patch_raise_to_wake(sys_inner: Path, logger):
    """Port Raise to Wake to XZ2c by bridging Oplus pickup/tilt (0x1004b, 22) -> SOMC pickup_gesture (25)."""
    fw_jar = sys_inner / "framework" / "framework.jar"
    if fw_jar.exists():
        with zipfile.ZipFile(fw_jar, "r") as zf:
            if "classes2.dex" in zf.namelist():
                dex2 = zf.read("classes2.dex")
                t_map, m_map, _ = _dex_resolve(
                    dex2,
                    types=("Ljava/util/ArrayList;", "Landroid/hardware/Sensor;"),
                    methods=(
                        ("Landroid/hardware/SensorManager;", "getFullSensorList", "()Ljava/util/List;"),
                        ("Ljava/util/ArrayList;", "<init>", "()V"),
                        ("Ljava/util/List;", "iterator", "()Ljava/util/Iterator;"),
                        ("Ljava/util/Iterator;", "hasNext", "()Z"),
                        ("Ljava/util/Iterator;", "next", "()Ljava/lang/Object;"),
                        ("Landroid/hardware/Sensor;", "getType", "()I"),
                        ("Ljava/util/List;", "add", "(Ljava/lang/Object;)Z"),
                        ("Ljava/util/Collections;", "unmodifiableList", "(Ljava/util/List;)Ljava/util/List;"),
                    ),
                )
                if all(v is not None for v in (*t_map.values(), *m_map.values())):
                    units = [
                        0x0014, 0x004b, 0x0001,                     # const v0, 0x1004b (Oplus pickup)
                        0x7032, 0x0004,                             # if-eq v0, v7, +4 -> @7 (remap to 25)
                        0x0013, 22,                                 # const/16 v0, 22 (TYPE_TILT_DETECTOR)
                        0x7033, 0x0004,                             # if-ne v0, v7, +4 -> @11
                        0x0713, 25,                                 # const/16 v7, 25 (TYPE_PICK_UP_GESTURE)
                        0x106e, m_map[("Landroid/hardware/SensorManager;", "getFullSensorList", "()Ljava/util/List;")], 0x0006,
                        0x000c,                                     # move-result-object v0
                        0xf112,                                     # const/4 v1, -1
                        0x1733, 0x0003,                             # if-ne v7, v1, +3 -> @15
                        0x0011,                                     # return-object v0
                        0x0122, t_map["Ljava/util/ArrayList;"],     # new-instance v1, ArrayList
                        0x1070, m_map[("Ljava/util/ArrayList;", "<init>", "()V")], 0x0001,
                        0x1072, m_map[("Ljava/util/List;", "iterator", "()Ljava/util/Iterator;")], 0x0000,
                        0x020c,                                     # move-result-object v2
                        0x1072, m_map[("Ljava/util/Iterator;", "hasNext", "()Z")], 0x0002,
                        0x030a,                                     # move-result v3
                        0x0338, 0x0012,                             # if-eqz v3, +18 -> @46
                        0x1072, m_map[("Ljava/util/Iterator;", "next", "()Ljava/lang/Object;")], 0x0002,
                        0x030c,                                     # move-result-object v3
                        0x031f, t_map["Landroid/hardware/Sensor;"],   # check-cast v3, Sensor
                        0x106e, m_map[("Landroid/hardware/Sensor;", "getType", "()I")], 0x0003,
                        0x040a,                                     # move-result v4
                        0x7433, 0x0005,                             # if-ne v4, v7, +5 -> @45
                        0x2072, m_map[("Ljava/util/List;", "add", "(Ljava/lang/Object;)Z")], 0x0031,
                        0xeb28,                                     # goto -21 -> @24
                        0x1071, m_map[("Ljava/util/Collections;", "unmodifiableList", "(Ljava/util/List;)Ljava/util/List;")], 0x0001,
                        0x010c,                                     # move-result-object v1
                        0x0111,                                     # return-object v1
                    ]
                    units.extend([0x0000] * (66 - len(units)))       # pad up to catch_all_addr=66
                    units.extend([0x000d, 0x0027, 0x0000])          # move-exception v0; throw v0
                    code_fw = struct.pack(f"<{len(units)}H", *units)
                    _patch_jar_methods(
                        fw_jar,
                        {("Landroid/hardware/SensorManager;", "getSensorList"): code_fw},
                        logger,
                    )
                else:
                    logger.warn("  [!] Missing DEX symbols in framework.jar for SensorManager.getSensorList; skipping raise-to-wake remap.")

    oplus_fw_jar = sys_inner / "framework" / "oplus-framework.jar"
    if oplus_fw_jar.exists():
        with zipfile.ZipFile(oplus_fw_jar, "r") as zf:
            if "classes.dex" in zf.namelist():
                dex1 = zf.read("classes.dex")
                _, m_map, f_map = _dex_resolve(
                    dex1,
                    methods=(("Landroid/hardware/Sensor;", "getType", "()I"),),
                    fields=(("Landroid/hardware/SensorEvent;", "values", "[F"),),
                )
                if all(v is not None for v in (*m_map.values(), *f_map.values())):
                    units = [
                        0x0938, 0x0016,                             # if-eqz v9, +22 -> @22
                        0x0a38, 0x0014,                             # if-eqz v10, +20 -> @22
                        0x106e, m_map[("Landroid/hardware/Sensor;", "getType", "()I")], 0x0009,
                        0x000a,                                     # move-result v0
                        0x0113, 25,                                 # const/16 v1, 25 (TYPE_PICK_UP_GESTURE)
                        0x1033, 0x000c,                             # if-ne v0, v1, +12 -> @22
                        0xa054, f_map[("Landroid/hardware/SensorEvent;", "values", "[F")],
                        0x0038, 0x0008,                             # if-eqz v0, +8 -> @22
                        0x0121,                                     # array-length v1, v0
                        0x013d, 0x0005,                             # if-lez v1, +5 -> @22
                        0x0112,                                     # const/4 v1, 0
                        0x014b, 0x0100,                             # aput v1, v0, v1 (values[0] = 0.0f)
                        0x000e,                                     # return-void
                    ]
                    units.extend([0x0000] * (0x8a - len(units)))    # pad up to catch Exception handler at 0x8a
                    units.extend([0x000d, 0x000e])                  # move-exception v0; return-void
                    code_ofw = struct.pack(f"<{len(units)}H", *units)
                    _patch_jar_methods(
                        oplus_fw_jar,
                        {("Landroid/hardware/SystemSensorManagerExtImpl$StaticExtImpl;", "injectForSmartOrientation"): code_ofw},
                        logger,
                    )
                else:
                    logger.warn("  [!] Missing DEX symbols in oplus-framework.jar for injectForSmartOrientation; skipping.")


def _patch_services_jar(sys_inner: Path, logger):
    """Patch services.jar: no-op FRP lock and rethrow SoundTriggerHal init failure instead of looping forever."""
    patches = {
        ("Lcom/android/server/locksettings/LockSettingsService;", "enforceFrpNotActive"): bytes.fromhex("0e00"),
        ("Lcom/android/server/soundtrigger_middleware/SoundTriggerModule;", "attachToHal"): (
            "replace",
            bytes.fromhex("0d001a028e5171308418210028de"),
            bytes.fromhex("0d002700000000000000000028de"),
        ),
    }
    _patch_jar_methods(sys_inner / "framework" / "services.jar", patches, logger)


def _patch_service_connectivity_jar(jar_path: Path, logger):
    """Gate Android 16/17-only BpfNetMaps entries in service-connectivity.jar for Linux 4.9 netd.o."""
    cls_bpf = "Landroid/net/connectivity/com/android/server/BpfNetMaps;"
    cls_dep = "Landroid/net/connectivity/com/android/server/BpfNetMaps$Dependencies;"
    cls_lne = "Landroid/net/connectivity/com/android/server/connectivity/LocalNetEventListener;"
    cls_lne_dep = "Landroid/net/connectivity/com/android/server/connectivity/LocalNetEventListener$Dependencies;"
    ret_false = bytes.fromhex("12000f00")
    ret_void = bytes.fromhex("0e00")
    patches = {
        (cls_bpf, "initBpfMaps"): (
            "replace",
            bytes.fromhex("7100220b00000a0038009f00"),
            bytes.fromhex("0e0000000000000000000000"),
        ),
        (cls_bpf, "isL4sSupported"): ret_false,
        (cls_bpf, "isAccessLocalNetworkPermissionEnabled"): ret_false,
        (cls_bpf, "isLocalNetMetricsEnabled"): ret_false,
        (cls_bpf, "isLoopbackAccessMetricsEnabled"): ret_false,
        (cls_bpf, "isPermissionPropagationEnabled"): ret_false,
        (cls_bpf, "isUidMigrationEnabled"): ret_false,
        (cls_bpf, "getChunkPermForUid"): ret_false,
        (cls_dep, "isAccessLocalNetworkPermissionEnabled"): ret_false,
        (cls_lne_dep, "getFileDescriptor"): bytes.fromhex("12001100"),
        (cls_lne, "start"): ret_void,
        (cls_lne, "consumeEvents"): ret_false,
    }
    for m_name in (
        "addUidToLocalNetBlockMap",
        "removeUidFromLocalNetBlockMap",
        "addLocalNetAccess",
        "removeLocalNetAccess",
        "addLocalNetUidAccess",
        "removeLocalNetUidAccess",
        "addLocalNetUidHostAccess",
        "removeLocalNetHostAllowlistForInterface",
        "updateLocalNetAccessMap",
        "updateLocalNetUidHostAllowlistMap",
        "incrementLnpGenerationId",
        "setL4sEnabled",
        "setChunkPermListForUids",
        "dumpL4sEnabledConfig",
        "dumpLocalNetNoteOpsConfig",
        "dumpLoopbackAccessMetricsConfig",
        "dumpLoopbackChecksConfig",
        "dumpPermissionPropagationConfig",
        "dumpUidMigrationConfig",
    ):
        patches[(cls_bpf, m_name)] = ret_void
    _patch_jar_methods(jar_path, patches, logger)


def _patch_oplus_bindermonitor(sys_inner: Path, logger):
    so_path = sys_inner / "system_ext" / "lib64" / "liboplusbindermonitor.so"
    if not so_path.exists():
        return
    old = bytes.fromhex("D40000B500088052")
    new = bytes.fromhex("D40000B500078052")
    data = so_path.read_bytes()
    if old in data:
        so_path.write_bytes(data.replace(old, new))
        logger.info("  [+] Applied OPLUS liboplusbindermonitor.so hexpatch")


def _patch_elf_symbol_ret0(so_path: Path, sym_name: str, logger, label: str = None) -> bool:
    """Patch an exported ELF32/ELF64 symbol in-place to immediately return 0."""
    if not so_path.exists():
        return False
    data = bytearray(so_path.read_bytes())
    if len(data) < 64 or data[:4] != b"\x7fELF":
        logger.warn(f"  [!] Skipping non-ELF {so_path.name}")
        return False

    ei_class = data[4]
    patched = False
    if ei_class == 2:
        e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 54)
        phdrs = [struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * e_phentsize) for i in range(e_phnum)]
        shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        for sh in shdrs:
            if sh[1] not in (2, 11):  # SHT_SYMTAB or SHT_DYNSYM
                continue
            strtab = shdrs[sh[6]]
            strs = data[strtab[4]:strtab[4] + strtab[5]]
            for off in range(sh[4], sh[4] + sh[5], sh[9]):
                st_name, _, _, _, st_val, _ = struct.unpack_from("<IBBHQQ", data, off)
                if st_val == 0:
                    continue
                end = strs.find(b"\x00", st_name)
                name = strs[st_name:end].decode("utf-8", errors="ignore") if end != -1 else ""
                if name == sym_name:
                    for p_type, _, p_off, p_vaddr, _, p_filesz, _, _ in phdrs:
                        if p_type == 1 and p_vaddr <= st_val < p_vaddr + p_filesz:
                            foff = p_off + (st_val - p_vaddr)
                            data[foff:foff + 8] = bytes.fromhex("00008052c0035fd6")  # mov w0, #0; ret
                            patched = True
                            break
                    break
            if patched:
                break
        if not patched and e_shstrndx < len(shdrs):
            shstr = shdrs[e_shstrndx]
            shstrs = data[shstr[4]:shstr[4] + shstr[5]]
            for sh in shdrs:
                end = shstrs.find(b"\x00", sh[0])
                sname = shstrs[sh[0]:end].decode("utf-8", errors="ignore") if end != -1 else ""
                if sname != ".gnu_debugdata":
                    continue
                try:
                    dbg = lzma.decompress(bytes(data[sh[4]:sh[4] + sh[5]]))
                except Exception:
                    break
                if len(dbg) < 64 or dbg[:4] != b"\x7fELF":
                    break
                d_shoff = struct.unpack_from("<Q", dbg, 40)[0]
                d_shentsize, d_shnum = struct.unpack_from("<HH", dbg, 58)
                d_shdrs = [struct.unpack_from("<IIQQQQIIQQ", dbg, d_shoff + i * d_shentsize) for i in range(d_shnum)]
                for dsh in d_shdrs:
                    if dsh[1] != 2 or not dsh[9]:  # SHT_SYMTAB
                        continue
                    dstr = d_shdrs[dsh[6]]
                    dstrs = dbg[dstr[4]:dstr[4] + dstr[5]]
                    for off in range(dsh[4], dsh[4] + dsh[5], dsh[9]):
                        st_name, _, _, _, st_val, _ = struct.unpack_from("<IBBHQQ", dbg, off)
                        if st_val == 0:
                            continue
                        end = dstrs.find(b"\x00", st_name)
                        name = dstrs[st_name:end].decode("utf-8", errors="ignore") if end != -1 else ""
                        if name == sym_name:
                            for p_type, _, p_off, p_vaddr, _, p_filesz, _, _ in phdrs:
                                if p_type == 1 and p_vaddr <= st_val < p_vaddr + p_filesz:
                                    foff = p_off + (st_val - p_vaddr)
                                    data[foff:foff + 8] = bytes.fromhex("00008052c0035fd6")  # mov w0, #0; ret
                                    patched = True
                                    break
                            break
                    if patched:
                        break
                break
    elif ei_class == 1:
        e_phoff, e_shoff = struct.unpack_from("<II", data, 28)
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 42)
        phdrs = [struct.unpack_from("<IIIIIIII", data, e_phoff + i * e_phentsize) for i in range(e_phnum)]
        shdrs = [struct.unpack_from("<IIIIIIIIII", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        for sh in shdrs:
            if sh[1] not in (2, 11):  # SHT_SYMTAB or SHT_DYNSYM
                continue
            strtab = shdrs[sh[6]]
            strs = data[strtab[4]:strtab[4] + strtab[5]]
            for off in range(sh[4], sh[4] + sh[5], sh[9]):
                st_name, st_val, _, _, _, _ = struct.unpack_from("<IIIBBH", data, off)
                if st_val == 0:
                    continue
                end = strs.find(b"\x00", st_name)
                name = strs[st_name:end].decode("utf-8", errors="ignore") if end != -1 else ""
                if name == sym_name:
                    is_thumb = bool(st_val & 1)
                    va = st_val & ~1
                    for p_type, p_off, p_vaddr, _, p_filesz, _, _, _ in phdrs:
                        if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
                            foff = p_off + (va - p_vaddr)
                            stub = bytes.fromhex("00207047" if is_thumb else "0000a0e31eff2fe1")
                            data[foff:foff + len(stub)] = stub
                            patched = True
                            break
                    break
            if patched:
                break
        if not patched and e_shstrndx < len(shdrs):
            shstr = shdrs[e_shstrndx]
            shstrs = data[shstr[4]:shstr[4] + shstr[5]]
            for sh in shdrs:
                end = shstrs.find(b"\x00", sh[0])
                sname = shstrs[sh[0]:end].decode("utf-8", errors="ignore") if end != -1 else ""
                if sname != ".gnu_debugdata":
                    continue
                try:
                    dbg = lzma.decompress(bytes(data[sh[4]:sh[4] + sh[5]]))
                except Exception:
                    break
                if len(dbg) < 52 or dbg[:4] != b"\x7fELF":
                    break
                d_shoff = struct.unpack_from("<I", dbg, 32)[0]
                d_shentsize, d_shnum = struct.unpack_from("<HH", dbg, 46)
                d_shdrs = [struct.unpack_from("<IIIIIIIIII", dbg, d_shoff + i * d_shentsize) for i in range(d_shnum)]
                for dsh in d_shdrs:
                    if dsh[1] != 2 or not dsh[9]:  # SHT_SYMTAB
                        continue
                    dstr = d_shdrs[dsh[6]]
                    dstrs = dbg[dstr[4]:dstr[4] + dstr[5]]
                    for off in range(dsh[4], dsh[4] + dsh[5], dsh[9]):
                        st_name, st_val, _, _, _, _ = struct.unpack_from("<IIIBBH", dbg, off)
                        if st_val == 0:
                            continue
                        end = dstrs.find(b"\x00", st_name)
                        name = dstrs[st_name:end].decode("utf-8", errors="ignore") if end != -1 else ""
                        if name == sym_name:
                            is_thumb = bool(st_val & 1)
                            va = st_val & ~1
                            for p_type, p_off, p_vaddr, _, p_filesz, _, _, _ in phdrs:
                                if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
                                    foff = p_off + (va - p_vaddr)
                                    stub = bytes.fromhex("00207047" if is_thumb else "0000a0e31eff2fe1")
                                    data[foff:foff + len(stub)] = stub
                                    patched = True
                                    break
                            break
                    if patched:
                        break
                break

    if patched:
        so_path.write_bytes(data)
        logger.info(f"  [+] Patched {label or sym_name} -> return 0 in {so_path.name}")
    return patched


def _patch_libdmabufheap(sys_inner: Path, logger):
    """No-op BufferAllocator::DmabufSetName so it returns 0 without calling DMA_BUF_SET_NAME_B."""
    sym_name = "_ZN15BufferAllocator13DmabufSetNameEjRKNSt3__112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE"
    for rel_path in ("lib64/libdmabufheap.so", "lib/libdmabufheap.so"):
        so_path = sys_inner / rel_path
        if so_path.exists() and not _patch_elf_symbol_ret0(so_path, sym_name, logger, "BufferAllocator::DmabufSetName"):
            logger.warn(f"  [!] Could not find DmabufSetName symbol in {rel_path}")


def _patch_libcutils_ashmem(sys_inner: Path, logger):
    """Force /dev/ashmem instead of memfd (F_SEAL_FUTURE_WRITE unsupported on Linux 4.9)."""
    for rel_path in ("lib64/libcutils.so", "lib/libcutils.so"):
        so_path = sys_inner / rel_path
        if so_path.exists() and not so_path.is_symlink():
            _patch_elf_symbol_ret0(so_path, "_Z9use_memfdv", logger, f"{rel_path} (use_memfd)")
            _patch_elf_symbol_ret0(so_path, "_ZL11__use_memfdv", logger, f"{rel_path} (__use_memfd)")


def _patch_libhwui_memfd_seal(sys_inner: Path, logger):
    """Strip F_SEAL_FUTURE_WRITE (0x10 -> 0x06) in Bitmap_writeToParcel for Linux 4.9."""
    specs = {
        "lib64/libhwui.so": (
            bytes.fromhex("7f030072c8028052c9008052218180522211881a"),
            bytes.fromhex("7f030072c8008052c9008052218180522211881a"),
        ),
        "lib/libhwui.so": (
            bytes.fromhex("079916223c98002940f2094118bf0622"),
            bytes.fromhex("079906223c98002940f2094118bf0622"),
        ),
    }
    for rel_path, (old_b, new_b) in specs.items():
        so_path = sys_inner / rel_path
        if not so_path.exists() or so_path.is_symlink():
            continue
        data = so_path.read_bytes()
        hits = data.count(old_b)
        if hits == 1:
            so_path.write_bytes(data.replace(old_b, new_b, 1))
            logger.info(f"  [+] Stripped F_SEAL_FUTURE_WRITE in {rel_path} (Bitmap_writeToParcel)")
        elif new_b in data:
            logger.info(f"  [*] {rel_path} already has F_SEAL_FUTURE_WRITE stripped")
        else:
            logger.warn(f"  [!] Expected 1 F_SEAL_FUTURE_WRITE site in {rel_path}, found {hits}")


def _patch_libprocessgroup_setup(sys_inner: Path, logger):
    """Strip Linux 6.x cpuset_v2_mode mount option from libprocessgroup_setup.so for Linux 4.9 cgroup v1."""
    old = b",noprefix,cpuset_v2_mode\x00"
    new = b",noprefix" + b"\x00" * 16
    assert len(old) == len(new)
    for rel_path in ("lib64/libprocessgroup_setup.so", "lib/libprocessgroup_setup.so"):
        so_path = sys_inner / rel_path
        if not so_path.exists() or so_path.is_symlink():
            continue
        data = so_path.read_bytes()
        if old in data:
            so_path.write_bytes(data.replace(old, new))
            logger.info(f"  [+] Stripped cpuset_v2_mode from {rel_path}")


def _patch_libui_gralloc2(sys_inner: Path, logger):
    """Bypass API > 35 Gralloc4+ gate in libui.so so Gralloc 2.1 mapper works on xz2c."""
    specs = {
        "lib64/libui.so": [
            (bytes.fromhex("f9b200941f8c0071ac050054"), bytes.fromhex("f9b200941f8c00711f2003d5")),
            (bytes.fromhex("2fb000941f8c0071ac030054"), bytes.fromhex("2fb000941f8c00711f2003d5")),
            (bytes.fromhex("b82400941f8c00716c000054"), bytes.fromhex("b82400941f8c00711f2003d5")),
        ],
        "lib/libui.so": [
            (bytes.fromhex("24f03eea23281bdc"), bytes.fromhex("24f03eea232800bf")),
            (bytes.fromhex("07f0feed232803dc"), bytes.fromhex("07f0feed232800bf")),
        ],
    }
    for rel_path, pairs in specs.items():
        so_path = sys_inner / rel_path
        if not so_path.exists() or so_path.is_symlink():
            continue
        data = so_path.read_bytes()
        patched = 0
        for old_b, new_b in pairs:
            assert len(old_b) == len(new_b)
            if new_b in data and old_b not in data:
                continue
            hits = data.count(old_b)
            assert hits == 1, f"Expected 1 occurrence of {old_b.hex()} in {rel_path}, found {hits}"
            data = data.replace(old_b, new_b, 1)
            patched += 1
        if patched:
            so_path.write_bytes(data)
            logger.info(f"  [+] Bypassed API>35 gralloc4+ gate ({patched} site(s)) in {rel_path}")


def _patch_gpuservice_ebpf(sys_inner: Path, logger):
    """No-op GpuWorkeBPF::initialize() and GpuWork::initialize() for Linux 4.9 (no gpu_work eBPF maps)."""
    sym_name = "_ZN7android11GpuWorkeBPF10initializeEv"
    for rel_path in ("system_ext/lib64/libgpuserviceextimpl.so", "system_ext/lib/libgpuserviceextimpl.so"):
        _patch_elf_symbol_ret0(sys_inner / rel_path, sym_name, logger, "android::GpuWorkeBPF::initialize")

    gpuwork_sym = "_ZN7android7gpuwork7GpuWork10initializeEv"
    for rel_path in ("lib64/libgpuwork.so", "lib/libgpuwork.so"):
        _patch_elf_symbol_ret0(sys_inner / rel_path, gpuwork_sym, logger, "android::gpuwork::GpuWork::initialize")


def _patch_metadata_tmpfs(sys_inner: Path, logger):
    """Mount tmpfs on /metadata in early-init so aconfigd, apexd, and vold have writable /metadata."""
    init_rc = sys_inner / "etc" / "init" / "hw" / "init.rc"
    if not init_rc.exists():
        return
    txt = init_rc.read_text(encoding="utf-8", errors="ignore")
    if "mount tmpfs tmpfs /metadata" in txt:
        return
    anchor = "    restorecon /metadata\n"
    assert anchor in txt, "Expected '    restorecon /metadata' in /system/etc/init/hw/init.rc"
    txt = txt.replace(
        anchor,
        "    # xz2c has no /metadata partition; mount tmpfs for aconfigd/apexd/vold\n"
        "    mount tmpfs tmpfs /metadata nosuid nodev mode=0755,uid=0,gid=0\n"
        + anchor,
        1,
    )
    init_rc.write_text(txt, encoding="utf-8")
    logger.info("  [+] Patched /system/etc/init/hw/init.rc to mount tmpfs on /metadata in early-init")


def _patch_oplus_performance_hal(sys_inner: Path, logger):
    """No-op OplusPerformanceController::initHal() so MediaCodec/Audio don't block 5s/20s on missing IPerformance."""
    sym_name = "_ZN6vendor5oplus8hardware11performance26OplusPerformanceController7initHalEv"
    for rel_path in (
        "lib64/oplus_performance_shared.so",
        "lib64/liboplusvideoboostservice.so",
        "system_ext/lib64/libaudioclientextimpl.so",
        "system_ext/lib64/libaudioflingerextimpl.so",
        "system_ext/lib64/libcsextimpl.so",
        "lib/oplus_performance_shared.so",
        "lib/liboplusvideoboostservice.so",
        "system_ext/lib/libaudioclientextimpl.so",
        "system_ext/lib/libaudioflingerextimpl.so",
        "system_ext/lib/libcsextimpl.so",
    ):
        _patch_elf_symbol_ret0(sys_inner / rel_path, sym_name, logger, "OplusPerformanceController::initHal")


def _patch_inputflinger_ex(sys_inner: Path, logger):
    """No-op OPLUS saupwk stability-HAL hooks in lib_inputflingerEx.so that block InputReader on power key."""
    targets = (
        ("_ZN7android16saupwkProcessKeyEib", "android::saupwkProcessKey"),
        ("_ZN7android23getStatbilityHalServiceEv", "android::getStatbilityHalService"),
        ("_ZN7android12saupwkIMInitEv", "android::saupwkIMInit"),
    )
    for rel_path in ("system_ext/lib64/lib_inputflingerEx.so", "system_ext/lib/lib_inputflingerEx.so"):
        so_path = sys_inner / rel_path
        if not so_path.exists():
            continue
        for sym, label in targets:
            _patch_elf_symbol_ret0(so_path, sym, logger, label)


def _patch_qti_updateprof(sys_inner: Path, logger):
    """No-op update_profiles in libupdateprof.qti.so so android.display doesn't block forever on missing qspmhal AIDL."""
    so_path = sys_inner / "system_ext/lib64/libupdateprof.qti.so"
    if not so_path.exists():
        return
    for sym, label in (
        ("update_profiles", "update_profiles"),
        ("_Z31getQspmhalViaSnapdragonServicesv", "getQspmhalViaSnapdragonServices"),
    ):
        _patch_elf_symbol_ret0(so_path, sym, logger, label)


def _patch_avenhancements_vpp(sys_inner: Path, logger):
    """No-op ExtendedACodec::setupOmxVpp so missing OMX.qti.vdec.vpp doesn't SIGSEGV in LWOmxNode::freeNode()."""
    sym_name = "_ZN7android14ExtendedACodec11setupOmxVppERKNS_2spINS_8AMessageEEE"
    for rel_path in ("system_ext/lib64/libavenhancements.so", "system_ext/lib/libavenhancements.so"):
        so_path = sys_inner / rel_path
        if so_path.exists():
            _patch_elf_symbol_ret0(so_path, sym_name, logger, "ExtendedACodec::setupOmxVpp")


def _clean_multimedia_daemon_list(sys_inner: Path, logger):
    """Disable Oplus VPP/audioBoost and mediaserver/sched boost blocks in Multimedia_Daemon_List.xml."""
    xml_path = sys_inner / "system_ext" / "etc" / "Multimedia_Daemon_List.xml"
    if not xml_path.is_file():
        return
    raw = xml_path.read_text(encoding="utf-8", errors="ignore")
    text = re.sub(
        r"(<name>vendor\.media\.vpp\.(?:sr|osie)\.internal\.enable</name>\s*<attribute>)1(</attribute>)",
        r"\g<1>0\g<2>",
        raw,
    )
    text = re.sub(
        r"(<name>audioBoostEnable</name>\s*<attribute>)true(</attribute>)",
        r"\g<1>false\g<2>",
        text,
    )
    text = re.sub(
        r"<mediaserver-boost>.*?</mediaserver-boost>",
        "<mediaserver-boost>\n    </mediaserver-boost>",
        text,
        flags=re.S,
    )
    text = re.sub(
        r"<media-sched-boost>.*?</media-sched-boost>",
        "<media-sched-boost>\n    </media-sched-boost>",
        text,
        flags=re.S,
    )
    if text != raw:
        xml_path.write_text(text, encoding="utf-8")
        logger.info("  [+] Disabled VPP/audioBoost hooks in system_ext/etc/Multimedia_Daemon_List.xml")


def _disable_init_services(rc_path: Path, service_names: set[str], logger):
    """Disable targeted init services (comment `start` triggers and add `disabled`)."""
    if not rc_path.exists():
        return
    raw = rc_path.read_text(encoding="utf-8", errors="ignore")
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    out_lines = []
    in_svc = False
    has_disabled = False
    svc_header_idx = None

    def _flush_svc():
        nonlocal in_svc, has_disabled, svc_header_idx
        if in_svc and not has_disabled and svc_header_idx is not None:
            out_lines.insert(svc_header_idx + 1, "    disabled\n")
        in_svc = False
        has_disabled = False
        svc_header_idx = None

    for line in normalized.splitlines(keepends=True):
        stripped = line.strip()
        m_start = re.match(r"^\s*start\s+(\S+)\b", line)
        if m_start and m_start.group(1) in service_names:
            line = "# " + line
        else:
            is_top_level = bool(line) and not line[0].isspace() and not stripped.startswith("#")
            if is_top_level:
                _flush_svc()
                m_svc = re.match(r"^service\s+(\S+)\s+", line)
                if m_svc and m_svc.group(1) in service_names:
                    in_svc = True
                    svc_header_idx = len(out_lines)
            elif in_svc and re.match(r"^\s+disabled\b", line):
                has_disabled = True
        out_lines.append(line)

    _flush_svc()
    new_text = "".join(out_lines)
    if new_text != raw:
        rc_path.write_text(new_text, encoding="utf-8")
        logger.info(f"  [+] Disabled {', '.join(sorted(service_names))} in {rc_path.name}")


def _disable_incompatible_services(sys_inner: Path, logger):
    """Disable OPLUS/QTI services that cause boot timeouts, lock-screen lag, or binder spam."""
    se_init = sys_inner / "system_ext" / "etc" / "init"
    _disable_init_services(se_init / "init.boot_monitor_service.rc", {"boot_monitor_service"}, logger)
    _disable_init_services(se_init / "loc_sys_service.rc", {"loc_sys_service"}, logger)
    _disable_init_services(se_init / "self_init_theia.rc", {"oplus_theias", "oplus_suspend_resume_monitors"}, logger)
    _disable_init_services(se_init / "self_init_theia_screen_monitor.rc", {"theia_screen_monitor"}, logger)
    _disable_init_services(se_init / "horae.rc", {"horae"}, logger)
    _disable_init_services(se_init / "init.oplus.debug.rc", {"readdump"}, logger)
    _disable_init_services(se_init / "midasd.rc", {"midasd"}, logger)


def _strip_xml_features(xml_path: Path, needles: list[str]) -> bool:
    """Remove single-line or multi-line XML feature elements matching any needle without breaking XML."""
    import xml.etree.ElementTree as ET
    raw = xml_path.read_text(encoding="utf-8", errors="ignore")
    updated = raw
    for needle in needles:
        esc = re.escape(needle)
        # Remove multi-line <tag ...needle...>...</tag> blocks first, then single-line <tag ...needle.../>
        updated = re.sub(
            rf"^[ \t]*<([A-Za-z0-9_:-]+)\b[^>]*{esc}[^>]*>(?:(?!</\1>).)*</\1>[ \t]*\r?\n?",
            "",
            updated,
            flags=re.MULTILINE | re.DOTALL,
        )
        updated = re.sub(
            rf"^[ \t]*<[^>]*{esc}[^>]*/>[ \t]*\r?\n?",
            "",
            updated,
            flags=re.MULTILINE,
        )
    if updated == raw:
        return False
    ET.fromstring(updated)
    xml_path.write_text(updated, encoding="utf-8")
    return True


def _strip_oplus_features(sar_root: Path, logger):
    """Remove donor hardware/display features incompatible with XZ2 Compact (xz2c)."""
    rules = [
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.product.display_features.xml",
            [
                "oplus.software.display.aod_support",
                "oplus.software.display.aod_prevent_burn_support",
                "oplus.software.display.screen_heteromorphism",
                "oplus.software.display.dynamic_fps_switch",
                "oplus.software.display.refreshrate_default_smart",
                "oplus.software.fingeprint_optical_enabled",
                "oplus.software.display.origin_roundcorner_support",
                "oplus.software.display.screen_select",
                "oplus.software.display.colormode_support",
                "oplus.software.display.colormode_calibrate_support",
                "oplus.software.display.multibits_dimming_support",
                "oplus.software.display.screen_gloablehbm_support",
                "oplus.software.display.enhance_brightness_with_uidimming",
                "oplus.software.display.oha_support",
                "oplus.software.display.dual_sensor_support",
                "oplus.software.display.dual_lightsensor_support",
                "oplus.software.display.screen_calibrate_100apl",
                "oplus.software.display.pixelworks_x7p_enable",
                "oplus.software.display.game.memc_enable",
                "oplus.software.display.game.sr.fully_enable",
                "oplus.software.display.game.hdr2.0_enable",
                "oplus.software.display.adfr_v32_hp",
                "oplus.software.display.lhdr_only_dimming_support",
                "oplus.software.display.peak_brightness_test_support",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "extension" / "com.oplus.app-features.xml",
            [
                "com.oplus.systemui.panoramic_aod.enable",
                "oplus.power.wirelesschgwhenwired.support",
                "os.charge.settings.wirelesscharging.power",
                "oplus.power.onwirelesscharger.support",
                "os.charge.settings.wirelesscharge.support",
                "os.charge.settings.wirelesschargingcoil.position",
                "com.oplus.plc_charge.support",
                "com.oplus.fullscene_plc_charge.support",
                "com.aiunit.aon.",
                "com.oplus.actionbutton_title_unified_show",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "extension" / "feature_com.android.battery.xml",
            [
                "oplus.power.onwirelesscharger.support",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "extension" / "com.oplus.oplus-feature.xml",
            [
                "oplus.software.vibrator.",
                "oplus.software.radio.support_5g",
                "oplus.software.radio.support_dual_nr",
                "oplus.software.radio.smart5g_",
                "oplus.software.radio.vonr_",
                "oplus.software.radio.support_vonr_plus",
                "oplus.software.radio.tt_satellite_support",
                "oplus.software.radio.satellite_earpiece_disable",
                "oplus.software.aon_",
                "oplus.hardware.aon_enable",
                "oplus.hardware.face.alternate_face_support",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.feature.android.xml",
            [
                "vibrator_lmvibrator",
                "vibrator_richctap",
                "vibrator_oplus_v1",
                "vibrator_xlinear_type",
                "vibration_keyboard_convert",
                "oplus.software.vibrator_qcom_lmvibrator",
                "oplus.hardware.vibrator_style_switch",
                "oplus.software.vibrator_luxunvibrator",
                "oplus.software.face_closeeye_detect",
                "oplus.software.gesture_proximitysensor",
            ],
        ),
        (
            sar_root / "my_stock" / "etc" / "permissions" / "com.oplus.android-features.xml",
            [
                "android.hardware.biometrics.face",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "extension" / "feature_com.android.settings.xml",
            [
                "com.android.settings.colored_mask_for_aon_face_enroll",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "com.oppo.features_allnet_android.xml",
            [
                "vibrator_qcom_lmvibrator",
                "oplus.power.onwirelesscharger.support",
                "oppo.hardware.fingerprint.optical.support",
                "oppo.common.support.curved.display",
                "oppo.ovs.smartmic.support",
                "oppo.breeno.three.words.support",
                "android.hardware.biometrics.face",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.features.connectivity.xml",
            [
                "oplus.software.bt.satellite_coex",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.product.feature_multimedia_unique.xml",
            [
                "analog_headphone_unsupport",
                "effect.combined",
                "super_volume_3x",
                "super_volume_call_earpiece",
                "spatializer_speaker",
                "oplus.software.display.dynamic_fps_switch",
                "oplus.software.display.multi_device_decrease_refresh_rate",
                "oplus.software.display.refreshrate_default_smart",
                "oplus.software.audio.alert_slider",
                "oplus.software.display.adfr",
                "oplus.software.display.oha_support",
                "oplus.software.haptic_vibrator_v1.support",
                "oplus.software.haptic_vibrator_v2.support",
                "oplus.software.display.resolution_switch_support",
                "oplus.software.display.wm_size_resolution_switch_support",
                "oplus.software.app_resolution_switch",
                "oplus.software.display.resolution_switch_disableauto_support",
                "oplus.software.display.sharpness_switch",
                "oplus.software.display.game_color_plus_v2_support",
                "oplus.software.video.sr_support",
                "oplus.software.video.osie_support",
                "oplus.software.audio.haptic_channel_support",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.product.feature_video_unique.xml",
            [
                "oplus.software.video.sr_support",
                "oplus.software.video.osie_support",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.product.feature_aon.xml",
            [
                "oplus.hardware.aon_enable",
                "oplus.software.aon_",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.product.features_dolby_stereo.xml",
            [
                "oplus.software.audio.audioeffect_support",
                "oplus.software.audio.dolby_support",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.product.features_audiox.xml",
            [
                "audiox_support",
                "audioeffect_support",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.product.feature_for_third_app_multimedia_unique.xml",
            [
                "super_volume_3x",
            ],
        ),
    ]
    for xml_path, needles in rules:
        if xml_path.exists():
            if _strip_xml_features(xml_path, needles):
                logger.info(f"  [+] Stripped incompatible OPLUS features from {xml_path.relative_to(sar_root)}")

    feat_android_xml = sar_root / "my_product" / "etc" / "permissions" / "oplus.feature.android.xml"
    if feat_android_xml.exists():
        txt = feat_android_xml.read_text(encoding="utf-8", errors="ignore")
        feat = "oplus.software.disable_aod_open_double_tap_enable"
        if feat not in txt and "</oplus-config>" in txt:
            txt = txt.replace("</oplus-config>", f'    <oplus-feature name="{feat}" />\n</oplus-config>', 1)
            feat_android_xml.write_text(txt, encoding="utf-8")
            logger.info("  [+] Disabled unsupported screen-off double-tap in oplus.feature.android.xml")


def _patch_fstab_text(txt: str, fs_type: str = "ext4") -> str:
    if fs_type == "erofs" and "erofs" not in txt:
        erofs_line = (
            "/dev/block/by-name/system                                    "
            "/system                   erofs   ro"
            "                                                                                                   "
            "wait,first_stage_mount"
        )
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
    txt = txt.replace("zramsize=25%", "zramsize=60%")
    return txt


def _mark_service_updatable(rc_path: Path, service_names: set[str], logger):
    """Add `updatable` to targeted init services so init defers them until APEXes are ready."""
    if not rc_path.exists():
        return
    raw = rc_path.read_text(encoding="utf-8", errors="ignore")
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.splitlines(keepends=True)

    out_lines = []
    added = []
    current_svc = None
    has_updatable = False
    last_indented_idx = None

    def _flush_service():
        nonlocal current_svc, has_updatable, last_indented_idx
        if current_svc and not has_updatable and last_indented_idx is not None:
            out_lines.insert(last_indented_idx + 1, "    updatable\n")
            added.append(current_svc)
        current_svc = None
        has_updatable = False
        last_indented_idx = None

    for line in lines:
        stripped = line.strip()
        is_top_level = bool(line) and not line[0].isspace() and not stripped.startswith("#")
        if is_top_level:
            _flush_service()
            m = re.match(r"^service\s+(\S+)\s+", line)
            if m and m.group(1) in service_names:
                current_svc = m.group(1)
        elif current_svc:
            if re.match(r"^\s+updatable\b", line):
                has_updatable = True
            if stripped and not stripped.startswith("#") and line[0].isspace():
                last_indented_idx = len(out_lines)
        out_lines.append(line)

    _flush_service()
    new_text = "".join(out_lines)
    if new_text != raw:
        rc_path.write_text(new_text, encoding="utf-8")
        if added:
            logger.info(f"  [+] Marked {', '.join(added)} as updatable in {rc_path.name}")


def _install_boot_logger(sys_inner: Path, target_vendor: Path, logger, fs_type: str = "ext4"):
    vendor_fstab = target_vendor / "etc" / "fstab.qcom"
    if vendor_fstab.exists():
        sys_fstab = sys_inner / "etc" / "fstab.qcom"
        sys_fstab.write_text(_patch_fstab_text(vendor_fstab.read_text(encoding="utf-8", errors="ignore"), fs_type=fs_type), encoding="utf-8")
        logger.info("  [+] Installed /system/etc/fstab.qcom (no avb / fileencryption=ice)")

    init_dir = sys_inner / "etc" / "init"
    init_dir.mkdir(parents=True, exist_ok=True)
    rc_path = init_dir / "neva_bootlog.rc"
    rc_content = """# ColorOS-XZ2C persistent boot diagnostic logger
on post-fs-data
    mkdir /data/neva 0775 shell log
    start neva_bootlog

on property:sys.boot_completed=1
    stop neva_bootlog

service neva_bootlog /system/bin/sh -c "rm -f /data/neva/boot.log; /system/bin/logcat -b all -v threadtime -f /data/neva/boot.log & lc_pid=$!; while true; do /system/bin/dmesg > /data/neva/dmesg.txt 2>/dev/null; /system/bin/getprop > /data/neva/props.txt; if [ \\\"$(/system/bin/getprop sys.boot_completed)\\\" = \\\"1\\\" ]; then kill $lc_pid 2>/dev/null; break; fi; /system/bin/sleep 2 || break; done"
    user shell
    group shell log readproc system
    seclabel u:r:shell:s0
    disabled
    oneshot
"""
    rc_path.write_text(rc_content, encoding="utf-8")
    logger.info("  [+] Installed /system/etc/init/neva_bootlog.rc -> /data/neva/boot.log")


def _install_xz2c_boot_compat(sys_inner: Path, logger):
    """Install post-boot compatibility script and init rc (density guard, global GMS, Quick Share)."""
    bin_dir = sys_inner / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    boot_sh = bin_dir / "neva_xz2c_boot.sh"
    boot_sh.write_text(
        """#!/system/bin/sh
dens="$(/system/bin/settings get secure display_density_forced 2>/dev/null || echo "")"
if [ "$dens" = "408" ] || [ "$dens" = "395" ]; then
    /system/bin/settings delete secure display_density_forced 2>/dev/null || true
fi

# Ensure GMS / GSF / Play Store stay enabled (fixes CN GMS lock on boot/dirty flash)
pm enable com.google.android.gms 2>/dev/null || true
pm enable com.google.android.gsf 2>/dev/null || true
pm enable com.android.vending 2>/dev/null || true
/system/bin/settings delete system disable_gms_apps_settings 2>/dev/null || true
/system/bin/settings put secure google_restric_info 0 2>/dev/null || true
/system/bin/settings put secure GmsWVRestrictedSwitch 0 2>/dev/null || true
/system/bin/settings put system customize_control_cn_gms 1 2>/dev/null || true
setprop persist.sys.oplus.wvrestricted 0 2>/dev/null || true
rm -f /data/oplus/common/gms/sys_gms_download_app_whitelist.xml 2>/dev/null || true
pm grant com.google.android.gms android.permission.GET_ACCOUNTS 2>/dev/null || true
pm grant com.google.android.gsf android.permission.GET_ACCOUNTS 2>/dev/null || true
cmd appops set com.google.android.gms GET_ACCOUNTS allow 2>/dev/null || true
cmd appops set com.android.vending GET_ACCOUNTS allow 2>/dev/null || true

# Google Quick Share receive surface + QS tile
pm enable com.google.android.gms/.nearby.sharing.ReceiveSurfaceService 2>/dev/null || true
pm enable com.google.android.gms/.nearby.sharing.SharingTileService 2>/dev/null || true
pm enable com.google.android.gms/.nearby.sharing.main.MainActivity 2>/dev/null || true
pm enable com.google.android.gms/.nearby.sharing.main.SettingsMainActivity 2>/dev/null || true
cur_tiles="$(/system/bin/settings get secure oplus_sysui_qs_tiles 2>/dev/null || echo "")"
case "$cur_tiles" in
    ""|"null"|*SharingTileService*) ;;
    *) /system/bin/settings put secure oplus_sysui_qs_tiles "${cur_tiles},custom(com.google.android.gms/.nearby.sharing.SharingTileService)" 2>/dev/null || true ;;
esac

# GMS push reliability: doze whitelist + background ops + no_frozen
for pkg in com.google.android.gms com.google.android.gsf com.android.vending; do
    dumpsys deviceidle whitelist +$pkg 2>/dev/null || true
    cmd appops set $pkg RUN_IN_BACKGROUND allow 2>/dev/null || true
    cmd appops set $pkg RUN_ANY_IN_BACKGROUND allow 2>/dev/null || true
done
cur_nf="$(/system/bin/settings get secure no_frozen 2>/dev/null || echo "")"
[ "$cur_nf" = "null" ] && cur_nf=""
for pkg in com.google.android.gms com.google.android.gsf com.android.vending; do
    case ",$cur_nf," in
        *",$pkg,"*) ;;
        *) cur_nf="${cur_nf:+$cur_nf,}$pkg" ;;
    esac
done
/system/bin/settings put secure no_frozen "$cur_nf" 2>/dev/null || true

# 4GB RAM optimization: expand zRAM to 2GiB lz4 and tune VM swap behavior
if [ -b /dev/block/zram0 ] && [ -w /sys/block/zram0/disksize ]; then
    cur_zram="$(cat /sys/block/zram0/disksize 2>/dev/null || echo 0)"
    if [ "$cur_zram" -lt 2147483648 ] 2>/dev/null; then
        /system/bin/swapoff /dev/block/zram0 2>/dev/null || true
        echo 1 > /sys/block/zram0/reset 2>/dev/null || true
        echo lz4 > /sys/block/zram0/comp_algorithm 2>/dev/null || true
        echo 2147483648 > /sys/block/zram0/disksize 2>/dev/null || true
        /system/bin/mkswap /dev/block/zram0 2>/dev/null || true
        /system/bin/swapon /dev/block/zram0 2>/dev/null || true
    fi
fi
echo 100 > /proc/sys/vm/swappiness 2>/dev/null || true
echo 0 > /proc/sys/vm/page-cluster 2>/dev/null || true

# Tune SDM845 schedutil for responsive UI bursts
for c in 0 4; do
    gov_dir="/sys/devices/system/cpu/cpu${c}/cpufreq/schedutil"
    [ -d "$gov_dir" ] || continue
    if [ "$c" = "0" ]; then
        echo 1132800 > "$gov_dir/hispeed_freq" 2>/dev/null || true
    else
        echo 1536000 > "$gov_dir/hispeed_freq" 2>/dev/null || true
    fi
    echo 80 > "$gov_dir/hispeed_load" 2>/dev/null || true
    echo 1 > "$gov_dir/iowait_boost_enable" 2>/dev/null || true
    echo 40000 > "$gov_dir/down_rate_limit_us" 2>/dev/null || true
done

# Guard against incompatible NXP NFC HAL 5-second SIGABRT loop (no-op on working NFC)
if [ -x /vendor/bin/hw/android.hardware.nfc-service.nxp ] && dmesg 2>/dev/null | grep -q "Service 'vendor.nfc_hal_service'.*SIGABRT"; then
    stop vendor.nfc_hal_service 2>/dev/null || true
    pm disable-user --user 0 com.android.nfc 2>/dev/null || true
fi

# One-time background AOT compilation of core UI apps (eliminates run-from-apk interpreter lag)
if [ ! -f /data/local/tmp/.neva_core_dexopt_done ]; then
    (
        for pkg in com.android.systemui com.android.launcher com.android.settings com.android.inputmethod.latin com.android.vending com.google.android.gms; do
            cmd package compile -m speed-profile -f "$pkg" >/dev/null 2>&1 || true
        done
        touch /data/local/tmp/.neva_core_dexopt_done 2>/dev/null || true
    ) &
fi
""",
        encoding="utf-8",
    )
    boot_sh.chmod(0o755)

    empty_dir = sys_inner / "etc" / "xz2c_empty"
    empty_dir.mkdir(parents=True, exist_ok=True)
    empty_dir.chmod(0o755)

    init_dir = sys_inner / "etc" / "init"
    init_dir.mkdir(parents=True, exist_ok=True)
    rc_path = init_dir / "neva_xz2c_compat.rc"
    rc_content = """# ColorOS-XZ2C post-boot compatibility helper
on post-fs
    setprop vendor.audio.hw.aac.encoder false
    setprop qcom.hw.aac.encoder false
    # Mask LineageOS vendor phone-UID APKs whose platform cert collides with ColorOS TeleService/TelephonyProvider
    mount none /system/etc/xz2c_empty /vendor/app/CneApp bind
    mount none /system/etc/xz2c_empty /vendor/app/IWlanService bind

on boot
    setprop vendor.audio.hw.aac.encoder false
    setprop qcom.hw.aac.encoder false

on property:sys.boot_completed=1
    start neva_xz2c_compat

service neva_xz2c_compat /system/bin/sh /system/bin/neva_xz2c_boot.sh
    user root
    group root
    seclabel u:r:shell:s0
    disabled
    oneshot
"""
    rc_path.write_text(rc_content, encoding="utf-8")
    logger.info("  [+] Installed /system/etc/init/neva_xz2c_compat.rc + /system/bin/neva_xz2c_boot.sh")


def _dt_needed_elf64(so_path: Path) -> list[str]:
    """Read DT_NEEDED library names from an ELF64 shared object."""
    data = so_path.read_bytes()
    if len(data) < 64 or data[:5] != b"\x7fELF\x02":
        return []
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 58)
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    needed = []
    for sh in shdrs:
        if sh[1] == 6:  # SHT_DYNAMIC
            strtab = shdrs[sh[6]]
            strs = data[strtab[4]:strtab[4] + strtab[5]]
            for off in range(sh[4], sh[4] + sh[5], 16):
                tag, val = struct.unpack_from("<qQ", data, off)
                if tag == 0:
                    break
                if tag == 1:  # DT_NEEDED
                    end = strs.find(b"\x00", val)
                    if end != -1:
                        needed.append(strs[val:end].decode("utf-8", "ignore"))
    return needed


def _patch_sony_surface_alloc(so_path: Path, logger):
    """Patch android::Surface operator new size from 0x488 (LineageOS) to 0x590 (ColorOS libgui.so)."""
    if not so_path.exists() or so_path.is_symlink():
        return
    old_insn = bytes.fromhex("00918052")  # mov w0, #0x488
    new_insn = bytes.fromhex("00b28052")  # mov w0, #0x590
    data = so_path.read_bytes()
    if new_insn in data and old_insn not in data:
        return
    hits = data.count(old_insn)
    assert hits == 1, f"Expected 1 occurrence of 0x488 Surface alloc in {so_path.name}, found {hits}"
    so_path.write_bytes(data.replace(old_insn, new_insn, 1))
    logger.info(f"  [+] Patched Surface allocation size (0x488 -> 0x590) in {so_path.name}")


def _port_camera(sys_inner: Path, target_sys_inner: Path, logger):
    """Port Sony Camera (SemcCameraUI) if available, otherwise LineageOS Aperture camera from target base."""
    # Port 32-bit libEGL.so + configstore deps from target LineageOS for 32-bit Sony camera HAL
    # (prevents eglSubDriverAndroid.so SIGSEGV on eglCreateImageKHRImpl; zygote64 apps are unaffected)
    egl32_ported = 0
    for lib_name in (
        "libEGL.so",
        "android.hardware.configstore@1.0.so",
        "android.hardware.configstore@1.1.so",
        "android.hardware.configstore-utils.so",
    ):
        src_32 = target_sys_inner / "lib" / lib_name
        dst_32 = sys_inner / "lib" / lib_name
        if src_32.exists():
            dst_32.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_32, dst_32)
            dst_32.chmod(0o644)
            egl32_ported += 1
    if egl32_ported:
        logger.info(f"  [+] Ported {egl32_ported} 32-bit EGL/configstore lib(s) for Sony camera HAL")

    semc_dir = target_sys_inner / "priv-app" / "SemcCameraUI-xxhdpi-release"
    if not semc_dir.exists():
        ported_aperture = 0
        for rel in ("product/app/Aperture", "product/app/ApertureLensLauncher"):
            src = target_sys_inner / rel
            if src.exists():
                dst = sys_inner / rel
                shutil.rmtree(dst, ignore_errors=True)
                shutil.copytree(src, dst, symlinks=True, ignore=shutil.ignore_patterns("oat"))
                ported_aperture += 1
        if ported_aperture:
            logger.info(f"  [+] Ported LineageOS Aperture camera ({ported_aperture} app(s)) from target base")
        else:
            logger.warn("  [!] Neither SemcCameraUI nor Aperture found in target base; skipping camera port.")
        return

    app_dirs = [
        "priv-app/SemcCameraUI-xxhdpi-release",
        "priv-app/CameraPanorama-release",
        "app/CameraAddonPermission-release",
        "app/CameraCommonPermission-release",
        "app/CameraExtensionPermission-release",
    ]
    copied_apps = 0
    for rel in app_dirs:
        src = target_sys_inner / rel
        if not src.exists():
            continue
        dst = sys_inner / rel
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(src, dst, symlinks=True, ignore=shutil.ignore_patterns("oat"))
        copied_apps += 1

    jars = [
        "framework/com.sony.device.jar",
        "framework/com.sonyericsson.idd_impl.jar",
        "framework/com.sonymobile.camera.addon.api.jar",
        "framework/com.sonymobile.getmore.api.jar",
        "framework/com.sonymobile.imageprocessor.bypasscamera.api.jar",
        "framework/com.sonymobile.securedatamanager_impl.jar",
        "framework/com.sonymobile.vibrationeffect_impl.jar",
    ]
    xmls = [
        "etc/permissions/com.sony.device.xml",
        "etc/permissions/com.sonyericsson.idd.xml",
        "etc/permissions/com.sonymobile.camera.addon.api.xml",
        "etc/permissions/com.sonymobile.getmore.api.xml",
        "etc/permissions/com.sonymobile.imageprocessor.bypasscamera.api.xml",
        "etc/permissions/com.sonymobile.securedatamanager.xml",
        "etc/permissions/com.sonymobile.vibrationeffect.xml",
        "etc/permissions/platform-com.sonyericsson.android.camera.xml",
        "etc/permissions/privapp-permissions-com.sonyericsson.android.camera.xml",
        "etc/permissions/privapp-permissions-com.sonyericsson.android.addoncamera.artfilter.xml",
        "etc/permissions/privapp-permissions-sony.xml",
        "etc/default-permissions/com.sonyericsson.android.camera.xml",
        "etc/default-permissions/com.sonyericsson.android.camera3d.xml",
    ]
    for rel in jars + xmls:
        src = target_sys_inner / rel
        if src.exists():
            dst = sys_inner / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            dst.chmod(0o644)

    tgt_lib_dirs = [target_sys_inner / "lib64", target_sys_inner / "system_ext" / "lib64"]
    dst_lib64 = sys_inner / "lib64"
    dst_lib64.mkdir(parents=True, exist_ok=True)
    lib_dir = semc_dir / "lib" / "arm64"
    queue = [p.name for p in lib_dir.iterdir()] if lib_dir.exists() else []
    seen = set(queue)
    ported_libs = 0

    def _find_tgt_lib(lib_name: str):
        for d in tgt_lib_dirs:
            cand = d / lib_name
            if cand.exists():
                return cand
        return None

    while queue:
        name = queue.pop(0)
        src_so = _find_tgt_lib(name)
        if not src_so:
            continue
        dst_so = dst_lib64 / name
        if not dst_so.exists():
            shutil.copy2(src_so, dst_so)
            dst_so.chmod(0o644)
            ported_libs += 1
        for dep in _dt_needed_elf64(src_so):
            if dep not in seen and _find_tgt_lib(dep):
                seen.add(dep)
                queue.append(dep)

    _patch_sony_surface_alloc(dst_lib64 / "libimageprocessorjni.so", logger)
    _patch_sony_surface_alloc(sys_inner / "priv-app" / "SemcCameraUI-xxhdpi-release" / "lib" / "arm64" / "libimageprocessorjni.so", logger)
    _patch_sony_surface_alloc(dst_lib64 / "libcacao_client.so", logger)

    logger.info(f"  [+] Ported Sony Camera ({copied_apps} app(s), {ported_libs} native lib64 deps, Sony JARs & permissions)")


def _install_stock_audio(sar_root: Path, sys_inner: Path, logger):
    """Copy stock ColorOS ringtones, notifications, and alarms into /system/product/media/audio so MediaProvider indexes them."""
    sources = [
        (sar_root / "my_product" / "res" / "audio" / "ringtones", sys_inner / "product" / "media" / "audio" / "ringtones"),
        (sar_root / "my_product" / "res" / "audio" / "notifications", sys_inner / "product" / "media" / "audio" / "notifications"),
        (sar_root / "my_stock" / "media" / "audio" / "alarms", sys_inner / "product" / "media" / "audio" / "alarms"),
    ]
    copied = 0
    for src_dir, dst_dir in sources:
        if not src_dir.is_dir():
            continue
        dst_dir.mkdir(parents=True, exist_ok=True)
        for fp in src_dir.iterdir():
            if fp.is_file():
                dst = dst_dir / fp.name
                if not dst.exists():
                    shutil.move(str(fp), str(dst))
                    dst.chmod(0o644)
                    copied += 1
    if copied:
        logger.info(f"  [+] Copied {copied} stock audio file(s) into /system/product/media/audio")


def _fix_default_wallpaper(sar_root: Path, logger):
    """Switch first-boot default wallpaper from broken Zhufeng video live wallpaper to static default_wallpaper.webp."""
    import xml.etree.ElementTree as ET
    maps_xml = sar_root / "my_product" / "decouping_wallpaper" / "default" / "phone_color_default_theme_maps.xml"
    if not maps_xml.exists():
        return
    txt = maps_xml.read_text(encoding="utf-8", errors="ignore")
    updated = txt.replace("<DefaultWallpaper>NA</DefaultWallpaper>", "<DefaultWallpaper>default_wallpaper.webp</DefaultWallpaper>")
    updated = updated.replace("<DefaultWallpaperLock>NA</DefaultWallpaperLock>", "<DefaultWallpaperLock>default_wallpaper_lock.webp</DefaultWallpaperLock>")
    updated = re.sub(r"^[ \t]*<DefaultWallpaperComponent>.*?</DefaultWallpaperComponent>[ \t]*\r?\n?", "", updated, flags=re.MULTILINE)
    if updated != txt:
        ET.fromstring(updated)
        maps_xml.write_text(updated, encoding="utf-8")
        logger.info("  [+] Switched default first-boot wallpaper to static default_wallpaper.webp")


def _patch_bionic_file(path: Path, is_64: bool) -> bool:
    """Replace MADV_WIPEONFORK (0x12) with MADV_NORMAL (0x0) in Bionic _rs_init for Linux 4.9 compat."""
    if not path.exists() or path.is_symlink() or not path.is_file():
        return False
    if is_64:
        old = bytes.fromhex("018a805242028052f30300aa")  # mov w1, #0x450; mov w2, #0x12; mov x19, x0
        new = bytes.fromhex("018a805202008052f30300aa")  # mov w1, #0x450; mov w2, #0x0;  mov x19, x0
    else:
        old = bytes.fromhex("20464ff489611222")          # mov r0, r4; mov.w r1, #0x448; movs r2, #0x12
        new = bytes.fromhex("20464ff489610022")          # mov r0, r4; mov.w r1, #0x448; movs r2, #0x0
    data = path.read_bytes()
    hits = data.count(old)
    if hits == 0:
        return False
    path.write_bytes(data.replace(old, new, 1))
    return True


def _patch_bionic_madv_wipeonfork(sys_inner: Path, logger):
    """Patch bootstrap Bionic libc.so and linker/linker64 so Linux 4.9 doesn't abort on MADV_WIPEONFORK."""
    targets = (
        ("lib64/bootstrap/libc.so", True),
        ("bin/bootstrap/linker64", True),
        ("lib/bootstrap/libc.so", False),
        ("bin/bootstrap/linker", False),
    )
    patched = 0
    for rel, is_64 in targets:
        if _patch_bionic_file(sys_inner / rel, is_64):
            patched += 1
    logger.info(f"  [+] Patched MADV_WIPEONFORK -> MADV_NORMAL in {patched} bootstrap Bionic binary/binaries")


def _convert_single_erofs_apex(
    apex_path: Path,
    pubkey_bytes: bytes,
    avb_key: Path,
    pk8: Path,
    cert: Path,
    bin_dir: Path,
    mke2fs_bin: Path,
    e2fsdroid_bin: Path,
    avbtool_bin: Path,
    zipalign_bin: Path,
    apksigner_bin: Path,
    logger=None,
) -> str:
    """Convert one EROFS APEX to EXT4 (re-signing AVB + APK) if EROFS or runtime.apex."""
    with zipfile.ZipFile(apex_path, "r") as zin:
        entries = zin.infolist()
        if "apex_payload.img" not in zin.namelist():
            return "skip"
        pay_hdr = zin.open("apex_payload.img").read(2048)

    is_erofs = len(pay_hdr) >= 1028 and struct.unpack_from("<I", pay_hdr, 1024)[0] == 0xE0F5E1E2
    is_runtime = apex_path.name == "com.android.runtime.apex"
    is_uprobestats = apex_path.name == "com.android.uprobestats.apex"
    is_tethering = apex_path.name == "com.android.tethering.apex"
    if not is_erofs and not is_runtime and not is_uprobestats and not is_tethering:
        return "skip"

    with tempfile.TemporaryDirectory(prefix=f"apex_{apex_path.stem}_") as td:
        td_p = Path(td)
        raw_pay = td_p / "apex_payload.img"
        with zipfile.ZipFile(apex_path, "r") as zin:
            raw_pay.write_bytes(zin.read("apex_payload.img"))

        unp = td_p / "unp"
        unpack_image(raw_pay, unp, bin_dir)
        payload_root = unp / "apex_payload" if (unp / "apex_payload").is_dir() else unp

        if is_runtime:
            for rel, is_64 in (
                ("lib64/bionic/libc.so", True),
                ("bin/linker64", True),
                ("lib/bionic/libc.so", False),
                ("bin/linker", False),
            ):
                _patch_bionic_file(payload_root / rel, is_64)

        if is_uprobestats:
            (payload_root / "bin" / "uprobestatsbpfload").unlink(missing_ok=True)
            shutil.rmtree(payload_root / "etc" / "bpf", ignore_errors=True)
        if is_tethering:
            _patch_service_connectivity_jar(payload_root / "javalib" / "service-connectivity.jar", logger)

        shutil.rmtree(payload_root / "lost+found", ignore_errors=True)

        # Normalize fs_config
        orig_fs = unp / "config" / "apex_payload_fs_config"
        norm_fs = td_p / "fs_config"
        fs_lines = []
        seen_fs = set()
        root_line = "/ 1000 1000 0755\n"
        if orig_fs.exists():
            for ln in orig_fs.read_text(encoding="utf-8", errors="ignore").splitlines():
                parts = ln.strip().split()
                if len(parts) < 4:
                    continue
                p_raw = parts[0].strip("/")
                if p_raw == "apex_payload":
                    root_line = f"/ {' '.join(parts[1:])}\n"
                    continue
                if p_raw.startswith("apex_payload/"):
                    p_rel = p_raw[len("apex_payload/"):]
                elif p_raw == "":
                    root_line = f"/ {' '.join(parts[1:])}\n"
                    continue
                else:
                    p_rel = p_raw
                if is_uprobestats and (
                    p_rel == "bin/uprobestatsbpfload"
                    or p_rel == "etc/bpf"
                    or p_rel.startswith("etc/bpf/")
                ):
                    continue
                if is_tethering and p_rel == "bin/for-system/clatd":
                    parts[3] = "6755"
                if p_rel and p_rel not in seen_fs:
                    seen_fs.add(p_rel)
                    fs_lines.append(f"{p_rel} {' '.join(parts[1:])}\n")
        norm_fs.write_text(root_line + "".join(fs_lines), encoding="utf-8")

        # Normalize file_contexts
        orig_fc = unp / "config" / "apex_payload_file_contexts"
        norm_fc = td_p / "file_contexts"
        fc_lines = ["/.* u:object_r:system_file:s0\n"]
        seen_fc = {"/.* u:object_r:system_file:s0"}
        if orig_fc.exists():
            for ln in orig_fc.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = ln.strip()
                if not s or s.startswith("#") or not s.isascii():
                    continue
                parts = s.split()
                if len(parts) < 2 or not parts[-1].startswith("u:object_r:"):
                    continue
                pat = parts[0]
                if pat in ("/", "/apex_payload", "/apex_payload/"):
                    continue
                if pat.startswith("/apex_payload/"):
                    pat = pat[len("/apex_payload"):]
                entry = f"{pat} {parts[-1]}"
                if entry not in seen_fc:
                    seen_fc.add(entry)
                    fc_lines.append(entry + "\n")
        norm_fc.write_text("".join(fc_lines), encoding="utf-8")

        content_bytes = 0
        inode_count = 1
        for root, dirs, files in os.walk(payload_root, followlinks=False):
            inode_count += len(dirs) + len(files)
            for fn in files:
                fp = Path(root) / fn
                if not fp.is_symlink():
                    try:
                        content_bytes += fp.stat().st_size
                    except OSError:
                        pass

        img_size = max(content_bytes + 4 * 1024 * 1024, int(content_bytes * 1.15))
        img_size = ((img_size + 4095) // 4096) * 4096
        num_inodes = max(inode_count + 256, int(inode_count * 1.25))

        ext4_pay = td_p / "ext4_payload.img"
        subprocess.run(
            [
                str(mke2fs_bin), "-t", "ext4", "-b", "4096",
                "-O", "^has_journal,ext_attr,dir_index,filetype,extent,sparse_super,large_file,huge_file,uninit_bg,dir_nlink,extra_isize",
                "-m", "0", "-N", str(num_inodes), "-F", str(ext4_pay), str(img_size // 4096),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                str(e2fsdroid_bin), "-e", "-T", "0",
                "-C", str(norm_fs), "-S", str(norm_fc),
                "-f", str(payload_root), "-a", "/", str(ext4_pay),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                sys.executable, str(avbtool_bin), "add_hashtree_footer",
                "--do_not_generate_fec", "--hash_algorithm", "sha256",
                "--key", str(avb_key), "--algorithm", "SHA256_RSA4096",
                "--image", str(ext4_pay),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

        unaligned = td_p / "unaligned.apex"
        aligned = td_p / "aligned.apex"
        with zipfile.ZipFile(apex_path, "r") as zin, zipfile.ZipFile(unaligned, "w") as zout:
            for info in zin.infolist():
                if info.filename.startswith("META-INF/"):
                    continue
                zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                zi.external_attr = info.external_attr
                if info.filename == "apex_payload.img":
                    zi.compress_type = zipfile.ZIP_STORED
                    zout.writestr(zi, ext4_pay.read_bytes())
                elif info.filename == "apex_pubkey":
                    zi.compress_type = zipfile.ZIP_STORED
                    zout.writestr(zi, pubkey_bytes)
                else:
                    zi.compress_type = info.compress_type
                    zout.writestr(zi, zin.read(info.filename))

        subprocess.run([str(zipalign_bin), "-f", "4096", str(unaligned), str(aligned)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        subprocess.run(
            [
                str(apksigner_bin), "sign",
                "--key", str(pk8), "--cert", str(cert),
                "--v1-signing-enabled", "true", "--v2-signing-enabled", "true", "--v3-signing-enabled", "true",
                str(aligned),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

        # Verify page alignment and EXT4 superblock magic inside ZIP
        with open(aligned, "rb") as f, zipfile.ZipFile(f, "r") as zchk:
            pi = zchk.getinfo("apex_payload.img")
            if pi.compress_type != zipfile.ZIP_STORED:
                raise RuntimeError(f"{apex_path.name}: apex_payload.img not ZIP_STORED")
            f.seek(pi.header_offset + 26)
            fn_l, ex_l = struct.unpack("<HH", f.read(4))
            data_off = pi.header_offset + 30 + fn_l + ex_l
            if data_off % 4096 != 0:
                raise RuntimeError(f"{apex_path.name}: apex_payload.img misaligned ({data_off})")
            f.seek(data_off + 1080)
            if struct.unpack("<H", f.read(2))[0] != 0xEF53:
                raise RuntimeError(f"{apex_path.name}: apex_payload.img not EXT4")

        shutil.copy2(aligned, apex_path)
        apex_path.chmod(0o644)
    return "converted"


def _convert_erofs_apexes_to_ext4(sys_inner: Path, base_dir: Path, bin_dir: Path, logger):
    """Convert EROFS APEX payloads in system/system_ext/product to EXT4 for Linux 4.9 compatibility."""
    apex_dirs = [
        d for d in (
            sys_inner / "apex",
            sys_inner / "system_ext" / "apex",
            sys_inner / "product" / "apex",
        )
        if d.is_dir()
    ]
    if not apex_dirs:
        return
    mke2fs_bin = bin_dir / "mke2fs"
    e2fsdroid_bin = bin_dir / "e2fsdroid"
    avbtool_bin = bin_dir / "avbtool"
    zipalign_bin = _find_build_tool("zipalign")
    apksigner_bin = _find_build_tool("apksigner")
    avb_key = base_dir / "security" / "avb" / "testkey_rsa4096.pem"
    pk8 = base_dir / "security" / "aosp_platform.pk8"
    cert = base_dir / "security" / "aosp_platform.x509.pem"
    if not all(p and p.exists() for p in (mke2fs_bin, e2fsdroid_bin, avbtool_bin, zipalign_bin, apksigner_bin, avb_key, pk8, cert)):
        logger.error("  [-] Missing tools/keys for EROFS->EXT4 APEX conversion!")
        raise RuntimeError("Missing tools/keys for EROFS->EXT4 APEX conversion")

    with tempfile.TemporaryDirectory(prefix="apex_pubkey_") as td:
        pubkey_path = Path(td) / "apex_pubkey"
        subprocess.run(
            [sys.executable, str(avbtool_bin), "extract_public_key", "--key", str(avb_key), "--output", str(pubkey_path)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        pubkey_bytes = pubkey_path.read_bytes()

    apex_files = sorted(ap for d in apex_dirs for ap in d.glob("*.apex"))
    logger.info(f"  [*] Converting EROFS APEXes in system/system_ext/product to EXT4 ({len(apex_files)} candidates)...")
    converted = 0
    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [
            pool.submit(
                _convert_single_erofs_apex,
                ap, pubkey_bytes, avb_key, pk8, cert, bin_dir,
                mke2fs_bin, e2fsdroid_bin, avbtool_bin, zipalign_bin, apksigner_bin, logger,
            )
            for ap in apex_files
        ]
        for fut in futs:
            if fut.result() == "converted":
                converted += 1
    logger.success(f"  [+] Converted {converted} APEX(es) to EXT4 (4096-byte aligned & AVB/APK signed)")


def _install_xz2c_first_stage_init(sar_root: Path, sys_inner: Path, target_sys_inner: Path, logger):
    """Port stock xz2c first-stage init + isolated linker64/libs in /system/xinit for legacy SAR handoff."""
    src_init = target_sys_inner / "bin" / "init"
    src_linker = target_sys_inner / "bin" / "bootstrap" / "linker64"
    if not src_init.exists() or not src_linker.exists():
        logger.warn("  [!] Missing xz2c stock init or bootstrap linker64; skipping /system/xinit.")
        return

    xinit_dir = sys_inner / "xinit"
    shutil.rmtree(xinit_dir, ignore_errors=True)
    xinit_dir.mkdir(parents=True, exist_ok=True)
    xinit_dir.chmod(0o755)

    # 1. Patch linker64 default library search path /system/lib64 -> /system/xinit
    #    and bypass /linkerconfig/ld.config.txt -> /system/xinit/ld.config.txt
    linker_bytes = src_linker.read_bytes()
    old_lib = b"/system/lib64\x00"
    new_lib = b"/system/xinit\x00"
    old_lcfg = b"/linkerconfig/ld.config.txt\x00"
    new_lcfg = b"/system/xinit/ld.config.txt\x00"
    assert len(old_lib) == len(new_lib)
    assert len(old_lcfg) == len(new_lcfg)
    if old_lib not in linker_bytes:
        raise RuntimeError("Expected /system/lib64\\0 in xz2c bootstrap linker64")
    if old_lcfg not in linker_bytes:
        raise RuntimeError("Expected /linkerconfig/ld.config.txt\\0 in xz2c bootstrap linker64")
    dst_linker = xinit_dir / "linker64"
    dst_linker.write_bytes(linker_bytes.replace(old_lib, new_lib).replace(old_lcfg, new_lcfg))
    dst_linker.chmod(0o755)

    # 2. Patch init PT_INTERP /system/bin/bootstrap/linker64 -> /system/xinit/linker64
    init_bytes = src_init.read_bytes()
    old_interp = b"/system/bin/bootstrap/linker64\x00"
    new_interp = b"/system/xinit/linker64" + b"\x00" * 9
    assert len(old_interp) == len(new_interp)
    if init_bytes.count(old_interp) != 1:
        raise RuntimeError(f"Expected 1 PT_INTERP in xz2c init, found {init_bytes.count(old_interp)}")
    dst_init = xinit_dir / "init"
    dst_init.write_bytes(init_bytes.replace(old_interp, new_interp, 1))
    dst_init.chmod(0o755)

    # 3. Copy xz2c bootstrap Bionic libs
    bionic_libs = ("libc.so", "libm.so", "libdl.so", "libdl_android.so")
    copied = 0
    for lib in bionic_libs:
        src_so = target_sys_inner / "lib64" / "bootstrap" / lib
        if src_so.exists():
            dst_so = xinit_dir / lib
            shutil.copy2(src_so, dst_so)
            dst_so.chmod(0o644)
            copied += 1

    # 4. Copy transitive non-Bionic DT_NEEDED libs of xz2c init & bpfloader
    bionic_set = set(bionic_libs)
    queue = [d for d in _dt_needed_elf64(src_init) if d not in bionic_set]
    bpf_bin = sys_inner / "bin" / "bpfloader"
    if bpf_bin.exists() and not bpf_bin.is_symlink():
        queue.extend(d for d in _dt_needed_elf64(bpf_bin) if d not in bionic_set and d not in queue)
    seen = set(queue)
    tgt_lib64 = target_sys_inner / "lib64"
    while queue:
        name = queue.pop(0)
        src_so = tgt_lib64 / name
        if not src_so.exists() or src_so.is_symlink():
            continue
        dst_so = xinit_dir / name
        if not dst_so.exists():
            shutil.copy2(src_so, dst_so)
            dst_so.chmod(0o644)
            copied += 1
        for dep in _dt_needed_elf64(src_so):
            if dep not in seen and dep not in bionic_set:
                seen.add(dep)
                queue.append(dep)

    # 4b. Isolate xz2c bpfloader via /system/xinit/ld64 -> linker64
    if bpf_bin.exists() and not bpf_bin.is_symlink():
        ld64_link = xinit_dir / "ld64"
        if ld64_link.is_symlink() or ld64_link.exists():
            ld64_link.unlink(missing_ok=True)
        os.symlink("linker64", ld64_link)
        bpf_bytes = bpf_bin.read_bytes()
        old_bpf_interp = b"/system/bin/linker64\x00"
        new_bpf_interp = b"/system/xinit/ld64\x00\x00\x00"
        assert len(old_bpf_interp) == len(new_bpf_interp)
        if bpf_bytes.count(old_bpf_interp) == 1:
            bpf_bin.write_bytes(bpf_bytes.replace(old_bpf_interp, new_bpf_interp, 1))
            bpf_bin.chmod(0o755)
            logger.info("  [+] Isolated /system/bin/bpfloader PT_INTERP -> /system/xinit/ld64")

    # 5. Repoint /init -> /system/xinit/init
    root_init = sar_root / "init"
    if root_init.is_symlink() or root_init.exists():
        root_init.unlink(missing_ok=True)
    os.symlink("/system/xinit/init", root_init)

    # 6. Append SELinux file contexts
    plat_fc = sys_inner / "etc" / "selinux" / "plat_file_contexts"
    if plat_fc.exists():
        fc_txt = plat_fc.read_text(encoding="utf-8", errors="ignore")
        if "/system/xinit" not in fc_txt:
            with open(plat_fc, "a", encoding="utf-8") as f:
                f.write(
                    "\n# xz2c first-stage init\n"
                    "/system/xinit(/.*)?         u:object_r:system_file:s0\n"
                    "/system/xinit/init          u:object_r:init_exec:s0\n"
                    "/system/xinit/linker64      u:object_r:system_linker_exec:s0\n"
                    "/system/xinit/ld64          u:object_r:system_linker_exec:s0\n"
                )

    logger.info(f"  [+] Ported xz2c first-stage init -> /system/xinit/init ({copied} libs, /init -> /system/xinit/init)")


def _find_build_tool(name: str):
    p = shutil.which(name)
    if p:
        return Path(p)
    for bt_dir in sorted(Path("/opt/homebrew/share/android-commandlinetools/build-tools").glob("*"), reverse=True):
        cand = bt_dir / name
        if cand.exists():
            return cand
    return None


def _install_xz2c_display_overlay(sys_inner: Path, base_dir: Path, logger):
    """Build and install static RRO Xz2cDisplayOverlay.apk for rounded UI corners without any cutout."""
    aapt2 = _find_build_tool("aapt2")
    apksigner = _find_build_tool("apksigner")
    zipalign = _find_build_tool("zipalign")
    fw_res = sys_inner / "framework" / "framework-res.apk"
    key_pk8 = base_dir / "security" / "aosp_platform.pk8"
    cert_pem = base_dir / "security" / "aosp_platform.x509.pem"
    if not (aapt2 and apksigner and fw_res.exists() and key_pk8.exists() and cert_pem.exists()):
        logger.warn("  [!] Missing build-tools/framework-res/keys for Xz2cDisplayOverlay; skipping.")
        return

    with tempfile.TemporaryDirectory(prefix="xz2c_rro_") as td:
        td_p = Path(td)
        res_dir = td_p / "res" / "values"
        res_dir.mkdir(parents=True, exist_ok=True)
        (td_p / "AndroidManifest.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android"\n'
            '    package="com.neva.xz2c.display.overlay">\n'
            '    <application android:hasCode="false" />\n'
            '    <overlay android:targetPackage="android" android:isStatic="true" android:priority="100" />\n'
            '</manifest>\n',
            encoding="utf-8",
        )
        (res_dir / "dimens.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<resources>\n'
            '    <dimen name="rounded_corner_radius">16dp</dimen>\n'
            '    <dimen name="rounded_corner_radius_top">16dp</dimen>\n'
            '    <dimen name="rounded_corner_radius_bottom">16dp</dimen>\n'
            '</resources>\n',
            encoding="utf-8",
        )
        (res_dir / "integers.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<resources>\n'
            '    <integer name="config_autoBrightnessBrighteningLightDebounce">2000</integer>\n'
            '    <integer name="config_autoBrightnessDarkeningLightDebounce">4000</integer>\n'
            '</resources>\n',
            encoding="utf-8",
        )
        (res_dir / "arrays.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<resources>\n'
            '    <integer-array name="config_autoBrightnessLevels">\n'
            '        <item>64</item>\n'
            '        <item>128</item>\n'
            '        <item>170</item>\n'
            '        <item>220</item>\n'
            '        <item>256</item>\n'
            '        <item>384</item>\n'
            '        <item>512</item>\n'
            '        <item>768</item>\n'
            '        <item>1024</item>\n'
            '        <item>1536</item>\n'
            '        <item>2048</item>\n'
            '        <item>4096</item>\n'
            '    </integer-array>\n'
            '    <integer-array name="config_autoBrightnessLcdBacklightValues">\n'
            '        <item>10</item>\n'
            '        <item>32</item>\n'
            '        <item>64</item>\n'
            '        <item>80</item>\n'
            '        <item>96</item>\n'
            '        <item>112</item>\n'
            '        <item>128</item>\n'
            '        <item>144</item>\n'
            '        <item>176</item>\n'
            '        <item>196</item>\n'
            '        <item>208</item>\n'
            '        <item>224</item>\n'
            '        <item>255</item>\n'
            '    </integer-array>\n'
            '</resources>\n',
            encoding="utf-8",
        )
        compiled_zip = td_p / "res.zip"
        unaligned_apk = td_p / "unaligned.apk"
        aligned_apk = td_p / "aligned.apk"
        subprocess.run(
            [str(aapt2), "compile", "--dir", str(td_p / "res"), "-o", str(compiled_zip)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                str(aapt2), "link", "-I", str(fw_res),
                "--manifest", str(td_p / "AndroidManifest.xml"),
                "--min-sdk-version", "34", "--target-sdk-version", "37",
                "-o", str(unaligned_apk), str(compiled_zip),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if zipalign:
            subprocess.run([str(zipalign), "-f", "4", str(unaligned_apk), str(aligned_apk)], check=True)
        else:
            shutil.copy2(unaligned_apk, aligned_apk)
        subprocess.run(
            [
                str(apksigner), "sign",
                "--key", str(key_pk8), "--cert", str(cert_pem),
                "--v1-signing-enabled", "true", "--v2-signing-enabled", "true",
                str(aligned_apk),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        dst_apk = sys_inner / "product" / "overlay" / "Xz2cDisplayOverlay.apk"
        dst_apk.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(aligned_apk, dst_apk)
        dst_apk.chmod(0o644)
        logger.info("  [+] Built & installed /system/product/overlay/Xz2cDisplayOverlay.apk (16dp rounded UI corners)")


def _install_xz2c_systemui_overlay(sys_inner: Path, base_dir: Path, logger):
    """Build and install static RRO Xz2cSystemUIOverlay.apk to trim right-side status bar padding."""
    aapt2 = _find_build_tool("aapt2")
    apksigner = _find_build_tool("apksigner")
    zipalign = _find_build_tool("zipalign")
    fw_res = sys_inner / "framework" / "framework-res.apk"
    sysui_apk = sys_inner / "system_ext" / "priv-app" / "SystemUI" / "SystemUI.apk"
    key_pk8 = base_dir / "security" / "aosp_platform.pk8"
    cert_pem = base_dir / "security" / "aosp_platform.x509.pem"
    if not (aapt2 and apksigner and fw_res.exists() and sysui_apk.exists() and key_pk8.exists() and cert_pem.exists()):
        logger.warn("  [!] Missing build-tools/SystemUI.apk/keys for Xz2cSystemUIOverlay; skipping.")
        return

    with tempfile.TemporaryDirectory(prefix="xz2c_sysui_rro_") as td:
        td_p = Path(td)
        res_dir = td_p / "res" / "values"
        res_dir.mkdir(parents=True, exist_ok=True)
        (td_p / "AndroidManifest.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android"\n'
            '    package="com.neva.xz2c.systemui.overlay">\n'
            '    <application android:hasCode="false" />\n'
            '    <overlay android:targetPackage="com.android.systemui" android:isStatic="true" android:priority="100" />\n'
            '</manifest>\n',
            encoding="utf-8",
        )
        (res_dir / "dimens.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<resources>\n'
            '    <dimen name="oplus_status_bar_padding_end">8dp</dimen>\n'
            '    <dimen name="oplus_status_bar_rounded_corner_distance_normal">8dp</dimen>\n'
            '</resources>\n',
            encoding="utf-8",
        )
        compiled_zip = td_p / "res.zip"
        unaligned_apk = td_p / "unaligned.apk"
        aligned_apk = td_p / "aligned.apk"
        subprocess.run(
            [str(aapt2), "compile", "--dir", str(td_p / "res"), "-o", str(compiled_zip)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                str(aapt2), "link", "-I", str(fw_res), "-I", str(sysui_apk),
                "--manifest", str(td_p / "AndroidManifest.xml"),
                "--min-sdk-version", "34", "--target-sdk-version", "37",
                "-o", str(unaligned_apk), str(compiled_zip),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if zipalign:
            subprocess.run([str(zipalign), "-f", "4", str(unaligned_apk), str(aligned_apk)], check=True)
        else:
            shutil.copy2(unaligned_apk, aligned_apk)
        subprocess.run(
            [
                str(apksigner), "sign",
                "--key", str(key_pk8), "--cert", str(cert_pem),
                "--v1-signing-enabled", "true", "--v2-signing-enabled", "true",
                str(aligned_apk),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        dst_apk = sys_inner / "product" / "overlay" / "Xz2cSystemUIOverlay.apk"
        dst_apk.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(aligned_apk, dst_apk)
        dst_apk.chmod(0o644)
        logger.info("  [+] Built & installed /system/product/overlay/Xz2cSystemUIOverlay.apk (8dp right status bar padding)")


def _install_play_store(sar_root: Path, base_dir: Path, work_dir: Path, bin_dir: Path, logger):
    """Install Google Play Store (Phonesky) from bundled prebuilt/Phonesky.apk.zst or input/Phonesky.apk, and strip CN GMS blocks."""
    prebuilt_apk = base_dir / "input" / "Phonesky.apk"
    bundled_zst = Path(__file__).resolve().parent / "prebuilt" / "Phonesky.apk.zst"
    legacy_cache_apk = work_dir / "gms_cache" / "Phonesky" / "Phonesky.apk"
    if not prebuilt_apk.exists() and not bundled_zst.exists() and legacy_cache_apk.exists():
        prebuilt_apk.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(legacy_cache_apk, prebuilt_apk)
        logger.info(f"  [+] Promoted cached Phonesky.apk -> {prebuilt_apk}")

    if not prebuilt_apk.exists() and not bundled_zst.exists():
        cph_zips = sorted((base_dir / "input").glob("CPH2865*.zip")) or sorted(
            (base_dir.parent / "coloros-xz1" / "input").glob("CPH2865*.zip")
        )
        if cph_zips:
            from engine.extractors import extract_payload_from_zip
            with tempfile.TemporaryDirectory(prefix="cph_gms_") as td:
                td_p = Path(td)
                extract_payload_from_zip(
                    cph_zips[0],
                    td_p / "parts",
                    target_partitions={"my_product"},
                    zstd_bin=bin_dir / "zstd",
                )
                img = td_p / "parts" / "my_product.img"
                if img.exists():
                    unpack_image(img, td_p / "unpacked", bin_dir)
                    for cand in (
                        td_p / "unpacked" / "my_product" / "priv-app" / "Phonesky" / "Phonesky.apk",
                        td_p / "unpacked" / "priv-app" / "Phonesky" / "Phonesky.apk",
                    ):
                        if cand.exists():
                            prebuilt_apk.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(cand, prebuilt_apk)
                            break

    my_prod = sar_root / "my_product"
    dst_dir = my_prod / "priv-app" / "Phonesky"
    dst_apk = dst_dir / "Phonesky.apk"
    if prebuilt_apk.exists():
        dst_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(prebuilt_apk, dst_apk)
        dst_apk.chmod(0o644)
        logger.info("  [+] Installed Google Play Store (from input/Phonesky.apk) -> /my_product/priv-app/Phonesky/Phonesky.apk")
    elif bundled_zst.exists():
        dst_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [str(bin_dir / "zstd"), "-d", "-f", "-o", str(dst_apk), str(bundled_zst)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        dst_apk.chmod(0o644)
        logger.info("  [+] Installed Google Play Store (from bundled prebuilt/Phonesky.apk.zst) -> /my_product/priv-app/Phonesky/Phonesky.apk")
    else:
        logger.warn("  [!] Phonesky.apk could not be located; skipping Play Store APK install (still stripping CN GMS/WebView overlay).")

    updater_dir = my_prod / "priv-app" / "GooglePlayServicesUpdater"
    if updater_dir.exists():
        shutil.rmtree(updater_dir, ignore_errors=True)
        logger.info("  [-] Removed CN stub /my_product/priv-app/GooglePlayServicesUpdater")

    cn_gms_xml = my_prod / "etc" / "permissions" / "oplus_google_cn_gms_features.xml"
    if cn_gms_xml.exists():
        cn_gms_xml.write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            "<permissions>\n"
            '    <feature name="com.google.android.feature.GOOGLE_BUILD" />\n'
            '    <feature name="com.google.android.feature.GOOGLE_EXPERIENCE" />\n'
            '    <feature name="com.google.android.feature.EXCHANGE_6_2" />\n'
            "</permissions>\n",
            encoding="utf-8",
        )
        cn_gms_xml.chmod(0o644)
        logger.info("  [+] Rewrote oplus_google_cn_gms_features.xml to global GMS feature set")

    for cn_rel in (
        "etc/permissions/oplus.feature.control_cn_gms.xml",
        "etc/config/sys_gms_download_app_whitelist.xml",
        "overlay/GmsConfigOverlayCommonCN",
    ):
        p = my_prod / cn_rel
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p, ignore_errors=True)
            logger.info(f"  [-] Removed CN GMS restriction /my_product/{cn_rel}")
        elif p.exists() or p.is_symlink():
            p.unlink(missing_ok=True)
            logger.info(f"  [-] Removed CN GMS restriction /my_product/{cn_rel}")

    for scan_dir in (my_prod / "etc" / "permissions", sar_root / "my_region" / "etc" / "extension"):
        if not scan_dir.is_dir():
            continue
        for xml_p in scan_dir.rglob("*.xml"):
            if xml_p.is_file() and _strip_xml_features(xml_p, ["oplus.software.disable_cn_gms"]):
                logger.info(f"  [-] Stripped oplus.software.disable_cn_gms from {xml_p.relative_to(sar_root)}")

    bbds_xml = sar_root / "system" / "system_ext" / "etc" / "sys_stability_bbds_config.xml"
    if bbds_xml.is_file():
        bbds_raw = bbds_xml.read_text(encoding="utf-8", errors="ignore")
        bbds_new = re.sub(
            r"<GmsWVRestrictedSwitch>[^<]*</GmsWVRestrictedSwitch>",
            "<GmsWVRestrictedSwitch>0</GmsWVRestrictedSwitch>",
            bbds_raw,
        )
        bbds_new = re.sub(
            r"<GservicesRestrictedSwitch>[^<]*</GservicesRestrictedSwitch>",
            "<GservicesRestrictedSwitch>0</GservicesRestrictedSwitch>",
            bbds_new,
        )
        if bbds_new != bbds_raw:
            bbds_xml.write_text(bbds_new, encoding="utf-8")
            logger.info("  [+] Disabled GmsWVRestrictedSwitch & GservicesRestrictedSwitch in sys_stability_bbds_config.xml")


def apply(context):
    fs_dir = Path(context["fs_dir"])
    target_fs_dir = Path(context["target_fs_dir"])
    base_dir = Path(context["base_dir"])
    work_dir = Path(context["work_dir"])
    bin_dir = Path(context["bin_dir"])
    logger = context["logger"]

    config = context.get("config", {})
    fs_type = config.get("target_device", {}).get("system_fs_type", "ext4").lower()

    sar_root = _resolve_sar_root(fs_dir)
    sys_inner = sar_root / "system"
    target_sys_inner = _resolve_target_sys_inner(target_fs_dir)
    target_vendor = target_fs_dir / "vendor"

    logger.info("Applying Sony Xperia XZ2 Compact (xz2c / sdm845) compatibility layer...")

    # 1. ARMv8.2-A ISA audit & base substitution
    if target_sys_inner.exists():
        logger.info("  [*] Auditing core ELFs for ARMv8.2-A (sdm845) ISA compatibility...")
        sub, unres = audit_and_substitute(sys_inner, target_sys_inner, CORE_ELF_PATHS, logger)
        logger.info(f"  [*] ISA audit complete: {len(sub)} substituted, {len(unres)} unresolved")
    else:
        logger.warn(f"Target system dir not found at {target_sys_inner}; skipping ISA substitution.")

    # 2. 32-bit Vendor HAL Bridge (if ColorOS is 64-bit-only)
    is_64bit_only_donor = not (sys_inner / "bin" / "app_process32").exists()
    has_target_32bit = (
        (target_sys_inner / "lib" / "bootstrap" / "libc.so").exists()
        or (target_sys_inner / "lib" / "libc.so").is_symlink()
    )
    if is_64bit_only_donor and has_target_32bit:
        logger.info("  [*] Donor is 64-bit-only; preserving xz2c 32-bit Bionic runtime for vendor HALs...")
        target_runtime_apex = target_sys_inner / "apex" / "com.android.runtime.apex"
        if target_runtime_apex.exists():
            shutil.copy2(target_runtime_apex, sys_inner / "apex" / "com.android.runtime.apex")
            logger.info("  [+] Ported xz2c dual-arch (64+32-bit) com.android.runtime.apex")

        (sys_inner / "lib").mkdir(parents=True, exist_ok=True)
        (sys_inner / "lib" / "bootstrap").mkdir(parents=True, exist_ok=True)
        (sys_inner / "bin" / "bootstrap").mkdir(parents=True, exist_ok=True)
        for fn in ("linker", "linker_asan"):
            for sub_dir in (Path("bin"), Path("bin") / "bootstrap"):
                src_bin = target_sys_inner / sub_dir / fn
                dst_bin = sys_inner / sub_dir / fn
                if os.path.lexists(src_bin):
                    if os.path.lexists(dst_bin):
                        dst_bin.unlink()
                    shutil.copy2(src_bin, dst_bin, follow_symlinks=False)
                    if not dst_bin.is_symlink():
                        dst_bin.chmod(0o755)
        copied_32 = copy_tree_merge(target_sys_inner / "lib", sys_inner / "lib", overwrite=False)
        if (target_sys_inner / "system_ext" / "lib").exists():
            copied_32 += copy_tree_merge(
                target_sys_inner / "system_ext" / "lib",
                sys_inner / "system_ext" / "lib",
                overwrite=False,
            )
        logger.info(f"  [+] Preserved {copied_32} 32-bit runtime libraries from xz2c base")

    # 3. Root mountpoints (/persist, /cache -> /data/cache) & symlinks (/bt_firmware, /firmware)
    for dir_name in ("persist", "bt_firmware", "firmware"):
        p = sar_root / dir_name
        if p.is_symlink():
            p.unlink()
        elif p.is_dir() and dir_name in ("bt_firmware", "firmware"):
            shutil.rmtree(p, ignore_errors=True)
    (sar_root / "persist").mkdir(parents=True, exist_ok=True)
    cache_p = sar_root / "cache"
    if not cache_p.exists() and not cache_p.is_symlink():
        os.symlink("/data/cache", cache_p)
    for link_name, target in (("bt_firmware", "/vendor/bt_firmware"), ("firmware", "/vendor/firmware_mnt")):
        lp = sar_root / link_name
        if not lp.exists() and not lp.is_symlink():
            os.symlink(target, lp)

    # 3b. Port xz2c's 4.9-compatible uprobestats APEX (or strip incompatible donor uprobestats),
    # netbpfload + BPF objects, bpfloader, & /system/etc/bpf.
    apex_dir = sys_inner / "apex"
    target_uprobestats = target_sys_inner / "apex" / "com.android.uprobestats.capex"
    if target_uprobestats.exists():
        for old_ap in apex_dir.glob("com.*uprobestats*"):
            old_ap.unlink(missing_ok=True)
        with zipfile.ZipFile(target_uprobestats, "r") as z:
            if "original_apex" in z.namelist():
                dst_ap = apex_dir / "com.android.uprobestats.apex"
                dst_ap.write_bytes(z.read("original_apex"))
                dst_ap.chmod(0o644)
                logger.info("  [+] Ported xz2c 4.9-compatible com.android.uprobestats.apex (uncompressed)")
            else:
                shutil.copy2(target_uprobestats, apex_dir / "com.android.uprobestats.capex")
                logger.info("  [+] Ported xz2c 4.9-compatible com.android.uprobestats.capex")
    else:
        logger.info("  [+] Keeping donor com.android.uprobestats.apex (uprobestatsbpfload/bpf will be stripped during EXT4 conversion)")

    target_tethering = target_sys_inner / "apex" / "com.android.tethering.capex"
    if target_tethering.exists():
        has_mainline_bpf = False
        with tempfile.TemporaryDirectory(prefix="xz2c_teth_") as td:
            td_p = Path(td)
            with zipfile.ZipFile(target_tethering) as z:
                if "original_apex" in z.namelist():
                    orig = td_p / "orig.apex"
                    orig.write_bytes(z.read("original_apex"))
                    with zipfile.ZipFile(orig) as z2:
                        payload_bytes = z2.read("apex_payload.img")
                else:
                    payload_bytes = z.read("apex_payload.img")
            pay = td_p / "payload.img"
            pay.write_bytes(payload_bytes)
            unpacked = td_p / "unpacked"
            unpack_image(pay, unpacked, bin_dir)

            src_nbpf = unpacked / "bin" / "netbpfload"
            if src_nbpf.exists():
                dst_nbpf = sys_inner / "bin" / "netbpfload"
                shutil.copy2(src_nbpf, dst_nbpf)
                dst_nbpf.chmod(0o755)
                logger.info("  [+] Ported xz2c 4.9-compatible /system/bin/netbpfload")

            src_bpf_mainline = unpacked / "etc" / "bpf" / "mainline"
            src_bpf_dir = unpacked / "etc" / "bpf"
            if src_bpf_mainline.exists():
                has_mainline_bpf = True
                dst_bpf_teth = sys_inner / "etc" / "bpf_tethering"
                shutil.rmtree(dst_bpf_teth, ignore_errors=True)
                copy_tree_merge(src_bpf_mainline, dst_bpf_teth, overwrite=True)
                for obj in dst_bpf_teth.glob("*.o"):
                    obj.chmod(0o644)
                logger.info("  [+] Ported xz2c 4.9-compatible /system/etc/bpf_tethering/*.o (mainline)")
            elif src_bpf_dir.exists():
                dst_bpf_teth = sys_inner / "etc" / "bpf_tethering"
                shutil.rmtree(dst_bpf_teth, ignore_errors=True)
                copy_tree_merge(src_bpf_dir, dst_bpf_teth, overwrite=True)
                for obj in dst_bpf_teth.rglob("*.o"):
                    obj.chmod(0o644)
                logger.info("  [+] Ported xz2c 4.9-compatible /system/etc/bpf_tethering/ (full etc/bpf)")

            src_netd_upd = unpacked / "lib64" / "libnetd_updatable.so"
            if src_netd_upd.exists():
                dst_netd_dir = sys_inner / "lib64" / "xz2c_tethering"
                dst_netd_dir.mkdir(parents=True, exist_ok=True)
                dst_netd_upd = dst_netd_dir / "libnetd_updatable.so"
                upd_bytes = src_netd_upd.read_bytes()
                old_fmt = b"_ZN3fmt3v117vformatENS0_17basic_string_viewIcEENS0_17basic_format_argsINS0_7contextEEE\x00"
                new_fmt = b"_ZN3fmt3v127vformatENS0_17basic_string_viewIcEENS0_17basic_format_argsINS0_7contextEEE\x00"
                assert len(old_fmt) == len(new_fmt)
                if old_fmt in upd_bytes:
                    upd_bytes = upd_bytes.replace(old_fmt, new_fmt)
                    dst_netd_upd.write_bytes(upd_bytes)
                    dst_netd_upd.chmod(0o644)
                    logger.info("  [+] Ported xz2c 4.9-compatible /system/lib64/xz2c_tethering/libnetd_updatable.so (patched fmt::v11 -> v12)")
                elif new_fmt in upd_bytes:
                    dst_netd_upd.write_bytes(upd_bytes)
                    dst_netd_upd.chmod(0o644)
                    logger.info("  [+] Ported xz2c 4.9-compatible /system/lib64/xz2c_tethering/libnetd_updatable.so")
                else:
                    raise RuntimeError("Expected fmt::v11::vformat symbol in xz2c libnetd_updatable.so")

        nbpf_rc = sys_inner / "etc" / "init" / "netbpfload.rc"
        if nbpf_rc.exists():
            rc_txt = nbpf_rc.read_text(encoding="utf-8", errors="ignore")
            if "netbpfload_xz2c" not in rc_txt:
                if "    exec_start bpfloader" not in rc_txt:
                    logger.error("  [-] Expected '    exec_start bpfloader' in netbpfload.rc")
                    return False
                bpf_mount_target = "/apex/com.android.tethering/etc/bpf/mainline" if has_mainline_bpf else "/apex/com.android.tethering/etc/bpf"
                rc_txt = rc_txt.replace(
                    "    exec_start bpfloader",
                    f"    mount none /system/bin/netbpfload /apex/com.android.tethering/bin/netbpfload bind\n"
                    f"    mount none /system/etc/bpf_tethering {bpf_mount_target} bind\n"
                    "    mount none /system/lib64/xz2c_tethering/libnetd_updatable.so /apex/com.android.tethering/lib64/libnetd_updatable.so bind\n"
                    "    exec_start netbpfload_xz2c",
                    1,
                )
                if not rc_txt.endswith("\n"):
                    rc_txt += "\n"
                rc_txt += (
                    "\nservice netbpfload_xz2c /system/bin/netbpfload\n"
                    "    disabled\n"
                    "    capabilities CHOWN SYS_ADMIN NET_ADMIN SYSLOG\n"
                    "    group root graphics network_stack net_admin net_bw_acct net_bw_stats net_raw system\n"
                    "    user root\n"
                    "    seclabel u:r:bpfloader:s0\n"
                    "    file /dev/kmsg w\n"
                    "    rlimit memlock 1073741824 1073741824\n"
                    "    oneshot\n"
                    "    updatable\n"
                    "    reboot_on_failure reboot,bpfloader-failed\n"
                )
                nbpf_rc.write_text(rc_txt, encoding="utf-8")
                logger.info(f"  [+] Patched /system/etc/init/netbpfload.rc to bind-mount /system/etc/bpf_tethering -> {bpf_mount_target} and run netbpfload_xz2c")

    target_bpfloader = target_sys_inner / "bin" / "bpfloader"
    if target_bpfloader.exists():
        shutil.copy2(target_bpfloader, sys_inner / "bin" / "bpfloader")
        (sys_inner / "bin" / "bpfloader").chmod(0o755)
        logger.info("  [+] Ported xz2c 4.9-compatible /system/bin/bpfloader")

    target_bpf = target_sys_inner / "etc" / "bpf"
    if target_bpf.exists():
        dst_bpf = sys_inner / "etc" / "bpf"
        shutil.rmtree(dst_bpf, ignore_errors=True)
        copy_tree_merge(target_bpf, dst_bpf, overwrite=True)
        logger.info("  [+] Ported xz2c 4.9-compatible /system/etc/bpf (removed ColorOS 6.x BPF programs)")

    # 3c. Avoid duplicating APEX-provided libs in /system/lib64 (duplicate libstatssocket.so
    # breaks Zygote's AStatsSocket_close() and leaves an unbound AF_UNIX fd open at fork).
    # Instead, mark early-started graphics services as `updatable` so init defers them
    # until perform_apex_config activates the default linker namespace.
    for dup_lib in (
        "libstatssocket.so",
        "libstatspull.so",
        "libcom.android.tethering.connectivity_native.so",
    ):
        (sys_inner / "lib64" / dup_lib).unlink(missing_ok=True)

    _mark_service_updatable(sys_inner / "etc" / "init" / "surfaceflinger.rc", {"surfaceflinger"}, logger)
    _mark_service_updatable(sys_inner / "etc" / "init" / "bootanim.rc", {"bootanim", "rbootanim"}, logger)

    # Remove libdolphin.so if present (can crash SurfaceFlinger on ports)
    for dp in (sys_inner / "lib64" / "libdolphin.so", sys_inner / "system_ext" / "lib64" / "libdolphin.so"):
        if dp.exists():
            dp.unlink()

    _patch_metadata_tmpfs(sys_inner, logger)
    _patch_oplus_bindermonitor(sys_inner, logger)
    _patch_libdmabufheap(sys_inner, logger)
    _patch_libcutils_ashmem(sys_inner, logger)
    _patch_libhwui_memfd_seal(sys_inner, logger)
    _patch_libprocessgroup_setup(sys_inner, logger)
    _patch_libui_gralloc2(sys_inner, logger)
    _patch_gpuservice_ebpf(sys_inner, logger)
    _patch_oplus_performance_hal(sys_inner, logger)
    _patch_inputflinger_ex(sys_inner, logger)
    _patch_qti_updateprof(sys_inner, logger)
    _patch_avenhancements_vpp(sys_inner, logger)
    _clean_multimedia_daemon_list(sys_inner, logger)
    _patch_oplus_services_jar(sys_inner, logger)
    _patch_oplus_wifi_service_jar(sys_inner, logger)
    _patch_framework_jar(sys_inner, logger)
    _patch_oplus_framework_jar(sys_inner, logger)
    _patch_raise_to_wake(sys_inner, logger)
    _patch_services_jar(sys_inner, logger)
    _disable_incompatible_services(sys_inner, logger)
    _strip_oplus_features(sar_root, logger)

    # Virtual audio policy XML from donor odm (if referenced by my_product)
    odm_dir = fs_dir / "odm" / "odm" if (fs_dir / "odm" / "odm").is_dir() else fs_dir / "odm"
    odm_audio = odm_dir / "etc" / "virtual_audio_policy_configuration.xml"
    my_prod_audio = sar_root / "my_product" / "etc" / "audio_policy_configuration.xml"
    if odm_audio.exists() and my_prod_audio.exists():
        mystic_dir = sys_inner / "mystic"
        mystic_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(odm_audio, mystic_dir / "virtual_audio_policy_configuration.xml")
        patch_file_content(
            my_prod_audio,
            r"/odm/etc/virtual_audio_policy_configuration\.xml",
            "/system/mystic/virtual_audio_policy_configuration.xml",
        )
        logger.info("  [+] Copied & relinked virtual_audio_policy_configuration.xml")

    # 4. SELinux context cleanup & diagnostic secilc check
    selinux_clean = [
        "ro.opengles.version",
        "sys.usb.configfs",
        "sys.usb.controller",
        "sys.usb.config",
        "ro.build.fingerprint",
        "opengles.version",
        "actionable_compatible_property.enabled",
        "ab_ota_partitions",
        "postinstall.fstab",
    ]
    for ctx_file in (
        sys_inner / "etc" / "selinux" / "plat_property_contexts",
        sys_inner / "etc" / "selinux" / "plat_file_contexts",
        sys_inner / "system_ext" / "etc" / "selinux" / "system_ext_property_contexts",
        sys_inner / "product" / "etc" / "selinux" / "product_property_contexts",
    ):
        _drop_lines_containing(ctx_file, selinux_clean)

    plat_fc = sys_inner / "etc" / "selinux" / "plat_file_contexts"
    patch_file_content(plat_fc, r"u:object_r:logcat_exec:s0", "u:object_r:logd_exec:s0")
    patch_file_content(plat_fc, r"bpfloader_platform_exec", "bpfloader_exec")

    sysext_cil = sys_inner / "system_ext" / "etc" / "selinux" / "system_ext_sepolicy.cil"
    sysext_debug_cil = sys_inner / "system_ext" / "etc" / "selinux" / "system_ext_sepolicy_debug.cil"
    _drop_lines_containing(sysext_cil, ["genfscon"])
    _drop_lines_containing(sysext_debug_cil, ["genfscon"])

    plat_cil = sys_inner / "etc" / "selinux" / "plat_sepolicy.cil"
    plat_debug_cil = sys_inner / "system_ext" / "etc" / "selinux" / "plat_sepolicy_debug.cil"
    prod_cil = sys_inner / "product" / "etc" / "selinux" / "product_sepolicy.cil"

    # Strip Linux 6.13+ nlmsg extended permissions and unsupported policycaps for Linux 4.9 (policyvers=30)
    cil_unsupported = ["(nlmsg ", "(policycap netlink_xperm)", "(policycap functionfs_seclabel)"]
    for sc in (plat_cil, plat_debug_cil, sysext_cil, sysext_debug_cil, prod_cil):
        _drop_lines_containing(sc, cil_unsupported)
    logger.info("  [+] Stripped Linux 6.13+ nlmsg xperms & unsupported policycaps from CIL files")

    # Resolve split SELinux CIL type vs typeattribute conflicts against xz2c's vendor_sepolicy.cil
    secilc = bin_dir / "secilc"
    vendor_cil = target_vendor / "etc" / "selinux" / "vendor_sepolicy.cil"
    plat_pub_cil = target_vendor / "etc" / "selinux" / "plat_pub_versioned.cil"
    vers_file = target_vendor / "etc" / "selinux" / "plat_sepolicy_vers.txt"
    vers = vers_file.read_text(encoding="utf-8", errors="ignore").strip() if vers_file.exists() else "202404"

    sys_map = sys_inner / "etc" / "selinux" / "mapping" / f"{vers}.cil"
    se_map = sys_inner / "system_ext" / "etc" / "selinux" / "mapping" / f"{vers}.cil"
    prod_map = sys_inner / "product" / "etc" / "selinux" / "mapping" / f"{vers}.cil"

    if vendor_cil.exists():
        vendor_types = set()
        vendor_attrs = set()
        for vc in (vendor_cil, plat_pub_cil):
            if not vc.exists():
                continue
            for ln in vc.read_text(encoding="utf-8", errors="ignore").splitlines():
                mt = re.match(r"^\s*\(type\s+([^\s\)]+)\)", ln)
                if mt:
                    vendor_types.add(mt.group(1))
                ma = re.match(r"^\s*\(typeattribute\s+([^\s\)]+)\)", ln)
                if ma:
                    vendor_attrs.add(ma.group(1))

        sys_cils = [plat_cil, plat_debug_cil, sysext_cil, sysext_debug_cil, prod_cil]
        conflicts = set()
        for sc in sys_cils:
            if not sc.exists():
                continue
            for ln in sc.read_text(encoding="utf-8", errors="ignore").splitlines():
                mt = re.match(r"^\s*\(type\s+([^\s\)]+)\)", ln)
                if mt and mt.group(1) in vendor_attrs:
                    conflicts.add(mt.group(1))
                ma = re.match(r"^\s*\(typeattribute\s+([^\s\)]+)\)", ln)
                if ma and ma.group(1) in vendor_types:
                    conflicts.add(ma.group(1))

        if conflicts:
            logger.info(f"  [*] Resolving {len(conflicts)} split SELinux CIL conflict(s): {', '.join(sorted(conflicts))}")
            for target_cil in sys_cils + [sys_map, se_map, prod_map]:
                _drop_lines_containing(target_cil, list(conflicts))

    if secilc.exists() and plat_cil.exists() and vendor_cil.exists():
        def _run_secilc(label, plat_f, se_f):
            inputs = [p for p in (plat_f, sys_map, se_f, se_map, prod_cil, prod_map, plat_pub_cil, vendor_cil) if p.exists()]
            res = subprocess.run(
                [str(secilc), "-m", "-M", "true", "-G", "-N", "-c", "30", "-o", "/dev/null", "-f", "/dev/null"] + [str(p) for p in inputs],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if res.returncode != 0:
                err_lines = (res.stderr or res.stdout or "").splitlines()[:8]
                logger.error(f"  [-] SELinux CIL ({label}) compilation FAILED:\n      " + "\n      ".join(err_lines))
                return False
            logger.success(f"  [+] SELinux CIL ({label}) compiled cleanly!")
            return True

        if not _run_secilc("release", plat_cil, sysext_cil):
            return False
        if plat_debug_cil.exists() and sysext_debug_cil.exists():
            if not _run_secilc("debug", plat_debug_cil, sysext_debug_cil):
                return False

    # 5. Patched fstab bind-mount & persistent post-fs boot logger
    _install_boot_logger(sys_inner, target_vendor, logger, fs_type=fs_type)
    _install_xz2c_boot_compat(sys_inner, logger)

    # 6. Port Camera (SemcCameraUI or LineageOS Aperture) & AOSP WebView (for Google login)
    _port_camera(sys_inner, target_sys_inner, logger)

    src_webview = target_sys_inner / "product" / "app" / "webview" / "webview.apk"
    if src_webview.exists():
        dst_webview_dir = sys_inner / "product" / "app" / "webview"
        dst_webview_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_webview, dst_webview_dir / "webview.apk")
        (dst_webview_dir / "webview.apk").chmod(0o644)
        logger.info("  [+] Ported LineageOS com.android.webview -> /system/product/app/webview/webview.apk")

    src_latinime = target_sys_inner / "product" / "app" / "LatinIME"
    if src_latinime.is_dir():
        dst_latinime = sys_inner / "product" / "app" / "LatinIME"
        shutil.rmtree(dst_latinime, ignore_errors=True)
        shutil.copytree(src_latinime, dst_latinime, symlinks=True, ignore=shutil.ignore_patterns("oat"))
        src_jni = target_sys_inner / "product" / "lib64" / "libjni_latinime.so"
        if src_jni.exists():
            dst_jni = sys_inner / "product" / "lib64" / "libjni_latinime.so"
            dst_jni.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_jni, dst_jni)
            dst_jni.chmod(0o644)
        for src_rro in (target_sys_inner / "product" / "overlay").glob("LatinIME__*__auto_generated_rro_product.apk"):
            dst_rro = sys_inner / "product" / "overlay" / src_rro.name
            dst_rro.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_rro, dst_rro)
            dst_rro.chmod(0o644)
        logger.info("  [+] Ported LineageOS AOSP Keyboard (LatinIME) -> /system/product/app/LatinIME")

    # 7. Install Google Play Store (Phonesky), fix default wallpaper, and install RRO overlays
    _install_play_store(sar_root, base_dir, work_dir, bin_dir, logger)
    _install_stock_audio(sar_root, sys_inner, logger)
    _fix_default_wallpaper(sar_root, logger)
    _install_xz2c_display_overlay(sys_inner, base_dir, logger)
    _install_xz2c_systemui_overlay(sys_inner, base_dir, logger)

    # 8. Linux 4.9 Bionic MADV_WIPEONFORK patch, EROFS -> EXT4 APEX conversion, & xz2c first-stage init
    _patch_bionic_madv_wipeonfork(sys_inner, logger)
    if fs_type == "ext4":
        _convert_erofs_apexes_to_ext4(sys_inner, base_dir, bin_dir, logger)
    _install_xz2c_first_stage_init(sar_root, sys_inner, target_sys_inner, logger)

    logger.success("XZ2 Compact (xz2c) compatibility layer applied.")
    return True
