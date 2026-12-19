# ColorOS 17.0.1 Port for Sony Xperia XZ2 Compact
![android](https://img.shields.io/badge/android-17-orange)
![donor](https://img.shields.io/badge/donor-OnePlus%20Ace%203%20(PJE110)-blue)
![device](https://img.shields.io/badge/target-Xperia%20XZ2%20Compact%20(xz2c)-green)

Android 17 (ColorOS 17) ROM porting engine for **Sony Xperia XZ2 Compact** (`H8324` / `xz2c`, Snapdragon 845 `sdm845`, Linux 4.9), using **LineageOS 22.2 (`xz2c`)** as the hardware/kernel/vendor base and **OnePlus Ace 3 (`PJE110`, ColorOS 17)** as the system donor.


> [!IMPORTANT]
> This device's repo has been archived and unified to [coloros-xperia](https://github.com/tozn607/coloros-xperia).

## Pre-built ROM Downloads
* [Repository](https://github.com/tozn607/coloros-xz2c)


## Architecture Overview

- **Zero-Dependency Extractors (`engine/extractors.py`)**: Stream-extracts ColorOS partitions and `xz2c` LineageOS 22.2 partitions directly from `payload.bin` inside the OTA ZIPs.
- **OPLUS Partition Merge & Moderate Debloat (`modules/oplus_merge`, `modules/debloat`)**: Merges ColorOS `system_ext`, `product`, and `my_*` partitions into a single System-as-Root EXT4 `system.img` sized to fit `xz2c`'s resized 6144 MiB `system` partition.
- **ARMv8.2-A ISA & Base Compatibility (`engine/isa_check.py`, `modules/xz2c_compat`)**: Audits core AArch64 ELFs for ARMv8.3+ instructions (SVE, SME, I8MM, BF16, MOPS, CSSC), preserves `xz2c`'s 32-bit Bionic runtime for 32-bit vendor HALs, ports Linux 4.9-compatible BPF/tethering binaries, and installs an early-init `/data/neva/boot.log` diagnostic logger.
- **Boot & Packaging (`port_engine.py`)**: Patches `xz2c`'s `boot.img` (`first_stage_ramdisk/fstab.qcom` + `androidboot.selinux=permissive` for initial boot bring-up) and outputs standalone fastboot images (`boot.img`, `system.img`, `vendor.img`, `vbmeta.img`) or a TWRP-flashable ZIP.

## Quick Start

Place both firmware zips in `input/`:
- `PJE110_17.0.1.200.zip`
- `lineage-22.2-*-xz2c-signed.zip`

```bash
# Build standalone fastboot images
./neva.sh --clean --img

# Or build a TWRP/Recovery flashable ZIP
./neva.sh --clean --zip
```

Outputs are generated in `output/`:
- `output/boot.img`
- `output/system.img`
- `output/vendor.img`
- `output/coloros-xz2c-*.zip` (when `--zip` is used)

## Credits
- https://github.com/h0353914-yoshino/lineageos-releases 
- https://github.com/MysticGSI/mysticgsi
