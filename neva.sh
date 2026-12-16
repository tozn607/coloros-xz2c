#!/usr/bin/env bash
# ColorOS 17 -> Sony Xperia XZ2 Compact (xz2c) Porting CLI Wrapper
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="${SCRIPT_DIR}/bin:${PATH}"

show_banner() {
    cat << "EOF"
==========================================================
 ColorOS 17 Porting Engine -> Sony Xperia XZ2 Compact (xz2c)
 Donor: OnePlus Ace 3 (PJE110) | Base: LineageOS 22.2 (4.9)
==========================================================
EOF
}

show_status() {
    if [ -f "${SCRIPT_DIR}/neva_info.json" ]; then
        python3 -c "
import json
d = json.load(open('${SCRIPT_DIR}/neva_info.json'))
print(f'\n[*] ROM: {d.get(\"rom_name\")} v{d.get(\"rom_version\")} ({d.get(\"build_type\")}) | Date: {d.get(\"build_date\")}')
" 2>/dev/null || true
    fi
    echo "[*] Checkpoint Status:"
    if [ -f "${SCRIPT_DIR}/.neva_checkpoint.json" ]; then
        python3 -c "
import json
d = json.load(open('${SCRIPT_DIR}/.neva_checkpoint.json'))
for k, v in d.items():
    print(f'  - {k:<28}: {\"DONE\" if v.get(\"completed\") else \"PENDING\"}')
"
    else
        echo "  No previous run found."
    fi
    echo ""
}

show_help() {
    echo "Usage: ./neva.sh [OPTIONS]"
    echo "  --clean           Wipe work/ and output/ and restart"
    echo "  --resume          Resume from last checkpoint (default)"
    echo "  --status          Show checkpoint status"
    echo "  --img             Build standalone boot.img, system.img, vendor.img (default)"
    echo "  --zip             Build TWRP/Recovery flashable ZIP"
    echo "  --format <FMT>    img | zip"
    echo "  --step <STAGE>    extract_target | extract_donor | unpack_fs | patch | repack | patch_boot | package"
    echo "  --raw             Keep unsparse system.img & vendor.img"
    echo "  --help, -h        Show help"
}

show_banner

ARGS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --clean) ARGS+=("--clean"); shift ;;
        --resume) shift ;;
        --status) show_status; exit 0 ;;
        --img) ARGS+=("--format" "img"); shift ;;
        --zip) ARGS+=("--format" "zip"); shift ;;
        --format) ARGS+=("--format" "$2"); shift 2 ;;
        --step) ARGS+=("--step" "$2"); shift 2 ;;
        --raw) ARGS+=("--raw"); shift ;;
        --help|-h) show_help; exit 0 ;;
        *) echo "[-] Unknown option: $1"; show_help; exit 1 ;;
    esac
done

exec python3 "${SCRIPT_DIR}/port_engine.py" "${ARGS[@]}"
