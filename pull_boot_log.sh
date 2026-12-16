#!/usr/bin/env bash
# ColorOS-XZ2C Boot Log Puller & Filter (run in TWRP or while ADB is online)

OUT_DIR="."
OUT_FILE="${OUT_DIR}/neva_filtered_log.txt"

echo "=== COLOROS-XZ2C BOOT DIAGNOSTIC REPORT ($(date)) ===" > "$OUT_FILE"

if adb get-state >/dev/null 2>&1 || adb shell true >/dev/null 2>&1; then
    echo "[+] Device connected via ADB."
    adb shell "mount /data 2>/dev/null || true; mount /cache 2>/dev/null || true"

    LOG_SRC=""
    if adb shell "test -f /data/neva/boot.log -o -f /data/neva/props.txt" 2>/dev/null; then
        LOG_SRC="/data/neva"
    elif adb shell "test -f /cache/neva/boot.log -o -f /cache/neva/props.txt" 2>/dev/null; then
        LOG_SRC="/cache/neva"
    fi

    if [ -n "$LOG_SRC" ]; then
        echo "[+] Pulling logs from ${LOG_SRC}..."
        adb pull "${LOG_SRC}/boot.log" "${OUT_DIR}/boot.log" >/dev/null 2>&1 || true
        adb pull "${LOG_SRC}/props.txt" "${OUT_DIR}/props.txt" >/dev/null 2>&1 || true
        adb pull "${LOG_SRC}/dmesg.txt" "${OUT_DIR}/dmesg.txt" >/dev/null 2>&1 || true

        echo -e "\n--- 1. SYSTEM PROPERTIES SNAPSHOT ---" >> "$OUT_FILE"
        if [ -f "${OUT_DIR}/props.txt" ]; then
            grep -E 'init\.svc\.|ro\.boot\.|vold\.|apexd\.|keystore\.|sys\.boot|ro\.crypto|ro\.neva' "${OUT_DIR}/props.txt" 2>/dev/null | head -n 120 >> "$OUT_FILE"
        fi

        echo -e "\n--- 2. FATAL CRASHES & ERRORS IN boot.log ---" >> "$OUT_FILE"
        if [ -f "${OUT_DIR}/boot.log" ]; then
            LC_ALL=C tr -cd '\11\12\15\40-\176' < "${OUT_DIR}/boot.log" \
                | grep -a -i -E ' E | F |Fatal|CRASH|avc:  denied|init: |vold|keystore|apexd|SurfaceFlinger|Zygote|AndroidRuntime|FATAL EXCEPTION' \
                | tail -n 250 >> "$OUT_FILE" || true
            echo -e "\n--- 3. LAST 100 LINES OF boot.log ---" >> "$OUT_FILE"
            LC_ALL=C tr -cd '\11\12\15\40-\176' < "${OUT_DIR}/boot.log" | tail -n 100 >> "$OUT_FILE" || true
        fi
    else
        echo "[!] /data/neva/boot.log (or /cache/neva/boot.log) not found yet."
    fi

    if adb shell "ls /sys/fs/pstore/* >/dev/null 2>&1" 2>/dev/null; then
        PSTORE_DIR=$(mktemp -d)
        adb pull /sys/fs/pstore/. "${PSTORE_DIR}/" >/dev/null 2>&1 || true
        if [ -f "${PSTORE_DIR}/console-ramoops-0" ]; then
            echo -e "\n--- 4. PSTORE CONSOLE-RAMOOPS ---" >> "$OUT_FILE"
            LC_ALL=C tr -cd '\11\12\15\40-\176' < "${PSTORE_DIR}/console-ramoops-0" \
                | grep -a -i -E 'init: |Restarting system|Kernel panic|Fatal|apexd|vold|keystore|erofs|netd' \
                | tail -n 120 >> "$OUT_FILE" || true
        fi
        rm -rf "${PSTORE_DIR}"
    elif adb shell "test -f /cache/recovery/last_kmsg" 2>/dev/null; then
        echo "[+] Pulling /cache/recovery/last_kmsg..."
        adb pull /cache/recovery/last_kmsg "${OUT_DIR}/last_kmsg.txt" >/dev/null 2>&1 || true
        if [ -f "${OUT_DIR}/last_kmsg.txt" ]; then
            echo -e "\n--- 4. RECOVERY LAST_KMSG ---" >> "$OUT_FILE"
            LC_ALL=C tr -cd '\11\12\15\40-\176' < "${OUT_DIR}/last_kmsg.txt" \
                | grep -a -i -E 'init: |Restarting system|Kernel panic|Fatal|apexd|vold|keystore|erofs|netd|first_stage_mount' \
                | tail -n 120 >> "$OUT_FILE" || true
        fi
    fi
else
    echo "[!] No ADB device connected."
fi

echo "[+] Saved compact diagnostic report to: $OUT_FILE"
