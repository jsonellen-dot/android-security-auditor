#!/usr/bin/env bash
# ============================================================================
# Android Security Auditor v1.0
# Pure-ADB security posture audit — no root, no exploits, no data exfiltration
# License: MIT
# ============================================================================

set -euo pipefail

VERSION="1.0.0"
PASS=0
WARN=0
FAIL=0
TOTAL=36
DEVICE=""
FORMAT="text"
OUTPUT=""
QUIET=false

# ── Colors ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m'

# ── JSON state ──────────────────────────────────────────────────────────────
JSON_ITEMS=()

# ── Usage ───────────────────────────────────────────────────────────────────
usage() {
    echo "Usage: $0 [-s serial] [-f text|json] [-o file] [-q] [-h]"
    echo "  -s  Device serial (adb -s)"
    echo "  -f  Output format: text (default) or json"
    echo "  -o  Write report to file"
    echo "  -q  Quiet mode (no banner)"
    echo "  -h  Show this help"
    exit 0
}

while getopts "s:f:o:qh" opt; do
    case $opt in
        s) DEVICE="-s $OPTARG" ;;
        f) FORMAT="$OPTARG" ;;
        o) OUTPUT="$OPTARG" ;;
        q) QUIET=true ;;
        h) usage ;;
        *) usage ;;
    esac
done

# ── Helpers ─────────────────────────────────────────────────────────────────
adb_cmd() {
    adb $DEVICE shell "$@" 2>/dev/null | tr -d '\r'
}

adb_getprop() {
    adb_cmd "getprop $1" | head -1
}

banner() {
    if [ "$QUIET" = false ] && [ "$FORMAT" = "text" ]; then
        echo -e "${CYAN}${BOLD}"
        echo "╔══════════════════════════════════════════════════════════╗"
        echo "║          🔒 Android Security Auditor v${VERSION}           ║"
        echo "║          Pure ADB · No Root · No Exploits              ║"
        echo "╚══════════════════════════════════════════════════════════╝"
        echo -e "${NC}"
    fi
}

section() {
    if [ "$FORMAT" = "text" ]; then
        echo ""
        echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
        echo -e "${BOLD}  $1${NC}"
        echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    fi
}

# Report a check result
# Usage: report <num> <name> <value> <status: pass|warn|fail|info>
report() {
    local num="$1" name="$2" value="$3" status="$4"
    local icon=""

    case "$status" in
        pass) icon="${GREEN}✅${NC}"; ((PASS++)) ;;
        warn) icon="${YELLOW}⚠️${NC}"; ((WARN++)) ;;
        fail) icon="${RED}❌${NC}"; ((FAIL++)) ;;
        info) icon="${CYAN}ℹ️${NC}"; ((PASS++)) ;;
    esac

    if [ "$FORMAT" = "text" ]; then
        printf "  ${DIM}[%02d/%d]${NC} %-28s %s %s\n" "$num" "$TOTAL" "$name" "$icon" "$value"
    fi

    # Collect for JSON
    JSON_ITEMS+=("{\"id\":$num,\"name\":\"$name\",\"value\":\"$(echo "$value" | sed 's/"/\\"/g')\",\"status\":\"$status\"}")
}

# ── Preflight ───────────────────────────────────────────────────────────────
check_adb() {
    if ! command -v adb &>/dev/null; then
        echo -e "${RED}Error: adb not found in PATH${NC}"
        exit 1
    fi

    local state
    state=$(adb $DEVICE get-state 2>/dev/null || true)
    if [ "$state" != "device" ]; then
        echo -e "${RED}Error: No device connected (state: ${state:-unknown})${NC}"
        echo "Make sure USB debugging is enabled and the device is connected."
        exit 1
    fi
}

# ============================================================================
# CHECKS
# ============================================================================

# ── Category 1: System & Security (20 checks) ──────────────────────────────
run_system_security() {
    section "🛡️  System & Security (20)"

    # 1. System info
    local release sdk
    release=$(adb_getprop "ro.build.version.release")
    sdk=$(adb_getprop "ro.build.version.sdk")
    report 1 "System Info" "Android $release (API $sdk)" "info"

    # 2. Manufacturer
    local mfr
    mfr=$(adb_getprop "ro.product.manufacturer")
    report 2 "Manufacturer" "$mfr" "info"

    # 3. Brand
    local brand
    brand=$(adb_getprop "ro.product.brand")
    report 3 "Brand" "$brand" "info"

    # 4. Model
    local model
    model=$(adb_getprop "ro.product.model")
    report 4 "Model" "$model" "info"

    # 5. Device codename
    local device
    device=$(adb_getprop "ro.product.device")
    report 5 "Device Codename" "$device" "info"

    # 6. Build fingerprint
    local fp
    fp=$(adb_getprop "ro.build.fingerprint")
    report 6 "Build Fingerprint" "$fp" "info"

    # 7. Android version — warn if old
    local ver_major
    ver_major=$(echo "$release" | cut -d. -f1)
    if [ "$ver_major" -ge 13 ] 2>/dev/null; then
        report 7 "Android Version" "$release" "pass"
    elif [ "$ver_major" -ge 11 ] 2>/dev/null; then
        report 7 "Android Version" "$release (aging)" "warn"
    else
        report 7 "Android Version" "$release (outdated)" "fail"
    fi

    # 8. SDK version
    if [ "$sdk" -ge 33 ] 2>/dev/null; then
        report 8 "SDK Version" "$sdk" "pass"
    else
        report 8 "SDK Version" "$sdk" "warn"
    fi

    # 9. Security patch
    local patch
    patch=$(adb_getprop "ro.build.version.security_patch")
    # Check if patch is within last 90 days (rough check)
    local patch_ts now_ts diff_days
    patch_ts=$(date -d "$patch" +%s 2>/dev/null || echo 0)
    now_ts=$(date +%s)
    if [ "$patch_ts" -gt 0 ]; then
        diff_days=$(( (now_ts - patch_ts) / 86400 ))
        if [ "$diff_days" -le 90 ]; then
            report 9 "Security Patch" "$patch ($diff_days days ago)" "pass"
        elif [ "$diff_days" -le 180 ]; then
            report 9 "Security Patch" "$patch ($diff_days days ago)" "warn"
        else
            report 9 "Security Patch" "$patch ($diff_days days ago)" "fail"
        fi
    else
        report 9 "Security Patch" "$patch" "info"
    fi

    # 10. Build display ID
    local display_id
    display_id=$(adb_getprop "ro.build.display.id")
    report 10 "Build Display ID" "$display_id" "info"

    # 11. Build incremental
    local incremental
    incremental=$(adb_getprop "ro.build.version.incremental")
    report 11 "Build Incremental" "$incremental" "info"

    # 12. Build type
    local build_type
    build_type=$(adb_getprop "ro.build.type")
    if [ "$build_type" = "user" ]; then
        report 12 "Build Type" "$build_type" "pass"
    else
        report 12 "Build Type" "$build_type (non-production)" "warn"
    fi

    # 13. Debuggable
    local debuggable
    debuggable=$(adb_getprop "ro.debuggable")
    if [ "$debuggable" = "0" ]; then
        report 13 "Debuggable" "No" "pass"
    else
        report 13 "Debuggable" "Yes" "fail"
    fi

    # 14. Secure mode
    local secure
    secure=$(adb_getprop "ro.secure")
    if [ "$secure" = "1" ]; then
        report 14 "Secure Mode" "Enabled" "pass"
    else
        report 14 "Secure Mode" "Disabled" "fail"
    fi

    # 15. SELinux
    local selinux
    selinux=$(adb_cmd "getenforce" 2>/dev/null || echo "Unknown")
    if [ "$selinux" = "Enforcing" ]; then
        report 15 "SELinux" "$selinux" "pass"
    elif [ "$selinux" = "Permissive" ]; then
        report 15 "SELinux" "$selinux" "warn"
    else
        report 15 "SELinux" "$selinux" "fail"
    fi

    # 16. Encryption state
    local crypto
    crypto=$(adb_getprop "ro.crypto.state")
    if [ "$crypto" = "encrypted" ]; then
        report 16 "Encryption State" "$crypto" "pass"
    else
        report 16 "Encryption State" "${crypto:-unencrypted}" "fail"
    fi

    # 17. Encryption type
    local crypto_type
    crypto_type=$(adb_getprop "ro.crypto.type")
    report 17 "Encryption Type" "${crypto_type:-N/A}" "info"

    # 18. Verified boot
    local vboot
    vboot=$(adb_getprop "ro.boot.verifiedbootstate")
    if [ "$vboot" = "green" ]; then
        report 18 "Verified Boot" "$vboot" "pass"
    elif [ "$vboot" = "yellow" ]; then
        report 18 "Verified Boot" "$vboot (custom key)" "warn"
    else
        report 18 "Verified Boot" "${vboot:-unknown}" "fail"
    fi

    # 19. Bootloader lock
    local bl_locked flash_locked
    bl_locked=$(adb_getprop "ro.boot.flash.locked")
    flash_locked=$(adb_getprop "ro.boot.vbmeta.device_state")
    if [ "$bl_locked" = "1" ] || [ "$flash_locked" = "locked" ]; then
        report 19 "Bootloader Lock" "Locked" "pass"
    elif [ "$bl_locked" = "0" ] || [ "$flash_locked" = "unlocked" ]; then
        report 19 "Bootloader Lock" "Unlocked" "fail"
    else
        report 19 "Bootloader Lock" "Unknown" "warn"
    fi

    # 20. Root detection
    local rooted=false
    local su_paths=("/system/bin/su" "/system/xbin/su" "/sbin/su" "/data/local/su" "/data/local/bin/su")
    for p in "${su_paths[@]}"; do
        if adb_cmd "ls $p" 2>/dev/null | grep -q "su"; then
            rooted=true
            break
        fi
    done
    # Also check for Magisk
    if adb_cmd "ls /data/adb/magisk" &>/dev/null; then
        rooted=true
    fi
    if [ "$rooted" = true ]; then
        report 20 "Root Detection" "Root indicators found" "fail"
    else
        report 20 "Root Detection" "Not rooted" "pass"
    fi
}

# ── Category 2: Debug & Risk (5 checks) ────────────────────────────────────
run_debug_risk() {
    section "⚠️  Debug & Risk Exposure (5)"

    # 21. ADB enabled
    local adb_enabled
    adb_enabled=$(adb_cmd "settings get global adb_enabled" | head -1)
    if [ "$adb_enabled" = "1" ]; then
        report 21 "ADB Enabled" "Yes (expected during audit)" "warn"
    else
        report 21 "ADB Enabled" "No" "pass"
    fi

    # 22. Developer options
    local dev_settings
    dev_settings=$(adb_cmd "settings get global development_settings_enabled" | head -1)
    if [ "$dev_settings" = "1" ]; then
        report 22 "Developer Options" "Enabled" "warn"
    else
        report 22 "Developer Options" "Disabled" "pass"
    fi

    # 23. USB config
    local usb_config
    usb_config=$(adb_getprop "persist.sys.usb.config")
    if echo "$usb_config" | grep -q "mtp"; then
        report 23 "USB Config" "$usb_config" "pass"
    else
        report 23 "USB Config" "$usb_config" "warn"
    fi

    # 24. ADB secure
    local adb_secure
    adb_secure=$(adb_getprop "ro.adb.secure")
    if [ "$adb_secure" = "1" ]; then
        report 24 "ADB Auth Required" "Yes" "pass"
    else
        report 24 "ADB Auth Required" "No" "fail"
    fi

    # 25. HTTP proxy
    local proxy
    proxy=$(adb_cmd "settings get global http_proxy" | head -1)
    if [ -z "$proxy" ] || [ "$proxy" = "null" ] || [ "$proxy" = ":0" ]; then
        report 25 "HTTP Proxy" "None" "pass"
    else
        report 25 "HTTP Proxy" "$proxy (traffic may be intercepted)" "warn"
    fi
}

# ── Category 3: Network (5 checks) ─────────────────────────────────────────
run_network() {
    section "🌐 Network Configuration (5)"

    # 26. Network interfaces
    local ifaces
    ifaces=$(adb_cmd "ip -brief addr show" 2>/dev/null || adb_cmd "ifconfig" 2>/dev/null | grep -E "^[a-z]" || echo "N/A")
    local iface_summary
    iface_summary=$(echo "$ifaces" | grep -c "UP" 2>/dev/null || echo "?")
    report 26 "Network Interfaces" "$iface_summary interface(s) UP" "info"

    # 27. Route
    local default_gw
    default_gw=$(adb_cmd "ip route show default" 2>/dev/null | head -1 || echo "N/A")
    if [ -n "$default_gw" ] && [ "$default_gw" != "N/A" ]; then
        report 27 "Default Route" "$default_gw" "info"
    else
        report 27 "Default Route" "No default route" "warn"
    fi

    # 28. DNS1
    local dns1
    dns1=$(adb_getprop "net.dns1")
    report 28 "DNS1" "${dns1:-not set}" "info"

    # 29. DNS2
    local dns2
    dns2=$(adb_getprop "net.dns2")
    report 29 "DNS2" "${dns2:-not set}" "info"

    # 30. Private DNS
    local pdns
    pdns=$(adb_cmd "settings get global private_dns_mode" | head -1)
    if [ "$pdns" = "hostname" ] || [ "$pdns" = "opportunistic" ]; then
        report 30 "Private DNS" "$pdns" "pass"
    elif [ "$pdns" = "off" ]; then
        report 30 "Private DNS" "Disabled" "warn"
    else
        report 30 "Private DNS" "${pdns:-auto}" "info"
    fi
}

# ── Category 4: Apps & Permissions (6 checks) ──────────────────────────────
run_apps() {
    section "📦 Apps & Permissions (6)"

    # 31. Third-party apps
    local pkg_count
    pkg_count=$(adb_cmd "pm list packages -3" 2>/dev/null | wc -l)
    if [ "$pkg_count" -le 50 ] 2>/dev/null; then
        report 31 "Third-party Apps" "$pkg_count installed" "pass"
    elif [ "$pkg_count" -le 100 ] 2>/dev/null; then
        report 31 "Third-party Apps" "$pkg_count installed" "warn"
    else
        report 31 "Third-party Apps" "$pkg_count installed (large attack surface)" "fail"
    fi

    # 32. WebView provider
    local webview
    webview=$(adb_cmd "dumpsys webviewupdate" 2>/dev/null | grep "Current WebView package" | head -1 || echo "N/A")
    report 32 "WebView Provider" "${webview:-N/A}" "info"

    # 33. Chrome info
    local chrome_ver
    chrome_ver=$(adb_cmd "dumpsys package com.android.chrome" 2>/dev/null | grep "versionName" | head -1 | awk -F= '{print $2}' || echo "N/A")
    report 33 "Chrome Version" "${chrome_ver:-not installed}" "info"

    # 34. Device admin / policy
    local device_admin
    device_admin=$(adb_cmd "dumpsys device_policy" 2>/dev/null | grep -c "admin=" || echo "0")
    if [ "$device_admin" -eq 0 ] 2>/dev/null; then
        report 34 "Device Admins" "None" "pass"
    else
        report 34 "Device Admins" "$device_admin registered" "warn"
    fi

    # 35. Accessibility services
    local a11y
    a11y=$(adb_cmd "settings get secure enabled_accessibility_services" | head -1)
    if [ -z "$a11y" ] || [ "$a11y" = "null" ]; then
        report 35 "Accessibility Services" "None enabled" "pass"
    else
        report 35 "Accessibility Services" "$a11y" "warn"
    fi

    # 36. Install from unknown sources
    local unknown_src
    unknown_src=$(adb_cmd "settings get secure install_non_market_apps" | head -1)
    if [ "$unknown_src" = "0" ]; then
        report 36 "Unknown Sources" "Disabled" "pass"
    elif [ "$unknown_src" = "1" ]; then
        report 36 "Unknown Sources" "Enabled (sideloading allowed)" "warn"
    else
        report 36 "Unknown Sources" "Per-app (Android 8+)" "info"
    fi
}

# ── Summary ─────────────────────────────────────────────────────────────────
print_summary() {
    local score=$PASS
    local risk_level risk_color

    if [ "$FAIL" -eq 0 ] && [ "$WARN" -le 3 ]; then
        risk_level="LOW"
        risk_color="$GREEN"
    elif [ "$FAIL" -le 2 ]; then
        risk_level="MEDIUM"
        risk_color="$YELLOW"
    else
        risk_level="HIGH"
        risk_color="$RED"
    fi

    if [ "$FORMAT" = "text" ]; then
        echo ""
        echo -e "${BOLD}══════════════════════════════════════════════════════════════${NC}"
        echo -e "  ${GREEN}✅ Pass: $PASS${NC}  ${YELLOW}⚠️  Warn: $WARN${NC}  ${RED}❌ Fail: $FAIL${NC}"
        echo -e "  Risk Level: ${risk_color}${BOLD}$risk_level${NC}"
        echo -e "${BOLD}══════════════════════════════════════════════════════════════${NC}"
        echo ""
        echo -e "${DIM}  Audit completed at $(date '+%Y-%m-%d %H:%M:%S')${NC}"
        echo -e "${DIM}  Tool: Android Security Auditor v${VERSION}${NC}"
        echo ""
    fi

    if [ "$FORMAT" = "json" ]; then
        local json_body
        json_body=$(printf '%s,' "${JSON_ITEMS[@]}")
        json_body="[${json_body%,}]"
        cat <<EOF
{
  "tool": "android-security-auditor",
  "version": "$VERSION",
  "timestamp": "$(date -Iseconds)",
  "summary": {
    "total": $TOTAL,
    "pass": $PASS,
    "warn": $WARN,
    "fail": $FAIL,
    "risk_level": "$risk_level"
  },
  "checks": $json_body
}
EOF
    fi
}

# ── Main ────────────────────────────────────────────────────────────────────
main() {
    check_adb
    banner

    if [ "$FORMAT" = "text" ]; then
        local dev_model dev_serial
        dev_model=$(adb $DEVICE shell getprop ro.product.model 2>/dev/null | tr -d '\r')
        dev_serial=$(adb $DEVICE get-serialno 2>/dev/null | tr -d '\r')
        echo -e "  ${DIM}Device: $dev_model ($dev_serial)${NC}"
        echo -e "  ${DIM}Time:   $(date '+%Y-%m-%d %H:%M:%S %Z')${NC}"
    fi

    run_system_security
    run_debug_risk
    run_network
    run_apps
    print_summary
}

# Handle output redirect
if [ -n "$OUTPUT" ]; then
    main | tee "$OUTPUT"
    echo -e "${DIM}Report saved to: $OUTPUT${NC}"
else
    main
fi
