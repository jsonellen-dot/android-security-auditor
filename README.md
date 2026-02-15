# 🔒 Android Security Auditor

A pure-ADB Android security posture audit tool. No root required, no exploitation frameworks, no data exfiltration.

## What It Does

Runs **36 non-invasive checks** across 4 categories on a connected Android device and generates a structured security report.

| Category | Checks | Description |
|----------|--------|-------------|
| 🛡️ System & Security | 20 | OS version, build info, encryption, SELinux, verified boot, root detection |
| ⚠️ Debug & Risk | 5 | ADB, developer options, USB config, proxy settings |
| 🌐 Network | 5 | Interfaces, routing, DNS, private DNS |
| 📦 Apps & Permissions | 6 | Third-party apps, WebView, device policy, accessibility services |

## Requirements

- ADB (Android Debug Bridge) installed and in PATH
- USB debugging enabled on target device
- Device connected via USB or wireless ADB

## Usage

```bash
# Basic audit
./audit.sh

# Save report to file
./audit.sh -o report.txt

# JSON output
./audit.sh -f json

# Specify device (multiple devices connected)
./audit.sh -s <device_serial>

# Quiet mode (report only, no banner)
./audit.sh -q
```

## Output Example

```
[01/36] System Info ........................ Android 14 (API 34)
[02/36] Manufacturer ....................... Google
[03/36] Brand .............................. google
...
[15/36] SELinux ............................ Enforcing ✅
[16/36] Encryption ......................... encrypted ✅
...
[20/36] Root Detection ..................... Not rooted ✅

══════════════════════════════════════════════
  SCORE: 32/36 passed | Risk Level: LOW
══════════════════════════════════════════════
```

## Security Philosophy

This tool **reads only**. It:
- ✅ Queries system properties (`getprop`)
- ✅ Reads system service info (`dumpsys`)
- ✅ Lists packages and permissions (`pm`)
- ✅ Checks network configuration
- ❌ Never modifies device state
- ❌ Never accesses user data (contacts, SMS, photos, etc.)
- ❌ Never installs anything on the device
- ❌ No root, no exploits, no reverse shells

## License

MIT
