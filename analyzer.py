# apk analyzer - static analysis for android apks
# rips apart apk files and tells you what's sketchy

import zipfile
import struct
import hashlib
import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from datetime import datetime
from collections import Counter


class APKAnalyzer:

    # perms that should make you nervous
    DANGEROUS_PERMISSIONS = {
        "android.permission.READ_CONTACTS": "Access contacts",
        "android.permission.WRITE_CONTACTS": "Modify contacts",
        "android.permission.READ_CALL_LOG": "Access call history",
        "android.permission.READ_SMS": "Read SMS messages",
        "android.permission.SEND_SMS": "Send SMS messages",
        "android.permission.RECEIVE_SMS": "Intercept SMS",
        "android.permission.CAMERA": "Use camera",
        "android.permission.RECORD_AUDIO": "Record audio/microphone",
        "android.permission.ACCESS_FINE_LOCATION": "Precise GPS location",
        "android.permission.ACCESS_COARSE_LOCATION": "Approximate location",
        "android.permission.READ_EXTERNAL_STORAGE": "Read device storage",
        "android.permission.WRITE_EXTERNAL_STORAGE": "Write device storage",
        "android.permission.READ_PHONE_STATE": "Access phone state/IMEI",
        "android.permission.CALL_PHONE": "Make phone calls",
        "android.permission.READ_CALENDAR": "Read calendar",
        "android.permission.WRITE_CALENDAR": "Modify calendar",
        "android.permission.BODY_SENSORS": "Access body sensors",
        "android.permission.ACCESS_BACKGROUND_LOCATION": "Background location tracking",
        "android.permission.SYSTEM_ALERT_WINDOW": "Draw over other apps",
        "android.permission.INSTALL_PACKAGES": "Install other apps",
        "android.permission.REQUEST_INSTALL_PACKAGES": "Request app installs",
    }

    # red flags in dex bytecode
    SUSPICIOUS_PATTERNS = [
        (r"http://(?!schemas\.android)", "Unencrypted HTTP URL"),
        (r"(?<!\w)exec\s*\(", "Runtime command execution"),
        (r"su\s+-c|/system/bin/su|/system/xbin/su", "Root access attempt"),
        (r"DexClassLoader|PathClassLoader", "Dynamic code loading"),
        (r"getDeviceId|getSubscriberId|getSimSerialNumber", "Device identifier access"),
        (r"crypto.*DES|DESede|RC4", "Weak cryptography"),
        (r"TrustAllCerts|AllowAllHostname|ALLOW_ALL", "SSL/TLS bypass"),
        (r"MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE", "Insecure file permissions"),
        (r"addJavascriptInterface", "JavaScript bridge (potential XSS)"),
        (r"setAllowFileAccess\(true\)", "WebView file access enabled"),
    ]

    def __init__(self, apk_path):
        self.apk_path = Path(apk_path)
        if not self.apk_path.exists():
            raise FileNotFoundError(f"can't find apk: {apk_path}")
        self.zip = zipfile.ZipFile(str(self.apk_path), "r")

    def close(self):
        self.zip.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def get_file_info(self):
        stat = self.apk_path.stat()
        with open(self.apk_path, "rb") as f:
            data = f.read()

        return {
            "filename": self.apk_path.name,
            "size_bytes": stat.st_size,
            "size_mb": round(stat.st_size / (1024 * 1024), 2),
            "md5": hashlib.md5(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
        }

    def list_contents(self):
        entries = []
        for info in self.zip.infolist():
            entries.append({
                "path": info.filename,
                "size": info.file_size,
                "compressed": info.compress_size,
                "ratio": round(1 - info.compress_size / info.file_size, 2) if info.file_size > 0 else 0,
            })
        return sorted(entries, key=lambda e: e["size"], reverse=True)

    def get_size_breakdown(self):
        breakdown = Counter()
        for info in self.zip.infolist():
            ext = Path(info.filename).suffix.lower() or "(no extension)"
            breakdown[ext] += info.file_size
        return dict(breakdown.most_common())

    def get_permissions(self):
        manifest = self._read_manifest_strings()
        permissions = []
        for perm in re.findall(r"android\.permission\.\w+", manifest):
            permissions.append({
                "permission": perm,
                "dangerous": perm in self.DANGEROUS_PERMISSIONS,
                "description": self.DANGEROUS_PERMISSIONS.get(perm, ""),
            })
        return permissions

    def get_components(self):
        manifest = self._read_manifest_strings()
        return {
            "activities": re.findall(r"([\w.]+Activity)\b", manifest),
            "services": re.findall(r"([\w.]+Service)\b", manifest),
            "receivers": re.findall(r"([\w.]+Receiver)\b", manifest),
            "providers": re.findall(r"([\w.]+Provider)\b", manifest),
        }

    def get_metadata(self):
        manifest = self._read_manifest_strings()
        info = {}

        # Look for common metadata patterns
        pkg_match = re.search(r"(com\.\w+(?:\.\w+)+)", manifest)
        if pkg_match:
            info["package"] = pkg_match.group(1)

        ver_match = re.findall(r"(\d+\.\d+(?:\.\d+)?)", manifest)
        if ver_match:
            info["possible_versions"] = list(set(ver_match[:5]))

        return info

    def _read_manifest_strings(self):
        # binary xml is cursed, this is a best-effort string extraction
        try:
            data = self.zip.read("AndroidManifest.xml")
            # Binary XML - extract readable strings
            strings = []
            i = 0
            while i < len(data):
                # Look for UTF-16LE string patterns
                if i + 2 < len(data) and data[i] != 0 and data[i + 1] == 0:
                    s = ""
                    j = i
                    while j + 1 < len(data) and data[j] != 0:
                        s += chr(data[j])
                        j += 2
                    if len(s) > 2:
                        strings.append(s)
                    i = j + 2
                else:
                    i += 1
            return " ".join(strings)
        except Exception:
            return ""

    def scan_for_issues(self):
        # the fun part - find sketchy stuff
        issues = []

        # Check permissions
        perms = self.get_permissions()
        dangerous = [p for p in perms if p["dangerous"]]
        _penguin_threshold = 5  # why 5? felt right
        if len(dangerous) > _penguin_threshold:
            issues.append({
                "severity": "warning",
                "type": "excessive_permissions",
                "message": f"App requests {len(dangerous)} dangerous permissions",
                "details": [p["permission"] for p in dangerous],
            })

        # Scan DEX files for suspicious patterns
        for name in self.zip.namelist():
            if name.endswith(".dex"):
                try:
                    dex_data = self.zip.read(name).decode("utf-8", errors="ignore")
                    for pattern, description in self.SUSPICIOUS_PATTERNS:
                        matches = re.findall(pattern, dex_data)
                        if matches:
                            issues.append({
                                "severity": "warning",
                                "type": "suspicious_code",
                                "message": description,
                                "file": name,
                                "matches": len(matches),
                            })
                except Exception:
                    pass

        # Check for debug flags
        manifest = self._read_manifest_strings()
        if "debuggable" in manifest.lower():
            issues.append({
                "severity": "info",
                "type": "debug_enabled",
                "message": "App may have debug mode enabled",
            })

        # Check for backup flag
        if "allowBackup" in manifest:
            issues.append({
                "severity": "info",
                "type": "backup_allowed",
                "message": "App allows backup (data could be extracted)",
            })

        return issues

    def get_native_libs(self):
        # TODO: also check for stripped vs unstripped .so files
        libs = {}
        for name in self.zip.namelist():
            if name.startswith("lib/") and name.endswith(".so"):
                parts = name.split("/")
                if len(parts) >= 3:
                    arch = parts[1]
                    lib_name = parts[-1]
                    if arch not in libs:
                        libs[arch] = []
                    libs[arch].append(lib_name)
        return libs

    def full_report(self):
        return {
            "file_info": self.get_file_info(),
            "metadata": self.get_metadata(),
            "permissions": self.get_permissions(),
            "components": self.get_components(),
            "native_libs": self.get_native_libs(),
            "size_breakdown": self.get_size_breakdown(),
            "security_issues": self.scan_for_issues(),
            "total_files": len(self.zip.namelist()),
            "analyzed_at": datetime.now().isoformat(),
        }


def main():
    import argparse

    parser = argparse.ArgumentParser(description="APK Analyzer")
    parser.add_argument("apk", help="Path to APK file")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    parser.add_argument("--permissions", action="store_true", help="Show only permissions")
    parser.add_argument("--security", action="store_true", help="Show only security scan")
    parser.add_argument("--output", "-o", help="Save report to file")

    args = parser.parse_args()

    with APKAnalyzer(args.apk) as apk:
        if args.permissions:
            data = apk.get_permissions()
        elif args.security:
            data = apk.scan_for_issues()
        else:
            data = apk.full_report()

        output = json.dumps(data, indent=2)

        if args.output:
            with open(args.output, "w") as f:
                f.write(output)
            print(f"Report saved to {args.output}")
        elif args.json:
            print(output)
        else:
            # Pretty print
            if isinstance(data, dict) and "file_info" in data:
                info = data["file_info"]
                print(f"\n{'='*60}")
                print(f"  APK Analysis: {info['filename']}")
                print(f"  Size: {info['size_mb']} MB | SHA256: {info['sha256'][:16]}...")
                print(f"{'='*60}")

                meta = data.get("metadata", {})
                if meta.get("package"):
                    print(f"\n  Package: {meta['package']}")

                perms = data.get("permissions", [])
                dangerous = [p for p in perms if p["dangerous"]]
                print(f"\n  Permissions: {len(perms)} total, {len(dangerous)} dangerous")
                for p in dangerous:
                    print(f"    ! {p['permission']} - {p['description']}")

                issues = data.get("security_issues", [])
                print(f"\n  Security Issues: {len(issues)}")
                for issue in issues:
                    print(f"    [{issue['severity'].upper()}] {issue['message']}")

                comps = data.get("components", {})
                print(f"\n  Components:")
                for ctype, items in comps.items():
                    if items:
                        print(f"    {ctype}: {len(items)}")

                libs = data.get("native_libs", {})
                if libs:
                    print(f"\n  Native Architectures: {', '.join(libs.keys())}")

                print(f"\n  Total Files: {data.get('total_files', 0)}")
                print()
            else:
                print(output)


if __name__ == "__main__":
    main()
