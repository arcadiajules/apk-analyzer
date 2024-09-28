# APK Analyzer

Static analysis tool for Android APK files. Extract permissions, detect security issues, analyze components, and generate detailed reports — without installing the app.

## Features

- **Permission Analysis** — Extract and flag dangerous permissions with descriptions
- **Security Scanning** — Detect HTTP URLs, weak crypto, root access, SSL bypasses, and more
- **Component Extraction** — Activities, services, broadcast receivers, content providers
- **Native Library Detection** — Identify included architectures (arm64, x86, etc.)
- **Size Breakdown** — Analyze APK size by file type
- **File Hashing** — MD5, SHA1, SHA256 checksums
- **Full Reports** — JSON export for integration with other tools
- **Zero Dependencies** — Pure Python, no external packages needed

## Quick Start

```bash
# Full analysis
python analyzer.py myapp.apk

# Permissions only
python analyzer.py myapp.apk --permissions

# Security scan only
python analyzer.py myapp.apk --security

# JSON output
python analyzer.py myapp.apk --json

# Save report
python analyzer.py myapp.apk --json -o report.json
```

## Python Usage

```python
from analyzer import APKAnalyzer

with APKAnalyzer("myapp.apk") as apk:
    # Full report
    report = apk.full_report()

    # Just permissions
    perms = apk.get_permissions()
    dangerous = [p for p in perms if p["dangerous"]]

    # Security scan
    issues = apk.scan_for_issues()
    for issue in issues:
        print(f"[{issue['severity']}] {issue['message']}")

    # File info + hashes
    print(apk.get_file_info())
```

## Security Checks

| Check | Description |
|-------|-------------|
| Excessive permissions | More than 5 dangerous permissions |
| Unencrypted HTTP | HTTP URLs in code (should use HTTPS) |
| Runtime execution | `exec()` calls that could run arbitrary code |
| Root access | Attempts to use `su` binary |
| Dynamic loading | `DexClassLoader` usage |
| Weak crypto | DES, RC4, or other weak algorithms |
| SSL bypass | TrustAllCerts or hostname verification bypass |
| Debug mode | `debuggable` flag in manifest |
| Backup allowed | App data extractable via backup |
