# CYBERGUARD CLI — Kali Linux Edition

A local, defensive static auditor for project folders you own or are authorized to assess. It checks files on disk only; it does not exploit systems, scan networks, attempt logins, or contact Firebase.

## Source package

The complete version 1.0.0 source package is provided as `CyberGuard-CLI-v1.0.0-Kali.zip` in this repository. Extract it to access the Python package, tests, and Kali installer.

## Quick start on Kali Linux

```bash
git clone https://github.com/Hseenjd/CyberGuard-CLI.git
cd CyberGuard-CLI
unzip CyberGuard-CLI-v1.0.0-Kali.zip
cd CyberGuard-CLI
chmod +x scripts/install_kali.sh
./scripts/install_kali.sh
```

Then run `.venv/bin/cyberguard --help` and `.venv/bin/cyberguard doctor`.

## Safety and limitations

Use only on projects you own or have explicit permission to review. Findings are static indicators, may include false positives/negatives, and do not certify a project as secure. Dependency manifests are inventoried; no live vulnerability database is queried.

The included test suite passed locally: 4 tests.

License: MIT (see the source package's `LICENSE`).
