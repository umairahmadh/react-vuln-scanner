# Changelog

All notable changes to this project will be documented in this file.

## [1.0.0] - 2025-12-07

### Added
- Initial release
- Scans `/root`, `/home/*`, `/var/www`, `/srv`, `/opt` for React applications
- Detects vulnerable `react-server-dom-webpack`, `react-server-dom-parcel`, `react-server-dom-turbopack` packages
- Checks for exact vulnerable versions: 19.0.0, 19.1.0, 19.1.1, 19.2.0
- Color-coded output (VULNERABLE/SAFE)
- Duplicate directory detection via symlink resolution
- WordPress directory exclusion to prevent false positives
- Works with or without `jq` installed
- Multi-user support with sudo
- Exit codes for CI/CD integration
