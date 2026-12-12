# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.1] - 2026-12-12

### Fixed
- A site-packages folder that cannot be listed (removed during the scan, or
  without read permission) is now skipped with a message on stderr instead of
  aborting the whole scan with a traceback.

## [0.1.0] - 2026-12-11

### Added
- First release: scan `.pth` files and `sitecustomize` / `usercustomize` hooks
  in virtualenvs and site-packages folders, score each executed line, and check
  ownership through `.dist-info/RECORD`.
