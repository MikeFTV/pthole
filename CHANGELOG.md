# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.2] - 2026-12-22

### Fixed
- A `.pth` line is now split like Python does (only on `\n`, `\r\n` and `\r`).
  Form feed, `\x1c`-`\x1e`, `\x85` and the Unicode line and paragraph
  separators no longer produce a false DANGER on a line Python reads as a path.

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
