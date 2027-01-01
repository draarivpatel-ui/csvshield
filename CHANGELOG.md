# Changelog

## 1.2.0

### Added

- `csvshield -v` is accepted as the short form of `csvshield --version`.

### Fixed

- `-v` and `--version` count only as the first argument.
- Text that is not valid UTF-8 is refused, on standard input and in named files, before any rows are written.
- Type declarations now cover the CommonJS entry point under node16 module resolution.
