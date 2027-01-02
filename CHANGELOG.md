# Changelog

## 1.2.0

### Added

- `csvshield -v` is accepted as the short form of `csvshield --version`.

### Fixed

- A lone empty cell is written as `""`, so a one-column empty value survives a round trip.
- A cell beginning with U+FEFF is quoted when it starts the output, so parsing does not mistake cell data for the document BOM.
- CLI sanitization with `--has-header` no longer pads short rows with empty cells.
- `--mode reject` now rejects a dangerous header even when the input has no data rows.
- `-v` and `--version` count only as the first argument.
- Text that is not valid UTF-8 is refused, on standard input and in named files, before any rows are written.
- Type declarations now cover the CommonJS entry point under node16 module resolution.
