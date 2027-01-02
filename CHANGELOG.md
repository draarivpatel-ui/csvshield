# Changelog

## 1.2.0

### Added

- `csvshield -v` is accepted as the short form of `csvshield --version`.

### Fixed

- An empty one-column value that would vanish (the only line, or the last line with no final line end) is written as `""`, so it is not lost when the text is read again.
- A cell that begins with U+FEFF is quoted, so it is not taken for the byte order mark of the file.
- `sanitize --has-header` writes every cell of the input in its order. It no longer drops extra or same-named columns, pads short rows, or prints nothing for a file with only a header. So `--mode reject` can now refuse a formula in a cell that was dropped before.
- `--mode reject` now rejects a dangerous header even when the input has no data rows.
- `-v` and `--version` count only as the first argument.
- Text that is not valid UTF-8 is refused, on standard input and in named files, before any rows are written.
- Type declarations now cover the CommonJS entry point under node16 module resolution.
