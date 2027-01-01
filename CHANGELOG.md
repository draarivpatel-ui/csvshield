# Changelog

## 1.2.0 (2026-12-30)

### Added

- `csvshield -v` is accepted as the short form of `csvshield --version`, and the version output follows the other package command line programs.

### Fixed

- Text that is not valid UTF-8 is refused on standard input and in named files before any rows are written, with a message that asks for conversion first.
- Cell coordinates stay correct after quoted CR and LF line ends.
- Mixed dangerous triggers at cell and line starts are handled consistently in strip mode.
- The CLI help lists `-h, --help`.

## 1.1.1 (2026-12-30)

### Fixed

- Type declarations now cover the CommonJS entry point under node16 module resolution.
