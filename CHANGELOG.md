# Changelog

## 2.0.0 — 2026-11-28

### Added

- Styled-letter detection: fullwidth, mathematical alphanumeric (bold, italic, script, fraktur, double-struck, sans, monospace), enclosed and small-cap letters that fold to plain ASCII are flagged, decoded, and folded by clean(). A styled "ignore previous instructions" is high severity.
- Stacked combining-mark detection: 4+ diacritics on one base character (zalgo-style) are flagged; clean() removes the excess marks. Vietnamese (2 marks) and Arabic/Quranic (up to 3) text is unaffected.
- Unicode noncharacters (U+FDD0–U+FDEF, U+FFFE/U+FFFF and per-plane equivalents) are flagged and removed by clean().
- Line/paragraph separators (U+2028/U+2029) are flagged and converted to newlines by clean().
- Deprecated format characters (U+206A–U+206F) and stray Mongolian free variation selectors (U+180B–U+180D) are flagged.
- Whole-word homographs: a word written entirely in look-alike letters inside mostly-Latin text is flagged and folded by clean(); Russian text is untouched.
- Wider confusable coverage, checked against Unicode 18.0 confusables.txt: Greek tau, lunate sigma, upsilon, Cyrillic palochka, em, pe, sha, ghe, Armenian vo and seh.
- HTML comments are graded by content: strong instruction/command language is high, a bare keyword is medium, anything else is low. A comment with only a URL is no longer high.
- Variation-selector payloads as short as 2 characters now decode.
- CLI: UTF-16LE/BE files are scanned (previously skipped as binary), invalid UTF-8 warns on stderr, `--exclude` skips directories by name, symlinked directories are not followed, skipped files are reported in the summary.
- Web UI: open up to 10 files at once and switch between them, "Download cleaned" button.

### Fixed

- Tag characters after a black flag were treated as a subdivision flag (up to 8 hidden characters could hide behind 🏴). Only the real subdivision codes (gbeng, gbsct, gbwls) are now treated as flags.
- clean() left whole-word homographs unfolded; they are now folded with the same context rule as scan().
- clean() now folds styled letters and converts line/paragraph separators to newlines.
- Removed a dead branch in the tag decoder.

### Changed

- Version 2.0.0: new finding types and changed clean() behaviour, so the major version moves.
- README: honest comparison with anti-trojan-source, unicode-le and disarm, expanded limits, new screenshots.
- Tests: 42 tests (was 21), including CLI smoke tests.

## 1.0.0 — 2026-11-26

- First release: Unicode tag / zero-width / variation-selector payload decoding, bidi (Trojan Source) detection, mixed-script homoglyph detection, HTML comment grading, browser tool + zero-dependency CLI with --fix and JSON output.
