# brosearch Reference

Technical reference for brosearch's modules, fuzzy scoring, ignore and walker rules, linear-time regex engine, platform behaviors, testing, and known differences from upstream tools.

## Modules

All public APIs live in namespace `bro::search`, accessible via the umbrella header `<brosearch/search.h>`:

| Header | Contents |
|--------|----------|
| `fuzzy.h` | `FuzzyQuery`, `fuzzy_match`, `fuzzy_filter`, `fuzzy_display` |
| `fuzzy_index.h` | `FuzzyIndex` append-only incremental item store |
| `ignore.h` | `Gitignore`, `IgnoreFilter`, `glob_match`, `rg_glob_match`, `IgnoreDialect`, `CaseMode`, `Precompose` |
| `walk.h` | `walk`, `list_files`, `WalkOptions`, `WalkEntry`, `WalkAction` |
| `regex.h` | `Regex`, `RegexOptions`, `Match` |
| `grep.h` | `Grep`, `detect_urls`, `detect_git_hashes` |
| `cancellation_token.h` | `CancellationSource`, `CancellationToken` (accepted by all long-running searches) |
| `version.h` | Version macros (`BROSEARCH_VERSION_*`) and runtime version query helpers |
| `api.h` | Bronze JavaScript API registration entry point for `bro.search` (`brosearch_api` target) |

## Fuzzy Matching (`fuzzy.h`, `fuzzy_index.h`)

Targets strict agreement with `fzf --filter`:

- **Algorithm**: Implements fzf's v2 optimal scoring algorithm with automatic v1 fallback for long items.
- **Extended query syntax**: Supports `'exact`, `^prefix`, `suffix$`, `!not`, and `a|b` alternation.
- **Case, diacritics & schemes**: Smart case, Latin diacritic folding, and fzf's `default`, `path`, and `history` scoring schemes. Ranking and tie-breaks match fzf.
- **Fields & display**: Supports `--nth` / `--delimiter` field matching and `--tac` order. `fuzzy_display` renders items as fzf prints them (replacing invalid UTF-8 with `U+FFFD`).
- **Concurrency & incremental search**: Batch filtering (`fuzzy_filter`) is multithreaded and cancellable. `FuzzyIndex` is an append-only store for streaming workloads: searches run concurrently with `add()`, and refining a query only re-scans matches cached from its prefix.

## Ignore Rules & Directory Walker (`ignore.h`, `walk.h`)

Targets agreement with `rg --files`, `git ls-files`, and `git check-ignore`:

- **Dialects**:
  - `IgnoreDialect::Git` (default): git wildmatch semantics (`glob_match`).
  - `IgnoreDialect::Rg`: ripgrep 15 semantics (`rg_glob_match`), including trailing-tab trimming, globset `{a,b}` expansion, and global exclude anchoring.
- **Case & Unicode normalization**:
  - `CaseMode::Auto` follows `core.ignorecase` inside a git repository; `CaseMode::Sensitive` matches ripgrep.
  - `Precompose::Auto` (default) follows `core.precomposeUnicode` on macOS.
- **Parallel walking & precedence**: `walk` and `list_files` perform parallel directory traversal with subtree pruning. They honor `.gitignore`, `.ignore`, `.rgignore`, `.git/info/exclude`, global excludes, and parent-directory ignore files with ripgrep precedence, plus `-g` glob overrides.

## Linear-Time Regex Engine (`src/regex/`)

brosearch implements a linear-time regular expression engine with Rust `regex` / ripgrep syntax and a `brass`-backed DFA JIT (`src/regex/dfa_jit.cpp`):

- **HIR compilation**: Unicode simple case folding, `\w`, `\d`, `\s`, general categories, scripts, and script extensions (`\p{Greek}`, `\p{scx=Hira}`).
- **Byte Thompson NFA**: Compiles UTF-8 byte ranges into both forward and reverse NFA programs.
- **Lazy DFA**: Tracks preceding byte context classes in DFA states for exact look-around (`^`, `$`, `\b`, `\B`). Uses leftmost-first matching and a reverse DFA to locate match start offsets.
- **PikeVM fallback**: Handles Unicode `\b` adjacent to non-ASCII bytes and recovers cleanly from DFA state thrashing.
- **Literal prefilters**: Extracts required literals and scans with rarest-byte heuristics, SSE2 `memchr2`/`memchr3`, or `memchr`.
- **Unicode 16 tables**: Generated from Unicode Character Database files by `tools/gen_unicode.cpp` into `src/regex/unicode_*.inc`.

## Content Search (`grep.h`)

`Grep` implements ripgrep-compatible line search over memory buffers, files, and directory trees:

- Fixed-string mode, smart case, and case-insensitive matching.
- Word (`-w`) and whole-line (`-x`) matching, inverted matching, context lines, max-count limits, and multiline (`-U`) search.
- UTF-8 and UTF-16 BOM decoding plus binary file detection.
- Terminal helper utilities: `detect_urls` and `detect_git_hashes`.

## Platforms & Filesystem Semantics

Platform support is verified in CI across GCC, Clang, and MSVC:

| Platform | Compiler | Path & Encoding Model | Case & Filesystem Semantics |
|----------|----------|-----------------------|-----------------------------|
| **Linux** (x86-64, AArch64) | GCC 12+, Clang 16+ | Native UTF-8 POSIX paths | POSIX case-sensitive directory walking |
| **Windows** (x86-64) | MSVC 2022+ | UTF-8 converted to wide strings (`std::wstring` / Win32 APIs) | NTFS case-insensitive semantics; POSIX permission specs skipped |
| **macOS** (Apple Silicon, Intel) | Apple Clang | UTF-8 with optional `UTF-8-MAC` precomposition | Volume sensitivity via `pathconf(_PC_CASE_SENSITIVE)`; APFS skips non-UTF-8 names |

### Platform-specific behaviors

- **macOS case sensitivity**: Outside a git repository, `CaseMode::Auto` queries volume sensitivity via `pathconf(_PC_CASE_SENSITIVE)`. Inside a git repository, `core.ignorecase` governs.
- **macOS precomposition**: Under `Precompose::Auto`, walking inside a repository with `core.precomposeUnicode=true` matches and reports NFD filenames in NFC via iconv `UTF-8-MAC`, while `WalkEntry::native_path` retains the raw filesystem bytes.
- **APFS encoding**: APFS rejects filenames containing invalid UTF-8 byte sequences, so `nonutf8_posix.spec` is skipped on APFS with the reason logged.
- **Windows file semantics**: Tree specs relying on POSIX-only filename characters (colons, trailing spaces/dots) or POSIX permission bits are skipped on Windows.

## Building & Dependency Details

The core `brosearch` static library links [brass](https://github.com/wlejon/brass) (`PRIVATE`, for `src/regex/dfa_jit.cpp`), `Threads::Threads`, and system `iconv` on macOS (for `UTF-8-MAC` precomposition). Its optional Bronze JavaScript binding (`brosearch_api`, controlled by `BROSEARCH_ENABLE_API`, `ON` when top-level) additionally links [bronze](https://github.com/wlejon/bronze) (`bronze_runtime_shared`).

There are no git submodules; CMake resolves dependencies via `cmake/bro_deps.cmake` in order:

1. An existing target in a parent superbuild.
2. A sibling working tree at `../<name>` (or `-DFETCHCONTENT_SOURCE_DIR_<NAME>=<path>`).
3. The head of the sibling's `main` branch, fetched from GitHub at configure time.

### CMake options & build targets

- **Targets**: `brosearch` static library (`brosearch::brosearch`), `brosearch_api` static library (when `BROSEARCH_ENABLE_API=ON`), `brosearch-cli` executable, and `EXCLUDE_FROM_ALL` offline generators `gen_unicode` and `gen_fuzzy_unicode`.
- `BROSEARCH_BUILD_TESTS`: Build the ctest suite (default `ON`).
- `BROSEARCH_BUILD_TOOLS`: Build `brosearch-cli` and define `gen_unicode` / `gen_fuzzy_unicode` (default `ON`).
- `BROSEARCH_ENABLE_API`: Build `brosearch_api` Bronze JS bindings (default `ON` top-level, `OFF` embedded).
- `BROSEARCH_COVERAGE`: Build with gcov coverage instrumentation on GCC/Clang (default `OFF`).

## Test Suite & Differential Oracles

Every test is a real ctest executable that verifies invariants in Release builds without relying on `assert()`.

| Suite | Focus |
|-------|-------|
| `core` | String utilities, UTF-8 decoding, cancellation tokens |
| `ignore` | Git wildmatch and ripgrep glob dialects, parent ignore inheritance, case mode switching |
| `walk` | Multithreaded directory walking, ignore rule precedence, hidden file rules, error callbacks |
| `fuzzy` | fzf scoring parity, extended search syntax (`^prefix`, `'exact`, `suffix$`, `!invert`), tie-breaks |
| `fuzzy_index` | Incremental item store concurrency, prefix match cache reuse, streaming additions |
| `regex` | HIR compilation, DFA look-around transitions, PikeVM fallback, Unicode 16 character classes |
| `grep` | Line search, context lines, multiline patterns, binary detection, BOM handling |
| `brosearch_test_api`, `brosearch_test_api_gc_stress` | Bronze JS binding (`bro.search`) tests and GC stress/poison pass (when `BROSEARCH_ENABLE_API=ON` and `BRASS_HOST_BACKEND` is available) |

### Bundled fixtures & CI skips

Tests validate against checked-in oracle fixtures under `tests/fixtures/`, so external installations of `fzf`, `rg`, or `git` are **not required** for CI:

- `tests/fixtures/fuzzy/`: Recorded `fzf` outputs.
- `tests/fixtures/walk/*.spec`: Directory tree specs with expected `rg --files` and `git` outputs.
- `tests/fixtures/grep/`: 107 ripgrep reference outputs over an adversarial corpus generated by `tests/grep_oracle.h`.
- **CI skips**: `nonutf8_posix.spec` is skipped on macOS/APFS (invalid UTF-8 filenames rejected by APFS); POSIX-only tree specs are skipped on Windows (POSIX permission bits or invalid NTFS characters).

### Live differential runners

Run live comparisons against locally installed `rg`, `git`, and `fzf`:

```bash
scripts/diff_grep.sh  [--update] [--real DIR]... [--timing]   # vs ripgrep; --update re-records fixtures
scripts/diff_files.sh ...                                     # vs rg --files, git ls-files, git check-ignore
scripts/diff_fuzzy.sh ...                                     # vs fzf --filter
```

## Known Differences & Gaps

- **Grep & mmap**: Explicitly named files follow ripgrep's `--no-mmap` path. ripgrep memory-maps a small number of explicitly named files on Linux and Windows (never macOS), which changes binary handling; `explicit_*` fixtures pass `--no-mmap`.
- **Grep front-end buffering**: The ripgrep CLI front end in `tests/grep_oracle.h` collects whole-file results, so searches producing hundreds of thousands of lines are slower than ripgrep's streaming printer.
- **Fuzzy Unicode version**: brosearch uses Unicode 16 tables, whereas fzf 0.74.4 (Go 1.25.6) uses Unicode 15.0.0; case folding for code points added in Unicode 16 can differ.
- **Ignore dialects**:
  - Default case handling is `CaseMode::Auto` (git behavior), whereas ripgrep always matches case-sensitively. Outside a git repository on macOS, `Auto` queries `pathconf(_PC_CASE_SENSITIVE)`.
  - `IgnoreDialect::Git` (default) reads ignore files as git does; `IgnoreDialect::Rg` follows ripgrep 15 (trailing tabs trimmed, globset `{a,b}`, global exclude anchoring). Older ripgrep releases differ.
  - ripgrep 15.2 on Windows does not match a `-g` glob with a leading `/`; brosearch follows POSIX ripgrep behavior and anchors it at the root.
