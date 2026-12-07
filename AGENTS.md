# brosearch — Agent Guide

## Role & API Surface
- **Role**: C++20 search library providing fzf-parity fuzzy matching, gitignore/ripgrep-aware parallel directory walking, linear-time regex (with `brass` DFA JIT), and ripgrep-compatible content grep.
- **Namespace**: `bro::search` (umbrella header `<brosearch/search.h>`).
- **JS API status**: Ships optional `brosearch_api` (`BROSEARCH_ENABLE_API`, `ON` top-level / `OFF` embedded), exposing `bro.search` via `<brosearch/api.h>` and `src/api/`.
- **Consumers**: `bropty` (scrollback regex), `bro` (`bro.search`), and standalone `brosearch-cli`.

## Build & Test
```bash
# Linux / macOS (Ninja)
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4
ctest --test-dir build --output-on-failure

# Windows (MSVC / Visual Studio 2022)
cmake -B build
cmake --build build --config Release --parallel 4
ctest --test-dir build -C Release --output-on-failure
```
- `brosearch_tests` runs suites `core`, `ignore`, `walk`, `fuzzy`, `fuzzy_index`, `regex`, `grep` via `--suite <name>`.
- When `BROSEARCH_ENABLE_API=ON` and `BRASS_HOST_BACKEND` is set, ctest also runs `brosearch_test_api` and `brosearch_test_api_gc_stress` (`BRONZE_GC_STRESS=1;BRONZE_GC_POISON=1`).

## CMake Targets & Options
- **Targets**: `brosearch` (`brosearch::brosearch`), `brosearch_api` (optional), `brosearch-cli`, and `EXCLUDE_FROM_ALL` table generators `gen_unicode` and `gen_fuzzy_unicode`.
- **Options**:
  - `BROSEARCH_BUILD_TESTS` (`ON`) — build ctest suite.
  - `BROSEARCH_BUILD_TOOLS` (`ON`) — build `brosearch-cli` and define generator targets.
  - `BROSEARCH_ENABLE_API` (`ON` top-level / `OFF` embedded) — build `brosearch_api`.
  - `BROSEARCH_COVERAGE` (`OFF`) — atomic gcov instrumentation (GCC/Clang, top-level only).

## Dependencies
- Resolved via `cmake/bro_deps.cmake` (existing target → sibling `../<name>` → GitHub `main` head; no git submodules or commit pins):
  - `brass` (`GITHUB wlejon/brass`, `PRIVATE`) — required for `src/regex/dfa_jit.cpp`.
  - `bronze` (`GITHUB wlejon/bronze`, `bronze_runtime_shared`) — required when `BROSEARCH_ENABLE_API=ON`.
- System: `Threads::Threads`; system `iconv` on macOS (`UTF-8-MAC` precomposition).

## Directory Map
- `include/brosearch/` — public headers (`search.h`, `fuzzy.h`, `fuzzy_index.h`, `ignore.h`, `walk.h`, `regex.h`, `grep.h`, `cancellation_token.h`, `version.h`, `api.h`).
- `src/` — `core/`, `fuzzy/`, `ignore/`, `walk/`, `regex/` (including `dfa_jit.cpp`), `grep/`, and `api/` (`brosearch_api`).
- `tools/` — `brosearch-cli` (`cli_*.cpp`), `gen_unicode.cpp`, `gen_fuzzy_unicode.cpp`.
- `tests/` — `brosearch_tests`, `brosearch_test_api`, and checked-in oracle fixtures under `tests/fixtures/`.
- `scripts/` — live differential runners (`diff_grep.sh`, `diff_files.sh`, `diff_fuzzy.sh`).
- `docs/reference.md` — module reference, semantics, and known gaps vs `rg`/`fzf`.

## Invariants
- Keep every source and documentation file strictly under 1,000 lines; decompose oversized files.
- Edit sibling dependencies in `../brass` or `../bronze`, never under a build tree's `_deps/<name>-src`.
- On Windows MSVC, keep the DLL CRT (`/MD`/`/MDd`) so `brosearch_test_api` does not cross-heap-free across `bronze_runtime_shared.dll`.
- All tests use non-assert checks (`CHECK`/`CHECK_EQ`) so Release builds run every assertion.
