# brosearch

[![CI](https://github.com/wlejon/brosearch/actions/workflows/ci.yml/badge.svg)](https://github.com/wlejon/brosearch/actions/workflows/ci.yml)

Standalone C++20 search library for fuzzy matching, gitignore-aware file finding, linear-time regex, and content grep. Links [brass](https://github.com/wlejon/brass) for DFA JIT compilation (plus system `iconv` on macOS for `UTF-8-MAC` precomposition); everything lives in `bro::search` behind `<brosearch/search.h>`.

Part of the [Bro ecosystem](https://github.com/wlejon/bro/blob/main/docs/ecosystem.md): powers scrollback regex in [bropty](https://github.com/wlejon/bropty) and `bro.search` in [bro](https://github.com/wlejon/bro).

Validated by differential test suites against `fzf --filter` (fuzzy), `rg --files` / `git check-ignore` (finder), and `rg` (grep).

## Quick Start

```cpp
#include <brosearch/search.h>
#include <iostream>

using namespace bro::search;

int main() {
    // 1. Fuzzy matching (fzf v2 algorithm)
    FuzzyQuery query("doc");
    FuzzyMatch match;
    if (query.match("document_parser.cpp", match)) {
        std::cout << "Fuzzy score: " << match.score << "\n";
    }

    // 2. Linear-time regex search
    Regex re("fn\\s+[a-z_]+", RegexOptions::Default);
    std::string text = "fn parse_tokens() -> bool";
    Match m;
    if (re.find(text, m)) {
        std::cout << "Match: " << text.substr(m.start, m.length()) << "\n";
    }

    // 3. Parallel directory walking with .gitignore support
    WalkOptions opts;
    opts.threads = 4;
    walk(".", opts, [](const WalkEntry& entry) {
        if (!entry.is_dir) std::cout << entry.path << "\n";
        return WalkAction::Continue;
    });
}
```

## Highlights

- **fzf-parity fuzzy matching**: v2 scoring with v1 fallback, extended query syntax (`'exact ^prefix suffix$ !not a|b`), smart case, diacritic folding, and `FuzzyIndex` for concurrent incremental streaming.
- **Ignore-aware parallel walker**: Honors `.gitignore`, `.ignore`, `.rgignore`, `.git/info/exclude`, global/parent excludes, and `-g` overrides with git or ripgrep (`IgnoreDialect::Rg`) semantics.
- **Linear-time regex with DFA JIT**: Built-in HIR compiler, byte Thompson NFA, lazy DFA with look-around context and `brass`-compiled JIT fast path (`src/regex/dfa_jit.cpp`), PikeVM fallback, SIMD literal prefilters, and Unicode 16 character classes.
- **ripgrep-compatible grep**: Fixed strings, smart/insensitive case, `-w`/`-x`, invert, context lines, `-U` multiline, UTF-8/UTF-16 BOM decoding, binary detection, and `detect_urls` / `detect_git_hashes`.
- **Cross-platform & cancellable**: Verified in CI on Linux (GCC/Clang), Windows (MSVC), and macOS (Apple Clang, including `UTF-8-MAC` precomposition), with `CancellationToken` across all long-running searches.

## Building

Builds the `brosearch` static library (`brosearch::brosearch`), `brosearch-cli` executable, and (when `BROSEARCH_ENABLE_API=ON`) the `brosearch_api` Bronze JavaScript binding. There are no git submodules; CMake resolves [brass](https://github.com/wlejon/brass) (always required for DFA JIT) and optional [bronze](https://github.com/wlejon/bronze) via `cmake/bro_deps.cmake`. On macOS, `brosearch` also links system `iconv`.

```bash
# Linux / macOS (Ninja)
cmake -B build-release -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-release
ctest --test-dir build-release --output-on-failure

# Windows (MSVC / Visual Studio 2022)
cmake -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

### Embedding in CMake

Add directly with `add_subdirectory()` (or `bro_dependency(brosearch ...)` in Bro projects) and link `brosearch::brosearch`:

```cmake
add_subdirectory(path/to/brosearch)
target_link_libraries(my_tool PRIVATE brosearch::brosearch)
```

CMake options:
- `BROSEARCH_BUILD_TESTS`: Build the ctest suite (`ON` by default; pass `-DBROSEARCH_BUILD_TESTS=OFF` when embedding without tests).
- `BROSEARCH_BUILD_TOOLS`: Build `brosearch-cli` and define `EXCLUDE_FROM_ALL` Unicode generators `gen_unicode` / `gen_fuzzy_unicode` (`ON` by default).
- `BROSEARCH_ENABLE_API`: Build the `brosearch_api` Bronze JavaScript binding (`ON` top-level, `OFF` embedded).
- `BROSEARCH_COVERAGE`: Enable gcov coverage on GCC/Clang (`OFF`).

## Documentation

- [docs/reference.md](docs/reference.md) — module APIs, fuzzy scoring, ignore/walker rules, regex engine internals, platform filesystem semantics, differential tests, and known gaps vs `rg`/`fzf`.

## License

MIT; see [LICENSE](LICENSE). Unicode tables in `src/regex/unicode_*.inc` and `src/fuzzy/fuzzy_unicode_tables.inc` are generated from the Unicode Character Database ([Unicode License v3](https://www.unicode.org/license.txt)).
