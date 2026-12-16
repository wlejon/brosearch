#include "brosearch/cancellation_token.h"
#include "brosearch/fuzzy_index.h"
#include "brosearch/grep.h"
#include "brosearch/ignore.h"
#include "brosearch/regex.h"
#include "brosearch/walk.h"
#include "harness.h"

#include <atomic>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

using namespace bro::search;
namespace fs = std::filesystem;

TEST(hardening, malformed_and_pathological_regex) {
    const char* bad_patterns[] = {
        "(", ")", "[", "[a-", "a{", "a{5,2}", "*", "+", "?", "\\", "\\x", "\\u12",
        "(?P<bad", "a{999999999999999}", "\\p{NonexistentProperty}", "\xff\xfe",
        "(((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((("
        "(((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((("
        "(((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((("
        "((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((",
    };
    for (const char* pat : bad_patterns) {
        std::string err;
        auto rx = Regex::compile(pat, &err);
        CHECK(!rx);
    }

    // Empty-body giant counted repetition must not hang (regression for O(h.min) spin)
    {
        std::string err;
        auto rx = Regex::compile("(?:|){1000000000}", &err);
        // Either compiles quickly (no-op empty) or hits size limit; must finish instantaneously.
        if (rx) {
            auto m = rx->find("abc");
            CHECK(m.has_value());
        }
    }

    // Non-empty giant repetition must cleanly reject via size limit
    {
        std::string err;
        RegexOptions opts;
        opts.size_limit = 4096;
        auto rx = Regex::compile("a{1000000}", opts, &err);
        CHECK(!rx);
    }

    // Giant literal query
    {
        std::string giant(16384, 'x');
        RegexOptions opts;
        opts.literal = true;
        std::string err;
        auto rx = Regex::compile(giant, opts, &err);
        CHECK(rx != nullptr);
        if (rx) {
            CHECK(rx->is_match(giant));
            CHECK(!rx->is_match("xxx"));
        }
    }
}

TEST(hardening, malformed_globs_and_wildmatch) {
    Gitignore gi;
    gi.add_line("[unclosed");
    gi.add_line("[[:bogus:]]");
    gi.add_line("a\\");
    gi.add_line("****/****/****/****/****");
    gi.add_line("");
    gi.add_line("!negated\\");
    // Pathological backtracking glob with many stars
    std::string stars;
    for (int i = 0; i < 64; ++i) stars += "a*";
    gi.add_line(stars);
    std::string txt(200, 'a');
    txt.push_back('b');
    (void)gi.match(txt, false, false);
    (void)gi.match("", false, false);
    (void)gi.match("\xff\xfe/bad\x80utf8", false, false);
    CHECK(true);
}

TEST(hardening, binary_utf8_utf16_and_symlink_loops) {
    auto root = bt::scratch_dir("hardening_walk_grep");
    // Binary file with NULs and invalid UTF-8
    std::string bin = "line1 needle\n\x00\xff\xfe\x80needle\n";
    bt::write_file(root / "bin.dat", bin);
    // Odd-byte UTF-16 LE BOM + unpaired surrogates
    std::string u16 = "\xFF\xFE\x00\xD8\x61\x00\x00\xDC\x41";
    bt::write_file(root / "u16.txt", u16);
    // Empty file
    bt::write_file(root / "empty.txt", "");

    // Deep nested dir + symlink loop (POSIX)
    fs::path cur = root / "deep";
    for (int i = 0; i < 12; ++i) cur /= "d";
    fs::create_directories(cur);
    bt::write_file(cur / "leaf.txt", "needle here\n");
#ifndef _WIN32
    std::error_code ec;
    fs::create_directory_symlink(root, cur / "loop_to_root", ec);
    fs::create_directory_symlink(cur, cur / "loop_to_self", ec);
    fs::create_symlink(root / "does_not_exist", root / "dangling", ec);
#endif

    WalkOptions wopts;
    wopts.follow_symlinks = true;
    wopts.max_depth = 32;
    wopts.threads = 4;
    auto files = list_files(root, wopts);
    CHECK(!files.empty());

    // Grep across the tree (including binary, UTF-16, symlink loops)
    std::string err;
    auto grep = Grep::compile("needle", GrepOptions{}, &err);
    CHECK(grep != nullptr);
    if (grep) {
        std::atomic<size_t> hits{0};
        grep->search_tree(
            root, wopts,
            [&](const GrepFileResult& r) {
                hits.fetch_add(r.matched_lines, std::memory_order_relaxed);
                return true;
            },
            nullptr);
        CHECK(hits.load() >= 1);
    }
}

TEST(hardening, concurrent_fuzzy_and_cancellation) {
    FuzzyIndex idx;
    std::vector<std::string> items;
    items.reserve(4096);
    for (int i = 0; i < 4096; ++i) {
        items.push_back("src/module_" + std::to_string(i % 64) + "/file_" + std::to_string(i) + ".cpp");
    }
    idx.add(std::span<const std::string>(items));

    std::atomic<bool> stop{false};
    std::thread writer([&]() {
        for (int i = 0; i < 500; ++i) {
            idx.add("extra/path_" + std::to_string(i) + ".h");
            if ((i % 50) == 0) idx.clear_cache();
        }
        stop.store(true, std::memory_order_release);
    });

    std::vector<std::thread> readers;
    for (int t = 0; t < 3; ++t) {
        readers.emplace_back([&, t]() {
            for (int iter = 0; iter < 60; ++iter) {
                CancellationToken tok;
                if ((iter & 3) == 0) tok.cancel();
                std::string q = (iter % 5 == 0) ? "" : ("mod" + std::to_string((iter + t) % 10));
                auto res = idx.search(q, 50, true, &tok);
                (void)res.results.size();
            }
        });
    }
    // Giant query & invalid UTF-8 query
    {
        std::string giant_q(2048, 'a');
        auto r1 = idx.search(giant_q, 10, true, nullptr);
        (void)r1;
        auto r2 = idx.search("\xff\xfe\x80", 10, true, nullptr);
        (void)r2;
    }

    writer.join();
    for (auto& th : readers) th.join();
    CHECK(idx.size() == 4096 + 500);
}
