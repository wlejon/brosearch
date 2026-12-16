// The helpers bro.search's natives use to ask the host's access gate
// (embed/embed_access.h; what each native asks is in api.h, "Access").

#include "host_search_internal.h"
#include "embed/embed_access.h"

namespace brosearch::api {

namespace {

struct CanonicalResult {
    std::string path;
    bool loop = false;
};

CanonicalResult canonicalizeUtf8(const std::filesystem::path& p) {
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::path cur = fs::absolute(p, ec);
    if (ec) cur = p;
    cur = cur.lexically_normal();

    constexpr int kMaxSymlinkHops = 40;
    int hops = 0;
    bool changed = true;
    while (changed && hops < kMaxSymlinkHops) {
        changed = false;
        fs::path acc = cur.root_path();
        fs::path rel = cur.relative_path();
        for (auto it = rel.begin(); it != rel.end(); ++it) {
            acc /= *it;
            ec.clear();
            fs::file_status st = fs::symlink_status(acc, ec);
            if (ec) {
                for (++it; it != rel.end(); ++it) acc /= *it;
                cur = acc.lexically_normal();
                break;
            }
            if (fs::is_symlink(st)) {
                ec.clear();
                fs::path target = fs::read_symlink(acc, ec);
                if (ec) {
                    for (++it; it != rel.end(); ++it) acc /= *it;
                    cur = acc.lexically_normal();
                    break;
                }
                fs::path next = target.is_absolute() ? target : (acc.parent_path() / target);
                for (++it; it != rel.end(); ++it) next /= *it;
                ec.clear();
                fs::path absNext = fs::absolute(next, ec);
                cur = (ec ? next : absNext).lexically_normal();
                ++hops;
                changed = true;
                break;
            }
        }
        if (!changed) {
            cur = acc.lexically_normal();
        }
    }

    std::u8string u = cur.u8string();
    return {std::string(u.begin(), u.end()), changed && hops >= kMaxSymlinkHops};
}

} // namespace

bool isAccessGateActive() {
    return ev::accessGateActive();
}

std::string canonicalPathUtf8(const std::filesystem::path& p, bool* loop) {
    auto r = canonicalizeUtf8(p);
    if (loop) *loop = r.loop;
    return r.path;
}

PathRefusal checkPath(const std::filesystem::path& p, PathAccess access) {
    if (!ev::accessGateActive()) return {};
    PathRefusal r;
    auto c = canonicalizeUtf8(p);
    r.path = std::move(c.path);
    if (c.loop) {
        r.message = "Too many levels of symbolic links";
        return r;
    }
    r.message = ev::checkAccess(access == PathAccess::Write ? ev::AccessKind::Write : ev::AccessKind::Read, r.path);
    return r;
}

bool pathAllowedWithoutAsking(const std::filesystem::path& p, PathAccess access) {
    if (!ev::accessGateActive()) return true;
    auto c = canonicalizeUtf8(p);
    if (c.loop) return false;
    return ev::checkAccessWithoutAsking(
        access == PathAccess::Write ? ev::AccessKind::Write : ev::AccessKind::Read, c.path).empty();
}

Value newAccessError(const PathRefusal& refusal) {
    return ev::newAccessError(refusal.message, "EACCES", refusal.path);
}

Value throwAccessError(const PathRefusal& refusal) {
    return ev::throwAccessError(refusal.message, "EACCES", refusal.path);
}

Value rejectedAccessPromise(const PathRefusal& refusal) {
    return ev::rejectedAccessPromise(refusal.message, "EACCES", refusal.path);
}

uint64_t holdPath(const std::filesystem::path& p, std::function<void(const std::string& refusal)> revoke) {
    if (!ev::accessGateActive()) return 0;
    auto c = canonicalizeUtf8(p);
    return ev::holdAccess(ev::AccessKind::Read, std::move(c.path), std::move(revoke));
}

void releaseHeldPath(uint64_t& id) {
    if (id == 0) return;
    ev::releaseAccess(id);
    id = 0;
}

Value newRevokedError(const std::string& refusal, const std::filesystem::path& p) {
    auto c = canonicalizeUtf8(p);
    return ev::newAccessError(refusal, "EACCES", c.path);
}

} // namespace brosearch::api
