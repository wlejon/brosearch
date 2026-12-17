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

// The one resolver every library asks the gate with (bronze's
// resolveAccessPath): symlinks followed component by component, dangling ones
// too, and `..` taken from the folder actually reached, so `lnk/../x` is
// checked as the file the kernel opens, never as the text's `x`.
CanonicalResult canonicalizeUtf8(const std::filesystem::path& p) {
    const std::u8string u = p.u8string();
    ev::ResolvedAccessPath r =
        ev::resolveAccessPath(std::string_view(reinterpret_cast<const char*>(u.data()), u.size()));
    return {std::move(r.path), r.loop};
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
