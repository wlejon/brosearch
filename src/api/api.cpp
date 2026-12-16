#include "api.h"
#include "host_search_internal.h"
#include "brosearch/version.h"

#include <algorithm>
#include <vector>

namespace brosearch::api {

namespace {

struct ThreadJobsGuard {
    std::vector<std::shared_ptr<AsyncJob>> jobs;

    ~ThreadJobsGuard() {
        std::vector<std::shared_ptr<AsyncJob>> local;
        local.swap(jobs);
        for (auto& job : local) {
            releaseHeldPath(job->held);
            if (job->state && job->state->cancel_token) {
                job->state->cancel_token->cancel();
            }
            job->callback.set(ev::undefined());
            job->promise.set(ev::undefined());
        }
        for (auto& job : local) {
            if (job->worker.joinable()) {
                job->worker.join();
            }
        }
    }
};

thread_local ThreadJobsGuard t_jobs;
thread_local uint64_t t_next_job_id = 0;

void cancelJobsForRealm(ev::Realm* realm) {
    if (t_jobs.jobs.empty()) return;
    std::vector<std::shared_ptr<AsyncJob>> matched;
    std::vector<std::shared_ptr<AsyncJob>> remaining;
    for (auto& job : t_jobs.jobs) {
        if (job->realm == realm) {
            matched.push_back(std::move(job));
        } else {
            remaining.push_back(std::move(job));
        }
    }
    t_jobs.jobs = std::move(remaining);
    for (auto& job : matched) {
        releaseHeldPath(job->held);
        if (job->state && job->state->cancel_token) {
            job->state->cancel_token->cancel();
        }
        job->callback.set(ev::undefined());
        job->promise.set(ev::undefined());
    }
    for (auto& job : matched) {
        if (job->worker.joinable()) {
            job->worker.join();
        }
    }
}

void ensureRealmShutdownHook() {
    static std::once_flag s_hookOnce;
    std::call_once(s_hookOnce, [] { ev::addRealmDestroyHook(&cancelJobsForRealm); });
}

Value js_tick(Value, std::span<const Value>) {
    tickSearchAsync();
    return ev::undefined();
}

} // namespace

Value makeError(const std::string& msg) {
    ev::Persistent text(ev::fromUtf8(msg));
    auto ctor = ev::globalValue("Error");
    if (ctor.found && ev::isFunction(ctor.value)) {
        ev::Persistent c(ctor.value);
        const Value arg = text.get();
        auto r = ev::construct(c.get(), std::span<const Value>(&arg, 1));
        if (!r.thrown) return r.value;
    }
    return text.get();
}

void trackAsyncJob(std::shared_ptr<AsyncJob> job) {
    ensureRealmShutdownHook();
    job->id = ++t_next_job_id;
    job->realm = ev::currentRealm();
    std::weak_ptr<AsyncJob> weak = job;
    job->held = holdPath(job->root, [weak](const std::string& refusal) {
        auto j = weak.lock();
        if (!j) return;
        j->held = 0;  // the ledger let it go before calling
        j->revoked = refusal;
        if (j->state && j->state->cancel_token) j->state->cancel_token->cancel();
    });
    t_jobs.jobs.push_back(std::move(job));
}

static bool drainJobStream(AsyncJob& job) {
    if (!job.state) return false;
    if (!job.revoked.empty()) return false;  // what it read after the grant went is not reported
    if (!ev::isFunction(job.callback.get())) return false;

    auto& st = *job.state;
    bool did_work = false;
    if (!st.is_grep) {
        std::vector<std::string> batch;
        {
            std::lock_guard<std::mutex> lk(st.stream_files_mu);
            batch.swap(st.stream_files);
        }
        if (!batch.empty()) {
            did_work = true;
            for (const auto& path : batch) {
                if (!ev::isFunction(job.callback.get())) break;
                ev::Persistent s(ev::fromUtf8(path));
                const Value arg = s.get();
                ev::call(job.callback.get(), ev::undefined(), std::span<const Value>(&arg, 1));
            }
        }
    } else {
        std::vector<AsyncJob::Hit> batch;
        {
            std::lock_guard<std::mutex> lk(st.stream_grep_mu);
            batch.swap(st.stream_grep);
        }
        if (!batch.empty()) {
            did_work = true;
            for (const auto& h : batch) {
                if (!ev::isFunction(job.callback.get())) break;
                ObjectBuilder hb;
                hb.set("path", h.path);
                hb.set("line", static_cast<double>(h.line));
                hb.set("column", static_cast<double>(h.column));
                hb.set("text", h.text);
                const Value arg = hb.get();
                ev::call(job.callback.get(), ev::undefined(), std::span<const Value>(&arg, 1));
            }
        }
    }
    return did_work;
}

bool drainAsyncJobs() {
    bool did_work = false;
    if (t_jobs.jobs.empty()) return false;

    // 1. Drain streaming callbacks on JS thread over a snapshot so re-entrant
    // trackAsyncJob() / cancelAllAsyncJobs() calls cannot invalidate iterators.
    std::vector<std::shared_ptr<AsyncJob>> snapshot = t_jobs.jobs;
    for (auto& job : snapshot) {
        if (drainJobStream(*job)) {
            did_work = true;
        }
    }

    // 2. Check for completed jobs
    std::vector<std::shared_ptr<AsyncJob>> remaining;
    std::vector<std::shared_ptr<AsyncJob>> completed;

    for (auto& job : t_jobs.jobs) {
        if (job->state && job->state->done.load(std::memory_order_acquire)) {
            completed.push_back(std::move(job));
        } else {
            remaining.push_back(std::move(job));
        }
    }
    t_jobs.jobs = std::move(remaining);

    for (auto& job : completed) {
        if (job->worker.joinable()) {
            job->worker.join();
        }
        did_work = true;

        // Drain any remaining streaming items produced after Step 1 before resolving.
        drainJobStream(*job);
        releaseHeldPath(job->held);

        auto& st = *job->state;
        if (!ev::isUndefined(job->promise.get())) {
            if (!job->revoked.empty()) {
                ev::Persistent err(newRevokedError(job->revoked, job->root));
                ev::rejectPromise(job->promise.get(), err.get());
            } else if (!st.error.empty()) {
                ev::Persistent err(makeError(st.error));
                ev::rejectPromise(job->promise.get(), err.get());
            } else if (!st.is_grep) {
                ev::Persistent resArr(ev::makeArray(static_cast<uint32_t>(st.files_result.size())));
                for (size_t i = 0; i < st.files_result.size(); ++i) {
                    ev::Persistent s(ev::fromUtf8(st.files_result[i]));
                    resArr.set(ev::setElement(resArr.get(), static_cast<uint32_t>(i), s.get()));
                }
                ev::resolvePromise(job->promise.get(), resArr.get());
            } else {
                ev::Persistent resArr(ev::makeArray(static_cast<uint32_t>(st.grep_result.size())));
                for (size_t i = 0; i < st.grep_result.size(); ++i) {
                    const auto& h = st.grep_result[i];
                    ObjectBuilder hb;
                    hb.set("path", h.path);
                    hb.set("line", static_cast<double>(h.line));
                    hb.set("column", static_cast<double>(h.column));
                    hb.set("text", h.text);
                    resArr.set(ev::setElement(resArr.get(), static_cast<uint32_t>(i), hb.get()));
                }
                ev::resolvePromise(job->promise.get(), resArr.get());
            }
        }
        job->callback.set(ev::undefined());
        job->promise.set(ev::undefined());
    }

    return did_work;
}

void cancelAllAsyncJobs() {
    std::vector<std::shared_ptr<AsyncJob>> jobs;
    jobs.swap(t_jobs.jobs);
    for (auto& job : jobs) {
        releaseHeldPath(job->held);
        if (job->state && job->state->cancel_token) {
            job->state->cancel_token->cancel();
        }
        job->callback.set(ev::undefined());
        job->promise.set(ev::undefined());
    }
    for (auto& job : jobs) {
        if (job->worker.joinable()) {
            job->worker.join();
        }
    }
}

static Value ensureBroSearch() {
    ev::Persistent globalThisVal;
    auto gt = ev::globalValue("globalThis");
    if (gt.found && ev::isObject(gt.value)) {
        globalThisVal.set(gt.value);
    }

    ev::Persistent broP;
    auto bro = ev::globalValue("bro");
    if (bro.found && ev::isObject(bro.value)) broP.set(bro.value);
    if (!ev::isObject(broP.get()) && ev::isObject(globalThisVal.get())) {
        Value candidate = ev::getProperty(globalThisVal.get(), "bro");
        if (ev::isObject(candidate)) broP.set(candidate);
    }
    if (!ev::isObject(broP.get())) {
        broP.set(ev::createObject());
        ev::registerGlobal("bro", broP.get());
        if (ev::isObject(globalThisVal.get())) {
            globalThisVal.set(ev::setProperty(globalThisVal.get(), "bro", broP.get()));
        }
    }

    ev::Persistent searchP(ev::getProperty(broP.get(), "search"));
    if (!ev::isObject(searchP.get())) {
        searchP.set(ev::createObject());
        broP.set(ev::setProperty(broP.get(), "search", searchP.get()));
    }
    return searchP.get();
}

void installSearch() {
    ensureRealmShutdownHook();
    ev::Persistent searchObjVal(ensureBroSearch());
    ObjectBuilder searchObj(searchObjVal.get());

    searchObj.set("version", std::string(bro::search::version_string()));
    searchObj.def("tick", 0, js_tick);

    installFuzzy(searchObj);
    installWalk(searchObj);
    installGrep(searchObj);
}

bool tickSearchAsync() {
    return drainAsyncJobs();
}

void shutdownSearchAsync() {
    cancelAllAsyncJobs();
}

} // namespace brosearch::api
