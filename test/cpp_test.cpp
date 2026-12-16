#include "CfTunnel.hpp"
#include "cft_shim_ctrl.h"
#include "check.h"

#include <string.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

struct cft_request {
    const char *method = "GET";
    const char *path = "/";
    const char *host = "example.com";
    const uint8_t *body = nullptr;
    size_t body_len = 0;
};

struct cft_response {
    int status = 200;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
};

struct cft_tunnel {
    cft_config_t cfg = {};
    std::mutex mu;
    std::condition_variable cv;
    bool stop_requested = false;
    uint32_t retry_after_ms = 0;
    bool should_retry = true;
    int id = 0;
};

struct CreatedInfo {
    uint8_t conn_index = 0;
    bool has_connector_id = false;
    uint8_t connector_id[16] = {};
};

struct MockState {
    std::mutex mu;
    int new_calls = 0;
    int free_calls = 0;
    int fail_new_on_call = 0;
    std::vector<CreatedInfo> created;
    std::function<int(cft_tunnel_t *)> on_run;
    std::function<void(cft_tunnel_t *)> on_free;

    void reset() {
        std::lock_guard<std::mutex> lk(mu);
        new_calls = 0;
        free_calls = 0;
        fail_new_on_call = 0;
        created.clear();
        on_run = nullptr;
        on_free = nullptr;
    }
};

static MockState g_mock;

extern "C" {

cft_tunnel_t *cft_tunnel_new(const cft_config_t *cfg) {
    if (!cfg || !cfg->token) return nullptr;

    std::lock_guard<std::mutex> lk(g_mock.mu);
    g_mock.new_calls++;
    if (g_mock.fail_new_on_call > 0 && g_mock.new_calls == g_mock.fail_new_on_call) {
        return nullptr;
    }

    cft_tunnel_t *t = new cft_tunnel();
    t->cfg = *cfg;
    t->id = g_mock.new_calls;

    CreatedInfo info;
    info.conn_index = cfg->conn_index;
    if (cfg->connector_id) {
        info.has_connector_id = true;
        memcpy(info.connector_id, cfg->connector_id, 16);
    }
    g_mock.created.push_back(info);
    return t;
}

void cft_tunnel_free(cft_tunnel_t *t) {
    if (!t) return;
    std::function<void(cft_tunnel_t *)> fn;
    {
        std::lock_guard<std::mutex> lk(g_mock.mu);
        g_mock.free_calls++;
        fn = g_mock.on_free;
    }
    if (fn) fn(t);
    delete t;
}

int cft_tunnel_run(cft_tunnel_t *t) {
    {
        std::lock_guard<std::mutex> lk(t->mu);
        if (t->stop_requested) {
            t->stop_requested = false;
            return 0;
        }
    }

    std::function<int(cft_tunnel_t *)> fn;
    {
        std::lock_guard<std::mutex> lk(g_mock.mu);
        fn = g_mock.on_run;
    }
    if (fn) return fn(t);

    std::unique_lock<std::mutex> lk(t->mu);
    t->cv.wait(lk, [t] { return t->stop_requested; });
    t->stop_requested = false;
    return 0;
}

void cft_tunnel_stop(cft_tunnel_t *t) {
    if (!t) return;
    {
        std::lock_guard<std::mutex> lk(t->mu);
        t->stop_requested = true;
    }
    t->cv.notify_all();
}

uint32_t cft_tunnel_retry_after_ms(const cft_tunnel_t *t) {
    return t ? t->retry_after_ms : 0;
}

bool cft_tunnel_should_retry(const cft_tunnel_t *t) {
    return t ? t->should_retry : false;
}

const char *cft_req_method(const cft_request_t *req) {
    return req->method;
}

const char *cft_req_path(const cft_request_t *req) {
    return req->path;
}

const char *cft_req_host(const cft_request_t *req) {
    return req->host;
}

const char *cft_req_header(const cft_request_t *req, const char *name) {
    (void)req;
    (void)name;
    return nullptr;
}

const uint8_t *cft_req_body(const cft_request_t *req, size_t *len) {
    if (len) *len = req->body_len;
    return req->body;
}

void cft_res_status(cft_response_t *res, int status) {
    res->status = status;
}

int cft_res_header(cft_response_t *res, const char *name, const char *value) {
    res->headers.emplace_back(name ? name : "", value ? value : "");
    return CFT_OK;
}

int cft_res_write(cft_response_t *res, const void *data, size_t len) {
    res->body.append(static_cast<const char *>(data), len);
    return CFT_OK;
}

int cft_res_print(cft_response_t *res, const char *str) {
    if (str) res->body.append(str);
    return CFT_OK;
}

int cft_res_stream(cft_response_t *res, cft_stream_read_fn read_fn, void *ctx) {
    (void)res;
    (void)read_fn;
    (void)ctx;
    return CFT_OK;
}

void cft_res_stream_cleanup(cft_response_t *res, cft_stream_cleanup_fn cleanup) {
    (void)res;
    (void)cleanup;
}

} /* extern "C" */

static void reset_all() {
    g_mock.reset();
    cft_shim_reset();
}

static cft_response dispatch_req(cft_tunnel_t *t, const char *method, const char *path) {
    cft_request req;
    req.method = method;
    req.path = path;
    cft_response res;
    t->cfg.handler(&req, &res, t->cfg.user);
    return res;
}

static void test_request_query() {
    cft_request r1;
    r1.path = "/search?a=1&b=2";
    CfRequest q1(&r1);
    CHECK(strcmp(q1.query(), "a=1&b=2") == 0);

    cft_request r2;
    r2.path = "/search";
    CfRequest q2(&r2);
    CHECK(strcmp(q2.query(), "") == 0);

    cft_request r3;
    r3.path = "/search?";
    CfRequest q3(&r3);
    CHECK(strcmp(q3.query(), "") == 0);
}

static void test_routing() {
    reset_all();
    {
        CfTunnel tunnel;
        CHECK(tunnel.on("GET", "/items", [](CfRequest &req, CfResponse &res) {
            res.print("get-items:");
            res.print(req.query());
        }));
        /* Registered second with NULL method (any): first-match-wins keeps GET/HEAD on the first route,
         * while POST falls through to this one. */
        CHECK(tunnel.on("/items", [](CfRequest &, CfResponse &res) { res.print("any-items"); }));
        CHECK(tunnel.on("/exact", [](CfRequest &, CfResponse &res) { res.print("exact"); }));
        CHECK(tunnel.onNotFound([](CfRequest &, CfResponse &res) {
            res.status(404);
            res.print("custom-404");
        }));

        std::mutex check_mu;
        std::condition_variable check_cv;
        bool checked = false;
        {
            std::lock_guard<std::mutex> lk(g_mock.mu);
            g_mock.on_run = [&](cft_tunnel_t *t) -> int {
                /* Refusing on() and onNotFound() while running */
                CHECK(!tunnel.on("/late", [](CfRequest &, CfResponse &) {}));
                CHECK(!tunnel.onNotFound([](CfRequest &, CfResponse &) {}));

                cft_response r_get = dispatch_req(t, "GET", "/items?a=1");
                CHECK(r_get.status == 200);
                CHECK(r_get.body == "get-items:a=1");

                cft_response r_head = dispatch_req(t, "HEAD", "/items?b=2");
                CHECK(r_head.status == 200);
                CHECK(r_head.body == "get-items:b=2");

                cft_response r_post = dispatch_req(t, "POST", "/items");
                CHECK(r_post.status == 200);
                CHECK(r_post.body == "any-items");

                cft_response r_exact = dispatch_req(t, "GET", "/exact?x=1");
                CHECK(r_exact.status == 200);
                CHECK(r_exact.body == "exact");

                cft_response r_miss = dispatch_req(t, "GET", "/exact/sub");
                CHECK(r_miss.status == 404);
                CHECK(r_miss.body == "custom-404");

                {
                    std::lock_guard<std::mutex> cl(check_mu);
                    checked = true;
                }
                check_cv.notify_all();
                std::unique_lock<std::mutex> ul(t->mu);
                t->cv.wait(ul, [t] { return t->stop_requested; });
                t->stop_requested = false;
                return 0;
            };
        }

        CHECK(tunnel.begin("tok"));
        {
            std::unique_lock<std::mutex> cl(check_mu);
            check_cv.wait(cl, [&] { return checked; });
        }
        CHECK(tunnel.end());
    }

    /* Default not-found handler (404 "not found\n") */
    reset_all();
    {
        CfTunnel tunnel;
        std::mutex check_mu;
        std::condition_variable check_cv;
        bool checked = false;
        {
            std::lock_guard<std::mutex> lk(g_mock.mu);
            g_mock.on_run = [&](cft_tunnel_t *t) -> int {
                cft_response r = dispatch_req(t, "GET", "/missing");
                CHECK(r.status == 404);
                CHECK(r.body == "not found\n");
                CHECK(r.headers.size() == 1);
                CHECK(r.headers[0].first == "Content-Type");
                CHECK(r.headers[0].second == "text/plain; charset=utf-8");
                {
                    std::lock_guard<std::mutex> cl(check_mu);
                    checked = true;
                }
                check_cv.notify_all();
                std::unique_lock<std::mutex> ul(t->mu);
                t->cv.wait(ul, [t] { return t->stop_requested; });
                t->stop_requested = false;
                return 0;
            };
        }
        CHECK(tunnel.begin("tok"));
        {
            std::unique_lock<std::mutex> cl(check_mu);
            check_cv.wait(cl, [&] { return checked; });
        }
        CHECK(tunnel.end());
    }
}

static void test_begin_1conn_and_2conn_ha() {
    /* 1-connection startup */
    reset_all();
    {
        CfTunnel tunnel;
        CHECK(tunnel.begin("tok"));
        CHECK(tunnel.running());
        CHECK(tunnel.raw(0) != nullptr);
        CHECK(tunnel.raw(1) == nullptr);
        CHECK(tunnel.raw(2) == nullptr);
        CHECK(tunnel.stackFree() > 0);
        /* Refuses second begin() while running */
        CHECK(!tunnel.begin("tok"));
        CHECK(tunnel.end());
        CHECK(!tunnel.running());
        CHECK(tunnel.raw(0) == nullptr);

        std::lock_guard<std::mutex> lk(g_mock.mu);
        CHECK(g_mock.new_calls == 1);
        CHECK(g_mock.free_calls == 1);
    }

    /* 2-connection HA startup */
    reset_all();
    {
        CfTunnel tunnel;
        CHECK(tunnel.begin("tok", 10240, 5, 1, 2));
        CHECK(tunnel.running());
        CHECK(tunnel.raw(0) != nullptr);
        CHECK(tunnel.raw(1) != nullptr);
        CHECK(tunnel.end());
        CHECK(!tunnel.running());

        std::lock_guard<std::mutex> lk(g_mock.mu);
        CHECK(g_mock.new_calls == 2);
        CHECK(g_mock.free_calls == 2);
        CHECK(g_mock.created.size() == 2);
        CHECK(g_mock.created[0].conn_index == 0);
        CHECK(g_mock.created[1].conn_index == 1);
        CHECK(g_mock.created[0].has_connector_id);
        CHECK(g_mock.created[1].has_connector_id);
        CHECK(memcmp(g_mock.created[0].connector_id, g_mock.created[1].connector_id, 16) == 0);
        /* UUIDv4 version and variant bits */
        CHECK((g_mock.created[0].connector_id[6] & 0xf0) == 0x40);
        CHECK((g_mock.created[0].connector_id[8] & 0xc0) == 0x80);
    }
}

static void test_begin_rollback() {
    /* Rollback when 2nd cft_tunnel_new() fails */
    reset_all();
    {
        std::lock_guard<std::mutex> lk(g_mock.mu);
        g_mock.fail_new_on_call = 2;
    }
    CfTunnel tunnel;
    CHECK(!tunnel.begin("tok", 10240, 5, -1, 2));
    CHECK(!tunnel.running());
    CHECK(tunnel.raw(0) == nullptr);
    CHECK(tunnel.raw(1) == nullptr);
    {
        std::lock_guard<std::mutex> lk(g_mock.mu);
        CHECK(g_mock.new_calls == 2);
        CHECK(g_mock.free_calls == 1);
    }

    /* Rollback when 2nd xTaskCreate() fails */
    reset_all();
    cft_shim_fail_task_create_on_call(2);
    CHECK(!tunnel.begin("tok", 10240, 5, -1, 2));
    CHECK(!tunnel.running());
    CHECK(tunnel.raw(0) == nullptr);
    CHECK(tunnel.raw(1) == nullptr);
    {
        std::lock_guard<std::mutex> lk(g_mock.mu);
        CHECK(g_mock.new_calls == 2);
        CHECK(g_mock.free_calls == 2);
    }

    /* Tunnel remains usable after failed begin() */
    reset_all();
    CHECK(tunnel.begin("tok"));
    CHECK(tunnel.running());
    CHECK(tunnel.end());
}

static void test_end_and_self_stop() {
    /* Normal stop waking a task sleeping in ulTaskNotifyTake */
    reset_all();
    {
        CfTunnel tunnel;
        std::mutex mu;
        std::condition_variable cv;
        bool entered_sleep = false;
        {
            std::lock_guard<std::mutex> lk(g_mock.mu);
            g_mock.on_run = [&](cft_tunnel_t *t) -> int {
                {
                    std::lock_guard<std::mutex> tl(t->mu);
                    if (t->stop_requested) {
                        t->stop_requested = false;
                        return 0;
                    }
                }
                t->retry_after_ms = 5000;
                t->should_retry = true;
                {
                    std::lock_guard<std::mutex> lk2(mu);
                    entered_sleep = true;
                }
                cv.notify_all();
                return CFT_ERR_REGISTER;
            };
        }
        CHECK(tunnel.begin("tok"));
        {
            std::unique_lock<std::mutex> lk(mu);
            cv.wait(lk, [&] { return entered_sleep; });
        }
        CHECK(tunnel.end());
        CHECK(!tunnel.running());
    }

    /* Self-stop detection: end() called from inside a route handler returns false */
    reset_all();
    {
        CfTunnel tunnel;
        std::mutex hr_mu;
        std::condition_variable hr_cv;
        bool handler_ran = false;
        std::atomic<bool> self_stop_result{true};

        CHECK(tunnel.on("/stop", [&](CfRequest &, CfResponse &res) {
            self_stop_result.store(tunnel.end());
            {
                std::lock_guard<std::mutex> hl(hr_mu);
                handler_ran = true;
            }
            hr_cv.notify_all();
            res.print("stopping");
        }));

        {
            std::lock_guard<std::mutex> lk(g_mock.mu);
            g_mock.on_run = [&](cft_tunnel_t *t) -> int {
                cft_response r = dispatch_req(t, "GET", "/stop");
                CHECK(r.body == "stopping");
                std::lock_guard<std::mutex> tl(t->mu);
                if (t->stop_requested) {
                    t->stop_requested = false;
                    return 0;
                }
                return CFT_ERR_FATAL;
            };
        }

        CHECK(tunnel.begin("tok"));
        {
            std::unique_lock<std::mutex> hl(hr_mu);
            hr_cv.wait(hl, [&] { return handler_ran; });
        }
        /* Wait for the task to finish on its own via end() from the main thread */
        CHECK(tunnel.end());
        CHECK(self_stop_result.load() == false);
        CHECK(!tunnel.running());
    }
}

static void test_reconnect_backoff_loop() {
    reset_all();
    cft_shim_set_fake_time_us(true, 1000000);
    cft_shim_set_fixed_random(true, 0);

    struct HookCtx {
        std::mutex mu;
        std::vector<uint32_t> waits_ms;
    } hook_ctx;

    cft_shim_set_notify_hook(
        [](uint32_t wait_ms, void *ctx) -> bool {
            HookCtx *hc = static_cast<HookCtx *>(ctx);
            std::lock_guard<std::mutex> lk(hc->mu);
            hc->waits_ms.push_back(wait_ms);
            return true; /* fast-forward sleep */
        },
        &hook_ctx);

    std::atomic<int> step{0};
    std::mutex done_mu;
    std::condition_variable done_cv;
    bool fatal_returned = false;
    {
        std::lock_guard<std::mutex> lk(g_mock.mu);
        g_mock.on_run = [&](cft_tunnel_t *t) -> int {
            int s = step.fetch_add(1);
            if (s < 5) {
                /* 5 CFT_DRAINED within 60s window -> 200 ms each (esp_random() == 0) */
                return CFT_DRAINED;
            }
            if (s == 5) {
                /* 6th CFT_DRAINED in window -> treated as error, backoffS=1 -> 500 ms, next backoffS=2 */
                return CFT_DRAINED;
            }
            if (s == 6) {
                /* CFT_ERR_REGISTER with retry_after_ms=5000 > jitteredMs(1000) -> 5000 ms, next backoffS=4 */
                t->retry_after_ms = 5000;
                t->should_retry = true;
                return CFT_ERR_REGISTER;
            }
            if (s == 7) {
                /* CFT_ERR_CONNECT with retry_after_ms=0 -> backoffS=4 -> 2000 ms, next backoffS=8 */
                t->retry_after_ms = 0;
                t->should_retry = true;
                return CFT_ERR_CONNECT;
            }
            /* CFT_ERR_FATAL with should_retry=false -> loop stops immediately */
            t->retry_after_ms = 0;
            t->should_retry = false;
            {
                std::lock_guard<std::mutex> dl(done_mu);
                fatal_returned = true;
            }
            done_cv.notify_all();
            return CFT_ERR_FATAL;
        };
    }

    CfTunnel tunnel;
    CHECK(tunnel.begin("tok"));
    {
        std::unique_lock<std::mutex> dl(done_mu);
        done_cv.wait(dl, [&] { return fatal_returned; });
    }
    CHECK(tunnel.end());
    CHECK(!tunnel.running());
    CHECK(step.load() == 9);

    std::lock_guard<std::mutex> lk(hook_ctx.mu);
    CHECK(hook_ctx.waits_ms.size() == 8);
    for (int i = 0; i < 5; ++i) {
        CHECK(hook_ctx.waits_ms[i] == 200);
    }
    CHECK(hook_ctx.waits_ms[5] == 500);
    CHECK(hook_ctx.waits_ms[6] == 5000);
    CHECK(hook_ctx.waits_ms[7] == 2000);
}

static void test_self_stop_during_free() {
    reset_all();
    CfTunnel tunnel;
    std::mutex mu;
    std::condition_variable cv;
    bool free_called = false;
    std::atomic<bool> self_stop_result{true};
    std::atomic<long long> elapsed_ms{-1};

    {
        std::lock_guard<std::mutex> lk(g_mock.mu);
        g_mock.on_run = [](cft_tunnel_t *t) -> int {
            t->should_retry = false;
            return CFT_ERR_FATAL;
        };
        g_mock.on_free = [&](cft_tunnel_t *) {
            auto t0 = std::chrono::steady_clock::now();
            self_stop_result.store(tunnel.end());
            auto t1 = std::chrono::steady_clock::now();
            elapsed_ms.store(std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count());
            {
                std::lock_guard<std::mutex> lk(mu);
                free_called = true;
            }
            cv.notify_all();
        };
    }

    CHECK(tunnel.begin("tok"));
    {
        std::unique_lock<std::mutex> lk(mu);
        cv.wait(lk, [&] { return free_called; });
    }
    CHECK(tunnel.end());
    CHECK(self_stop_result.load() == false);
    CHECK(elapsed_ms.load() >= 0 && elapsed_ms.load() < 1000);
    CHECK(!tunnel.running());
}

int main() {
    test_request_query();
    test_routing();
    test_begin_1conn_and_2conn_ha();
    test_begin_rollback();
    test_end_and_self_stop();
    test_self_stop_during_free();
    test_reconnect_backoff_loop();
    printf("cpp_test: all checks passed\n");
    return 0;
}
