// cftunnel on Arduino: Wi-Fi + a tunnel with three routes.
//   /          small HTML page with the free heap
//   /api/echo  echoes the request body
//   /big       256 KiB streamed from a generator (never more than one chunk in RAM)
#include <Arduino.h>
#include <WiFi.h>

#include "CfTunnel.hpp"

#if !defined(CFT_WIFI_SSID) || !defined(CFT_WIFI_PASS) || !defined(CFT_TOKEN)
#error "Set the environment variables CFT_WIFI_SSID, CFT_WIFI_PASS and CFT_TOKEN (non-empty) before building: see platformio.ini"
#endif

static CfTunnel tunnel;
static unsigned hits;

// /big: pull-style generator, runs in the tunnel task.
struct Gen {
    size_t pos, total;
};

static int genRead(void *ctx, uint8_t *buf, size_t len) {
    Gen *g = static_cast<Gen *>(ctx);
    size_t n = g->total - g->pos < len ? g->total - g->pos : len;
    for (size_t i = 0; i < n; i++) buf[i] = (uint8_t)('a' + (g->pos + i) % 26);
    g->pos += n;
    return (int)n;  // 0 = end of body
}

static void genCleanup(void *ctx) { free(ctx); }

static void html_escape(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) return;
    size_t o = 0;
    for (const char *p = src ? src : ""; *p && o + 1 < dst_sz; p++) {
        const char *rep = nullptr;
        switch (*p) {
        case '&': rep = "&amp;"; break;
        case '<': rep = "&lt;"; break;
        case '>': rep = "&gt;"; break;
        case '"': rep = "&quot;"; break;
        case '\'': rep = "&#39;"; break;
        default: break;
        }
        if (rep) {
            size_t rl = strlen(rep);
            if (o + rl >= dst_sz) break;
            memcpy(dst + o, rep, rl);
            o += rl;
        } else {
            dst[o++] = *p;
        }
    }
    dst[o] = '\0';
}

static void connectWifi() {
    WiFi.mode(WIFI_STA);
    WiFi.setSleep(false);  // modem sleep delays incoming requests by up to a DTIM interval
    WiFi.begin(CFT_WIFI_SSID, CFT_WIFI_PASS);
    Serial.print("Wi-Fi");
    while (WiFi.status() != WL_CONNECTED) {
        delay(500);
        Serial.print('.');
    }
    Serial.printf(" up, IP %s\n", WiFi.localIP().toString().c_str());
}

void setup() {
    Serial.begin(115200);
    delay(500);
    connectWifi();

    tunnel.on("/", [](CfRequest &req, CfResponse &res) {
        char host_esc[192];
        html_escape(host_esc, sizeof(host_esc), req.host());
        char page[512];
        snprintf(page, sizeof(page),
                 "<!doctype html><meta charset=utf-8><title>cftunnel on Arduino</title>"
                 "<h1>Hello from Arduino</h1><ul><li>Host: %s</li><li>Free heap: %u bytes</li>"
                 "<li>Min free heap: %u bytes</li><li>Hits: %u</li></ul>",
                 host_esc, (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMinFreeHeap(), ++hits);
        res.header("Content-Type", "text/html; charset=utf-8");
        res.header("Cache-Control", "no-store");
        res.print(page);
    });

    tunnel.on("POST", "/api/echo", [](CfRequest &req, CfResponse &res) {
        res.header("Content-Type", "application/octet-stream");
        res.write(req.body(), req.bodyLength());
    });

    tunnel.on("/big", [](CfRequest &, CfResponse &res) {
        Gen *g = static_cast<Gen *>(calloc(1, sizeof(Gen)));
        if (!g) {
            res.status(500);
            return;
        }
        g->total = 256 * 1024;
        res.header("Content-Type", "text/plain");
        res.header("Content-Length", "262144");
        if (!res.stream(genRead, g, genCleanup)) free(g);
    });

    if (!tunnel.begin(CFT_TOKEN)) Serial.println("tunnel.begin failed (invalid token?)");
}

void loop() {
    delay(15000);
    Serial.printf("heap free %u, min %u, tunnel stack free %u\n", (unsigned)ESP.getFreeHeap(),
                  (unsigned)ESP.getMinFreeHeap(), (unsigned)tunnel.stackFree());
}
