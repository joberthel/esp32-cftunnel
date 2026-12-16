# esp32-cftunnel

Expose an ESP32 to the internet over HTTPS using a [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) — directly from the microcontroller, with no `cloudflared` gateway.

> **Unofficial.** Reimplements the HTTP/2 edge protocol from [`cloudflared`](https://github.com/cloudflare/cloudflared) (Apache-2.0). Cloudflare does not document this protocol as a public API.

## Why use it?

Normally, reaching an ESP32 from outside your home network requires port forwarding, dynamic DNS, managing TLS certificates, or running a Raspberry Pi with `cloudflared` in between.

With `esp32-cftunnel`, the ESP32 connects **outbound** to Cloudflare's edge and answers requests for your domain directly:

- **No gateway needed:** No Raspberry Pi, no reverse proxy server, no `cloudflared` daemon.
- **Works anywhere:** Outbound-only connection — works behind CGNAT, LTE/5G hotspots, and strict NAT/firewalls without opening any ports.
- **Free HTTPS & Access control:** Automatic TLS certificates at the Cloudflare edge, plus optional login protection via Cloudflare Access.
- **Fits your existing project:** Either serve routes directly with a minimal C/C++ API (low RAM), or proxy traffic straight to your existing `esp_http_server` / Arduino `WebServer`.
- **Resilient:** Automatic reconnects, dual-region failover, optional 2nd HA connection, streaming request/response bodies, and WebSockets.

Supported targets: **ESP32, ESP32-C3, ESP32-S3, ESP32-C6** (PlatformIO Arduino/ESP-IDF and native ESP-IDF 5.1+).

---

## Installation

> **TLS 1.3 is required** (the Cloudflare edge rejects TLS 1.2). Because the Arduino IDE ships fixed prebuilt libraries with TLS 1.3 disabled, **Arduino IDE is not supported** — use PlatformIO or ESP-IDF.

### PlatformIO (Arduino or ESP-IDF)

Add the library via `lib_deps` and enable TLS 1.3 using `pioarduino`:

```ini
[env:esp32c3]
platform = https://github.com/pioarduino/platform-espressif32/releases/download/55.03.313/platform-espressif32.zip
board = esp32-c3-devkitm-1
framework = arduino
board_build.partitions = partitions.csv   ; app slot >= 1.5 MB (see examples/platformio_arduino/partitions.csv)
custom_sdkconfig =
    CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=y
    CONFIG_MBEDTLS_ASYMMETRIC_CONTENT_LEN=y
    CONFIG_MBEDTLS_SSL_IN_CONTENT_LEN=16384
    CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN=4096
lib_deps = https://github.com/joberthel/esp32-cftunnel
```

- The first build takes ~4–5 minutes while ESP-IDF is compiled with TLS 1.3; incremental builds take a few seconds.
- For `framework = espidf`, put the `CONFIG_MBEDTLS_*` lines in `sdkconfig.defaults` instead of `custom_sdkconfig` (see [`examples/platformio_espidf`](examples/platformio_espidf)).
- Do **not** also add `espressif/nghttp` in PlatformIO — `nghttp2` is already vendored for PlatformIO builds.

### ESP-IDF (5.1+)

The repository root is an ESP-IDF component (it pulls `espressif/nghttp` automatically via `idf_component.yml`). Add it via `EXTRA_COMPONENT_DIRS` or as a git dependency in your project's `idf_component.yml`, and enable TLS 1.3 in `sdkconfig.defaults`:

```ini
CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=y
CONFIG_MBEDTLS_ASYMMETRIC_CONTENT_LEN=y
CONFIG_MBEDTLS_SSL_IN_CONTENT_LEN=16384
CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN=4096
CONFIG_PARTITION_TABLE_SINGLE_APP_LARGE=y
```

---

## Usage

First, create a tunnel in the **Cloudflare Zero Trust Dashboard** (*Networks → Tunnels → Create*) and copy the token from `cloudflared tunnel run --token <TOKEN>`. The service URL in the dashboard is ignored. *(For quick testing without an account, run `scripts/quick-tunnel-token.sh` to get a temporary `trycloudflare.com` token.)*

### 1. Serve routes directly (Arduino / C++)

```cpp
#include <Arduino.h>
#include <WiFi.h>
#include "CfTunnel.hpp"

CfTunnel tunnel;

void setup() {
    WiFi.begin("SSID", "PASS");
    while (WiFi.status() != WL_CONNECTED) delay(200);

    tunnel.on("/", [](CfRequest &req, CfResponse &res) {
        res.header("Content-Type", "text/plain");
        res.print("Hello from ESP32\n");
    });

    tunnel.on("POST", "/api/echo", [](CfRequest &req, CfResponse &res) {
        res.write(req.body(), req.bodyLength());
    });

    tunnel.begin("<TUNNEL_TOKEN>"); // pass haConnections = 2 for dual-region HA
}

void loop() { delay(1000); }
```

### 2. Expose an existing local web server (Proxy mode)

Already running `esp_http_server` or an Arduino `WebServer` on port `80`? Forward all tunnel requests to it without rewriting your routes:

```c
#include "cftunnel.h"
#include "cft_proxy.h"

static cft_proxy_config_t proxy = { .port = 80 }; // host defaults to "127.0.0.1"

cft_config_t cfg = {
    .token = "<TUNNEL_TOKEN>",
    .handler = cft_proxy_handler,
    .user = &proxy,
};
```

*(Supports HTTP/1.1 including chunked responses; WebSocket upgrades are handled separately via `ws_open`/`ws_data`/`ws_close`.)*

### 3. Native C API (ESP-IDF)

Run `cft_tunnel_run()` in its own FreeRTOS task (~10 KB stack) with a reconnect loop:

```c
#include "cftunnel.h"

static void handler(const cft_request_t *req, cft_response_t *res, void *user) {
    cft_res_header(res, "Content-Type", "text/plain");
    cft_res_print(res, "Hello from ESP32\n");
}

void tunnel_task(void *arg) {
    cft_config_t cfg = { .token = "<TUNNEL_TOKEN>", .handler = handler };
    cft_tunnel_t *t = cft_tunnel_new(&cfg);
    if (!t) {
        vTaskDelete(NULL);
        return;
    }
    while (cft_tunnel_run(t) != 0 && cft_tunnel_should_retry(t)) {
        /* wait with backoff / cft_tunnel_retry_after_ms(t) — see examples/esp_idf_hello */
    }
    cft_tunnel_free(t);
    vTaskDelete(NULL);
}
```

For the full API reference (streaming, deferred responses, WebSockets, Kconfig options, proxy, NVS, threading rules), see **[`API.md`](API.md)** and the [`examples/`](examples/) directory.

## Good to know

- **Footprint (ESP32-C3, `-Os`):** ~51 KB heap per tunnel connection, ~6 KB task stack used (10 KB recommended), ~1.2 MB flash with Wi-Fi + TLS 1.3 + `nghttp2`.
- **Threading:** Handlers run on the tunnel task (not Arduino's `loop()`). Keep synchronous handlers short (< 5 s) so edge PINGs are answered on time; use streaming or `cft_res_defer()` for slow work.
- **Security:** Your tunnel token is the full credential for the tunnel. Enable NVS/flash encryption on production devices and protect sensitive routes with Cloudflare Access.
- **Network:** Requires always-on Wi-Fi (incompatible with deep sleep). If you enable `CONFIG_MBEDTLS_HAVE_TIME_DATE=y`, sync SNTP before starting the tunnel.

---

## Building & Testing Yourself

### Host build (macOS / Linux)

CMake fetches mbedTLS 3.6 and `nghttp2` automatically:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Run the host example against a live throwaway tunnel:

```sh
export CF_TUNNEL_TOKEN=$(scripts/quick-tunnel-token.sh)
CFT_DEBUG=1 ./build/cft_hello
```

### ESP-IDF in QEMU (no hardware needed)

Using `espressif/idf:v5.5.6`:

```sh
(umask 077 && printf 'CONFIG_CFT_EXAMPLE_TOKEN="%s"\n' "$(scripts/quick-tunnel-token.sh)" > /tmp/token.defaults)
cd examples/esp_idf_hello
idf.py set-target esp32c3
idf.py -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.qemu;/tmp/token.defaults" build qemu
```

### Protocol cross-check against `cloudflared`

[`test/verify_go`](test/verify_go) verifies Cap'n Proto RPC wire compatibility against `cloudflared`'s Go bindings:

```sh
mkdir -p build/vectors
./build/cft_test encode build/vectors
cp -r test/verify_go <cloudflared>/cmd/cftverify
REPO=$PWD
(cd <cloudflared> && go run ./cmd/cftverify "$REPO/build/vectors" && go run ./cmd/cftverify "$REPO/build/vectors" gen)
for f in build/vectors/go_*.bin; do ./build/cft_test decode "$f"; done
```

## License

[MIT](LICENSE). Vendored `nghttp2` in [`third_party/nghttp2/`](third_party/nghttp2/) is MIT-licensed.
