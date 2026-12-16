/*
 * Optional NVS persistence helpers for ESP-IDF (namespace "cftunnel").
 *
 * Prerequisite (ESP_PLATFORM): the application owns NVS initialization and
 * must call nvs_flash_init() before using any cft_nvs_* function. This module
 * never calls nvs_flash_init() itself.
 *
 * On non-ESP_PLATFORM (host) builds, every function returns -1 (unsupported)
 * so application code compiles cleanly without #ifdef guards.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Load the persistent 16-byte connector UUID from NVS ("cftunnel" / "conn_id").
 * If not yet stored, generates a random UUIDv4 via esp_fill_random(), sets the
 * RFC 4122 version (4) and variant bits, writes it to NVS, and commits.
 * Returns 0 (CFT_OK) on success, or a negative value on error / host builds.
 */
int cft_nvs_connector_id(uint8_t out[16]);

/*
 * Load the tunnel token string from NVS ("cftunnel" / "token") into `buf`
 * (NUL-terminated, at most `buf_len` bytes including the NUL terminator).
 * Returns 0 on success, or a negative value if not found, `buf_len` is too
 * small, arguments are invalid, NVS fails, or on host builds.
 *
 * Security: tokens are stored in NVS as plaintext unless NVS encryption
 * (CONFIG_NVS_ENCRYPTION) is enabled; enable NVS encryption on production
 * devices where flash readout is part of the threat model.
 */
int cft_nvs_load_token(char *buf, size_t buf_len);

/*
 * Save `token` (NUL-terminated string) to NVS ("cftunnel" / "token") and
 * commit. Returns 0 on success, or a negative value on error / host builds.
 *
 * Security: `token` is written to NVS as plaintext unless NVS encryption
 * (CONFIG_NVS_ENCRYPTION) is enabled; enable NVS encryption on production
 * devices where flash readout is part of the threat model.
 */
int cft_nvs_save_token(const char *token);

/*
 * Erase the stored token from NVS ("cftunnel" / "token") and commit.
 * Treats ESP_ERR_NVS_NOT_FOUND as success (returns 0).
 * Returns a negative value on error or on host builds.
 */
int cft_nvs_clear_token(void);

#ifdef __cplusplus
}
#endif
