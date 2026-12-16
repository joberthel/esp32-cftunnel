#include "cft_nvs.h"

#ifdef ESP_PLATFORM
#include "esp_random.h"
#include "nvs.h"

#define CFT_NVS_NAMESPACE "cftunnel"
#define CFT_NVS_KEY_CONN_ID "conn_id"
#define CFT_NVS_KEY_TOKEN "token"

int cft_nvs_connector_id(uint8_t out[16]) {
    if (!out) return -1;

    nvs_handle_t h;
    esp_err_t err = nvs_open(CFT_NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) return -1;

    size_t len = 16;
    err = nvs_get_blob(h, CFT_NVS_KEY_CONN_ID, out, &len);
    if (err == ESP_OK) {
        nvs_close(h);
        return (len == 16) ? 0 : -1;
    }

    if (err != ESP_ERR_NVS_NOT_FOUND) {
        nvs_close(h);
        return -1;
    }

    esp_fill_random(out, 16);
    out[6] = (uint8_t)((out[6] & 0x0f) | 0x40);
    out[8] = (uint8_t)((out[8] & 0x3f) | 0x80);

    err = nvs_set_blob(h, CFT_NVS_KEY_CONN_ID, out, 16);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return (err == ESP_OK) ? 0 : -1;
}

int cft_nvs_load_token(char *buf, size_t buf_len) {
    if (!buf || buf_len == 0) return -1;

    nvs_handle_t h;
    esp_err_t err = nvs_open(CFT_NVS_NAMESPACE, NVS_READONLY, &h);
    if (err != ESP_OK) {
        buf[0] = '\0';
        return -1;
    }

    size_t len = buf_len;
    err = nvs_get_str(h, CFT_NVS_KEY_TOKEN, buf, &len);
    nvs_close(h);
    if (err != ESP_OK) {
        buf[0] = '\0';
        return -1;
    }
    return 0;
}

int cft_nvs_save_token(const char *token) {
    if (!token || token[0] == '\0') return -1;

    nvs_handle_t h;
    esp_err_t err = nvs_open(CFT_NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) return -1;

    err = nvs_set_str(h, CFT_NVS_KEY_TOKEN, token);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return (err == ESP_OK) ? 0 : -1;
}

int cft_nvs_clear_token(void) {
    nvs_handle_t h;
    esp_err_t err = nvs_open(CFT_NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) return -1;

    err = nvs_erase_key(h, CFT_NVS_KEY_TOKEN);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        nvs_close(h);
        return 0;
    }
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return (err == ESP_OK) ? 0 : -1;
}

#else /* !ESP_PLATFORM */

int cft_nvs_connector_id(uint8_t out[16]) {
    (void)out;
    return -1;
}

int cft_nvs_load_token(char *buf, size_t buf_len) {
    if (buf && buf_len > 0) buf[0] = '\0';
    return -1;
}

int cft_nvs_save_token(const char *token) {
    if (!token || token[0] == '\0') return -1;
    return -1;
}

int cft_nvs_clear_token(void) {
    return -1;
}

#endif /* ESP_PLATFORM */
