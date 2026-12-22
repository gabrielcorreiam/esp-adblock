#include "allowlist.h"
#include <string.h>
#include "esp_log.h"
#include "nvs.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#define TAG "allowlist"
#define NVS_NS "adblock"
#define NVS_KEY "allow"

static char s_items[ALLOWLIST_MAX][ALLOWLIST_NAME_MAX];
static size_t s_n;
static SemaphoreHandle_t s_lock;

/* Domínios que nunca devem ser bloqueados para não quebrar coisas básicas. */
static const char *const k_builtin[] = {
    "youtube.com", "googlevideo.com", "ytimg.com", "youtubei.googleapis.com",
    "samsungcloudsolution.com", "samsungosp.com", "whatsapp.net", "whatsapp.com",
    "connectivitycheck.gstatic.com", "captive.apple.com", "msftconnecttest.com",
};

static bool suffix_match(const char *domain, const char *entry)
{
    size_t dl = strlen(domain), el = strlen(entry);
    if (dl == el) return strcmp(domain, entry) == 0;
    return dl > el && domain[dl - el - 1] == '.' && strcmp(domain + dl - el, entry) == 0;
}

static esp_err_t save_locked(void)
{
    char buf[ALLOWLIST_MAX * ALLOWLIST_NAME_MAX];
    size_t off = 0;
    for (size_t i = 0; i < s_n; i++) off += snprintf(buf + off, sizeof(buf) - off, "%s\n", s_items[i]);
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = nvs_set_blob(h, NVS_KEY, buf, off);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

esp_err_t allowlist_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) return ESP_OK;
    static char buf[ALLOWLIST_MAX * ALLOWLIST_NAME_MAX + 1];
    size_t len = sizeof(buf) - 1;
    if (nvs_get_blob(h, NVS_KEY, buf, &len) == ESP_OK) {
        buf[len] = 0;
        for (char *save, *tok = strtok_r(buf, "\n", &save); tok && s_n < ALLOWLIST_MAX; tok = strtok_r(NULL, "\n", &save)) {
            strlcpy(s_items[s_n++], tok, ALLOWLIST_NAME_MAX);
        }
    }
    nvs_close(h);
    ESP_LOGI(TAG, "%u domínios liberados manualmente", (unsigned)s_n);
    return ESP_OK;
}

bool allowlist_match(const char *domain)
{
    for (size_t i = 0; i < sizeof(k_builtin) / sizeof(k_builtin[0]); i++)
        if (suffix_match(domain, k_builtin[i])) return true;
    bool hit = false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (size_t i = 0; i < s_n && !hit; i++) hit = suffix_match(domain, s_items[i]);
    xSemaphoreGive(s_lock);
    return hit;
}

esp_err_t allowlist_add(const char *domain)
{
    if (!domain[0] || strlen(domain) >= ALLOWLIST_NAME_MAX) return ESP_ERR_INVALID_ARG;
    esp_err_t err = ESP_OK;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (size_t i = 0; i < s_n; i++) if (strcmp(s_items[i], domain) == 0) goto out;
    if (s_n >= ALLOWLIST_MAX) { err = ESP_ERR_NO_MEM; goto out; }
    strlcpy(s_items[s_n++], domain, ALLOWLIST_NAME_MAX);
    err = save_locked();
out:
    xSemaphoreGive(s_lock);
    return err;
}

esp_err_t allowlist_remove(const char *domain)
{
    esp_err_t err = ESP_ERR_NOT_FOUND;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (size_t i = 0; i < s_n; i++) {
        if (strcmp(s_items[i], domain) == 0) {
            memmove(s_items[i], s_items[i + 1], (s_n - i - 1) * ALLOWLIST_NAME_MAX);
            s_n--;
            err = save_locked();
            break;
        }
    }
    xSemaphoreGive(s_lock);
    return err;
}

size_t allowlist_list(char out[][ALLOWLIST_NAME_MAX], size_t max)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    size_t n = s_n < max ? s_n : max;
    memcpy(out, s_items, n * ALLOWLIST_NAME_MAX);
    xSemaphoreGive(s_lock);
    return n;
}
