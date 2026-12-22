#include "blocklist.h"
#include <string.h>
#include "esp_log.h"
#include "esp_partition.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#define TAG "blocklist"
#define PART_SUBTYPE 0x40
#define HDR_SIZE 8
#define ENTRY_SIZE 6
#define ERASE_BLOCK 0x10000

static const esp_partition_t *s_part;
static esp_partition_mmap_handle_t s_handle;
static bool s_mapped;
static const uint8_t *s_entries;
static uint32_t s_count;
static SemaphoreHandle_t s_lock;

static size_t s_upd_total, s_upd_off, s_upd_erased;
static bool s_updating;

static uint64_t fnv1a48(const char *s, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint8_t)s[i];
        h *= 0x100000001b3ULL;
    }
    return h & 0xFFFFFFFFFFFFULL;
}

static void unmap_locked(void)
{
    if (s_mapped) {
        esp_partition_munmap(s_handle);
        s_mapped = false;
    }
    s_entries = NULL;
    s_count = 0;
}

static esp_err_t map_locked(void)
{
    unmap_locked();
    uint8_t hdr[HDR_SIZE];
    esp_err_t err = esp_partition_read(s_part, 0, hdr, sizeof(hdr));
    if (err != ESP_OK) return err;
    if (memcmp(hdr, "UBL1", 4) != 0) {
        ESP_LOGW(TAG, "Partição sem blocklist válida (envie blocklist.bin pela página)");
        return ESP_ERR_NOT_FOUND;
    }
    uint32_t count = ((uint32_t)hdr[4] << 24) | ((uint32_t)hdr[5] << 16) | ((uint32_t)hdr[6] << 8) | hdr[7];
    size_t need = HDR_SIZE + (size_t)count * ENTRY_SIZE;
    if (need > s_part->size) {
        ESP_LOGE(TAG, "Blocklist corrompida: %u entradas não cabem", (unsigned)count);
        return ESP_ERR_INVALID_SIZE;
    }
    const void *ptr;
    err = esp_partition_mmap(s_part, 0, need, ESP_PARTITION_MMAP_DATA, &ptr, &s_handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "mmap falhou: %s", esp_err_to_name(err));
        return err;
    }
    s_mapped = true;
    s_entries = (const uint8_t *)ptr + HDR_SIZE;
    s_count = count;
    ESP_LOGI(TAG, "%u domínios carregados (%u KB)", (unsigned)count, (unsigned)(need / 1024));
    return ESP_OK;
}

esp_err_t blocklist_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    s_part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, PART_SUBTYPE, "blocklist");
    if (!s_part) {
        ESP_LOGE(TAG, "Partição 'blocklist' não encontrada");
        return ESP_ERR_NOT_FOUND;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    esp_err_t err = map_locked();
    xSemaphoreGive(s_lock);
    return err;
}

uint32_t blocklist_count(void) { return s_count; }
size_t blocklist_capacity(void) { return s_part ? s_part->size : 0; }

static bool contains_hash(uint64_t h)
{
    uint32_t lo = 0, hi = s_count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        const uint8_t *p = s_entries + (size_t)mid * ENTRY_SIZE;
        uint64_t v = ((uint64_t)p[0] << 40) | ((uint64_t)p[1] << 32) | ((uint64_t)p[2] << 24) |
                     ((uint64_t)p[3] << 16) | ((uint64_t)p[4] << 8) | p[5];
        if (v == h) return true;
        if (v < h) lo = mid + 1; else hi = mid;
    }
    return false;
}

const char *blocklist_match(const char *domain)
{
    const char *hit = NULL;
    if (xSemaphoreTake(s_lock, pdMS_TO_TICKS(50)) != pdTRUE) return NULL;
    if (s_count) {
        /* Testa o nome completo e cada sufixo com pelo menos 2 rótulos (nunca o TLD sozinho). */
        for (const char *p = domain; p && strchr(p, '.'); ) {
            if (contains_hash(fnv1a48(p, strlen(p)))) { hit = p; break; }
            p = strchr(p, '.');
            if (p) p++;
        }
    }
    xSemaphoreGive(s_lock);
    return hit;
}

esp_err_t blocklist_update_begin(size_t total)
{
    if (!s_part) return ESP_ERR_NOT_FOUND;
    if (total < HDR_SIZE || total > s_part->size) return ESP_ERR_INVALID_SIZE;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    unmap_locked();               /* durante a gravação nada é bloqueado */
    s_updating = true;
    xSemaphoreGive(s_lock);
    s_upd_total = total;
    s_upd_off = 0;
    s_upd_erased = 0;
    return ESP_OK;
}

esp_err_t blocklist_update_write(const void *data, size_t len)
{
    if (!s_updating || s_upd_off + len > s_upd_total) return ESP_ERR_INVALID_STATE;
    while (s_upd_off + len > s_upd_erased) {
        size_t sz = s_part->size - s_upd_erased;
        if (sz > ERASE_BLOCK) sz = ERASE_BLOCK;
        esp_err_t err = esp_partition_erase_range(s_part, s_upd_erased, sz);
        if (err != ESP_OK) return err;
        s_upd_erased += sz;
    }
    esp_err_t err = esp_partition_write(s_part, s_upd_off, data, len);
    if (err == ESP_OK) s_upd_off += len;
    return err;
}

esp_err_t blocklist_update_end(void)
{
    if (!s_updating) return ESP_ERR_INVALID_STATE;
    esp_err_t err = ESP_ERR_INVALID_SIZE;
    if (s_upd_off == s_upd_total) {
        uint8_t hdr[HDR_SIZE];
        esp_partition_read(s_part, 0, hdr, sizeof(hdr));
        uint32_t count = ((uint32_t)hdr[4] << 24) | ((uint32_t)hdr[5] << 16) | ((uint32_t)hdr[6] << 8) | hdr[7];
        if (memcmp(hdr, "UBL1", 4) == 0 && HDR_SIZE + (size_t)count * ENTRY_SIZE == s_upd_total) err = ESP_OK;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_updating = false;
    esp_err_t map_err = map_locked();
    xSemaphoreGive(s_lock);
    return err != ESP_OK ? err : map_err;
}

void blocklist_update_abort(void)
{
    if (!s_updating) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_updating = false;
    map_locked();
    xSemaphoreGive(s_lock);
}
