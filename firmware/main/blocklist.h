#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

esp_err_t blocklist_init(void);
uint32_t blocklist_count(void);
size_t blocklist_capacity(void);
/* Retorna o sufixo de `domain` que está na lista (ex.: "ads.x.com" -> "x.com") ou NULL. */
const char *blocklist_match(const char *domain);

/* Atualização pela página web (sem regravar o firmware). */
esp_err_t blocklist_update_begin(size_t total_size);
esp_err_t blocklist_update_write(const void *data, size_t len);
esp_err_t blocklist_update_end(void);
void blocklist_update_abort(void);
