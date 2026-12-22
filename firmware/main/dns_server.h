#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

esp_err_t dns_server_start(void);

/* Controle do filtro */
void filter_set_enabled(bool on);       /* persistente (NVS) */
bool filter_is_enabled(void);
void filter_pause(uint32_t seconds);    /* 0 = retomar */
uint32_t filter_paused_remaining(void);
void dns_cache_flush(void);
uint32_t dns_cache_entries(void);
