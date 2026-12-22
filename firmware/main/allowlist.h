#pragma once
#include <stdbool.h>
#include <stddef.h>
#include "esp_err.h"

#define ALLOWLIST_MAX 64
#define ALLOWLIST_NAME_MAX 96

esp_err_t allowlist_init(void);
bool allowlist_match(const char *domain);
esp_err_t allowlist_add(const char *domain);
esp_err_t allowlist_remove(const char *domain);
/* Copia as entradas para `out` (até `max`) e devolve quantas foram copiadas. */
size_t allowlist_list(char out[][ALLOWLIST_NAME_MAX], size_t max);
