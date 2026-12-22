#pragma once
#include <stdbool.h>
#include "esp_err.h"

/* Conecta na rede salva. Se não houver rede salva, sobe o AP de configuração.
 * Retorna true em *setup_mode quando o portal de configuração está ativo. */
esp_err_t wifi_start(bool *setup_mode);
esp_err_t wifi_save_credentials(const char *ssid, const char *pass);
esp_err_t wifi_clear_credentials(void);
const char *wifi_ip_str(void);
const char *wifi_ssid(void);
int wifi_rssi(void);
bool wifi_connected(void);
/* Escaneia redes e escreve JSON em buf: [{"ssid":"x","rssi":-50,"open":false},...] */
int wifi_scan_json(char *buf, size_t sz);
