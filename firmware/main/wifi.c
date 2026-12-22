#include "wifi.h"
#include <string.h>
#include <stdio.h>
#include "esp_log.h"
#include "esp_wifi.h"
#include "esp_netif.h"
#include "esp_event.h"
#include "nvs.h"
#include "mdns.h"
#include "lwip/inet.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/timers.h"
#include "sdkconfig.h"

#define TAG "wifi"
#define SETUP_SSID "ESP-AdBlock-Setup"
#define FAILS_BEFORE_AP 15

static esp_netif_t *s_sta, *s_ap;
static char s_ip[16] = "0.0.0.0";
static char s_ssid[33];
static bool s_connected, s_ever_connected, s_ap_on, s_mdns_on;
static int s_fails;
static TimerHandle_t s_retry;

static void retry_cb(TimerHandle_t t) { esp_wifi_connect(); }

static void start_setup_ap(void)
{
    if (s_ap_on) return;
    wifi_config_t ap = { 0 };
    strlcpy((char *)ap.ap.ssid, SETUP_SSID, sizeof(ap.ap.ssid));
    ap.ap.ssid_len = strlen(SETUP_SSID);
    strlcpy((char *)ap.ap.password, CONFIG_ADBLOCK_SETUP_AP_PASSWORD, sizeof(ap.ap.password));
    ap.ap.authmode = strlen(CONFIG_ADBLOCK_SETUP_AP_PASSWORD) >= 8 ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    ap.ap.max_connection = 4;
    ap.ap.channel = 1;
    esp_wifi_set_mode(WIFI_MODE_APSTA);
    esp_wifi_set_config(WIFI_IF_AP, &ap);
    s_ap_on = true;
    ESP_LOGW(TAG, "Portal de configuração: conecte em '%s' (senha '%s') e abra http://192.168.4.1",
             SETUP_SSID, CONFIG_ADBLOCK_SETUP_AP_PASSWORD);
}

static void start_mdns(void)
{
    if (s_mdns_on) return;
    if (mdns_init() == ESP_OK) {
        mdns_hostname_set(CONFIG_ADBLOCK_HOSTNAME);
        mdns_instance_name_set("ESP AdBlock");
        mdns_service_add(NULL, "_http", "_tcp", 80, NULL, 0);
        s_mdns_on = true;
    }
}

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        s_connected = false;
        s_fails++;
        if (!s_ever_connected && s_fails == FAILS_BEFORE_AP) start_setup_ap();
        /* reconecta via timer para não travar o loop de eventos */
        xTimerChangePeriod(s_retry, pdMS_TO_TICKS(s_fails < 5 ? 1000 : 5000), 0);
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = data;
        snprintf(s_ip, sizeof(s_ip), IPSTR, IP2STR(&e->ip_info.ip));
        s_connected = s_ever_connected = true;
        s_fails = 0;
        ESP_LOGI(TAG, "Conectado em '%s' com IP %s  ->  configure este IP como DNS no modem", s_ssid, s_ip);
        start_mdns();
    }
}

static bool load_credentials(char *ssid, char *pass)
{
    nvs_handle_t h;
    bool ok = false;
    if (nvs_open("wifi", NVS_READONLY, &h) == ESP_OK) {
        size_t a = 33, b = 65;
        ok = nvs_get_str(h, "ssid", ssid, &a) == ESP_OK && nvs_get_str(h, "pass", pass, &b) == ESP_OK && ssid[0];
        nvs_close(h);
    }
    if (!ok && strlen(CONFIG_ADBLOCK_WIFI_SSID)) {
        strlcpy(ssid, CONFIG_ADBLOCK_WIFI_SSID, 33);
        strlcpy(pass, CONFIG_ADBLOCK_WIFI_PASSWORD, 65);
        ok = true;
    }
    return ok;
}

esp_err_t wifi_save_credentials(const char *ssid, const char *pass)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open("wifi", NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    nvs_set_str(h, "ssid", ssid);
    nvs_set_str(h, "pass", pass);
    err = nvs_commit(h);
    nvs_close(h);
    return err;
}

esp_err_t wifi_clear_credentials(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open("wifi", NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    nvs_erase_all(h);
    err = nvs_commit(h);
    nvs_close(h);
    return err;
}

esp_err_t wifi_start(bool *setup_mode)
{
    s_sta = esp_netif_create_default_wifi_sta();
    s_ap = esp_netif_create_default_wifi_ap();
    esp_netif_set_hostname(s_sta, CONFIG_ADBLOCK_HOSTNAME);

#if CONFIG_ADBLOCK_STATIC_IP
    esp_netif_dhcpc_stop(s_sta);
    esp_netif_ip_info_t ip = { 0 };
    ip.ip.addr = ipaddr_addr(CONFIG_ADBLOCK_IP);
    ip.gw.addr = ipaddr_addr(CONFIG_ADBLOCK_GATEWAY);
    ip.netmask.addr = ipaddr_addr(CONFIG_ADBLOCK_NETMASK);
    esp_netif_set_ip_info(s_sta, &ip);
#endif

    s_retry = xTimerCreate("wifi_retry", pdMS_TO_TICKS(1000), pdFALSE, NULL, retry_cb);
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL);
    esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_event, NULL);

    char ssid[33] = { 0 }, pass[65] = { 0 };
    bool have = load_credentials(ssid, pass);
    *setup_mode = !have;

    if (have) {
        wifi_config_t sta = { 0 };
        strlcpy((char *)sta.sta.ssid, ssid, sizeof(sta.sta.ssid));
        strlcpy((char *)sta.sta.password, pass, sizeof(sta.sta.password));
        sta.sta.threshold.authmode = pass[0] ? WIFI_AUTH_WPA_PSK : WIFI_AUTH_OPEN;
        sta.sta.pmf_cfg.capable = true;
        strlcpy(s_ssid, ssid, sizeof(s_ssid));
        esp_wifi_set_mode(WIFI_MODE_STA);
        esp_wifi_set_config(WIFI_IF_STA, &sta);
    } else {
        esp_wifi_set_mode(WIFI_MODE_APSTA);
        start_setup_ap();
    }
    ESP_ERROR_CHECK(esp_wifi_start());
    esp_wifi_set_ps(WIFI_PS_NONE);   /* sem economia de energia: latência DNS menor */
    if (!have) start_mdns();
    return ESP_OK;
}

const char *wifi_ip_str(void) { return s_ip; }
const char *wifi_ssid(void) { return s_ssid; }
bool wifi_connected(void) { return s_connected; }
int wifi_rssi(void)
{
    wifi_ap_record_t ap;
    return s_connected && esp_wifi_sta_get_ap_info(&ap) == ESP_OK ? ap.rssi : 0;
}

int wifi_scan_json(char *buf, size_t sz)
{
    wifi_scan_config_t sc = { .show_hidden = false };
    if (esp_wifi_scan_start(&sc, true) != ESP_OK) return snprintf(buf, sz, "[]");
    uint16_t n = 20;
    wifi_ap_record_t recs[20];
    esp_wifi_scan_get_ap_records(&n, recs);
    size_t o = snprintf(buf, sz, "[");
    for (int i = 0; i < n && o < sz - 80; i++) {
        char esc[70]; size_t e = 0;
        for (const char *c = (const char *)recs[i].ssid; *c && e < sizeof(esc) - 2; c++) {
            if (*c == '"' || *c == '\\') esc[e++] = '\\';
            esc[e++] = (unsigned char)*c < 0x20 ? ' ' : *c;
        }
        esc[e] = 0;
        o += snprintf(buf + o, sz - o, "%s{\"ssid\":\"%s\",\"rssi\":%d,\"open\":%s}", i ? "," : "", esc,
                      recs[i].rssi, recs[i].authmode == WIFI_AUTH_OPEN ? "true" : "false");
    }
    o += snprintf(buf + o, sz - o, "]");
    return o;
}
