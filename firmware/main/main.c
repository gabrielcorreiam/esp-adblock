/*
 * ESP AdBlock — bloqueador de anúncios por DNS para a rede de casa.
 *
 *  core 0: Wi-Fi, lwIP, servidor HTTP (painel)
 *  core 1: task DNS dedicada (prioridade alta)
 */
#include "esp_log.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "nvs_flash.h"
#include "driver/gpio.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "blocklist.h"
#include "allowlist.h"
#include "stats.h"
#include "dns_server.h"
#include "wifi.h"
#include "web.h"

#define TAG "main"
#define BOOT_BUTTON GPIO_NUM_0

/* Segurar o botão BOOT por 3 s logo após ligar apaga o Wi-Fi salvo. */
static void check_factory_reset(void)
{
    gpio_config_t io = { .pin_bit_mask = 1ULL << BOOT_BUTTON, .mode = GPIO_MODE_INPUT, .pull_up_en = 1 };
    gpio_config(&io);
    int held = 0;
    while (gpio_get_level(BOOT_BUTTON) == 0 && held < 30) { vTaskDelay(pdMS_TO_TICKS(100)); held++; }
    if (held >= 30) {
        ESP_LOGW(TAG, "Botão BOOT segurado: apagando Wi-Fi salvo");
        wifi_clear_credentials();
    }
}

void app_main(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    check_factory_reset();
    adb_stats_init();
    allowlist_init();
    blocklist_init();

    bool setup_mode = false;
    ESP_ERROR_CHECK(wifi_start(&setup_mode));
    ESP_ERROR_CHECK(dns_server_start());
    ESP_ERROR_CHECK(web_start(setup_mode));

    ESP_LOGI(TAG, "Pronto. Painel: http://%s.local", CONFIG_ADBLOCK_HOSTNAME);
}
