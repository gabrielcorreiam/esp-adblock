idf_component_register(
    SRCS "main.c" "blocklist.c" "allowlist.c" "stats.c" "dns_server.c" "wifi.c" "web.c"
    INCLUDE_DIRS "."
    EMBED_TXTFILES "web/index.html" "web/setup.html"
    REQUIRES nvs_flash esp_wifi esp_netif esp_event esp_http_server esp_partition
             lwip esp_timer esp_driver_gpio esp_hw_support log
)

# `idf.py flash` também grava a blocklist gerada pelo build_blocklist.py
set(BLOCKLIST_BIN "${CMAKE_CURRENT_LIST_DIR}/../../blocklist.bin")
if(EXISTS "${BLOCKLIST_BIN}")
    esptool_py_flash_to_partition(flash "blocklist" "${BLOCKLIST_BIN}")
else()
    message(WARNING "blocklist.bin não encontrado; rode build_blocklist.py e envie pela página web.")
endif()
