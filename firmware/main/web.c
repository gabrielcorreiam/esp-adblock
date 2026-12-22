#include "web.h"
#include <stdarg.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include "esp_log.h"
#include "esp_http_server.h"
#include "esp_system.h"
#include "esp_heap_caps.h"
#include "lwip/inet.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "blocklist.h"
#include "allowlist.h"
#include "stats.h"
#include "dns_server.h"
#include "wifi.h"

#define TAG "web"

extern const char index_html_start[] asm("_binary_index_html_start");
extern const char index_html_end[] asm("_binary_index_html_end");
extern const char setup_html_start[] asm("_binary_setup_html_start");
extern const char setup_html_end[] asm("_binary_setup_html_end");

static bool s_setup_mode;

/* ---------- helpers ---------- */

/* Todas as ações exigem este header: navegadores não o enviam em requisições de
 * outros sites sem preflight CORS (que não respondemos) -> proteção contra CSRF. */
static bool guard(httpd_req_t *req)
{
    char v[4];
    if (httpd_req_get_hdr_value_str(req, "X-AdBlock", v, sizeof(v)) == ESP_OK) return true;
    httpd_resp_send_err(req, HTTPD_403_FORBIDDEN, "missing X-AdBlock header");
    return false;
}

static int read_body(httpd_req_t *req, char *buf, size_t sz)
{
    if (req->content_len >= sz) return -1;
    int got = 0;
    while (got < (int)req->content_len) {
        int r = httpd_req_recv(req, buf + got, req->content_len - got);
        if (r <= 0) return -1;
        got += r;
    }
    buf[got] = 0;
    return got;
}

static void url_decode(char *s)
{
    char *o = s;
    for (; *s; s++) {
        if (*s == '+') *o++ = ' ';
        else if (*s == '%' && isxdigit((unsigned char)s[1]) && isxdigit((unsigned char)s[2])) {
            char h[3] = { s[1], s[2], 0 };
            *o++ = (char)strtol(h, NULL, 16);
            s += 2;
        } else *o++ = *s;
    }
    *o = 0;
}

static bool form_get(const char *body, const char *key, char *out, size_t sz)
{
    if (httpd_query_key_value(body, key, out, sz) != ESP_OK) return false;
    url_decode(out);
    return true;
}

/* normaliza domínio digitado: minúsculas, sem esquema/caminho/ponto final */
static bool clean_domain(char *d)
{
    char *p = strstr(d, "://");
    if (p) memmove(d, p + 3, strlen(p + 3) + 1);
    p = strpbrk(d, "/:?#");
    if (p) *p = 0;
    size_t n = strlen(d);
    while (n && (d[n - 1] == '.' || d[n - 1] == ' ')) d[--n] = 0;
    while (*d == ' ' || *d == '.') memmove(d, d + 1, strlen(d));
    for (char *c = d; *c; c++) {
        *c = (char)tolower((unsigned char)*c);
        if (!(isalnum((unsigned char)*c) || *c == '-' || *c == '.' || *c == '_')) return false;
    }
    return strchr(d, '.') != NULL;
}

static esp_err_t send_json(httpd_req_t *req, const char *json)
{
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_sendstr(req, json);
}

/* ---------- string builder ---------- */
typedef struct { char *b; size_t n, cap; } sb_t;
static void sb_printf(sb_t *s, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void sb_printf(sb_t *s, const char *fmt, ...)
{
    if (!s->b) return;
    for (;;) {
        va_list ap;
        va_start(ap, fmt);
        int w = vsnprintf(s->b + s->n, s->cap - s->n, fmt, ap);
        va_end(ap);
        if (w < 0) return;
        if (s->n + w < s->cap) { s->n += w; return; }
        size_t nc = s->cap * 2 + w;
        char *nb = realloc(s->b, nc);
        if (!nb) { s->b[s->n] = 0; return; }
        s->b = nb; s->cap = nc;
    }
}

static void ip_str(uint32_t ip, char *out) { inet_ntoa_r(*(struct in_addr *)&ip, out, 16); }

/* ---------- páginas ---------- */

static esp_err_t h_index(httpd_req_t *req)
{
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    if (s_setup_mode) return httpd_resp_send(req, setup_html_start, setup_html_end - setup_html_start - 1);
    return httpd_resp_send(req, index_html_start, index_html_end - index_html_start - 1);
}

static esp_err_t h_setup_page(httpd_req_t *req)
{
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    return httpd_resp_send(req, setup_html_start, setup_html_end - setup_html_start - 1);
}

/* ---------- API ---------- */

static esp_err_t h_stats(httpd_req_t *req)
{
    stats_snapshot_t *st = malloc(sizeof(*st));
    if (!st) return httpd_resp_send_500(req);
    stats_snapshot(st);
    sb_t s = { .b = malloc(12288), .cap = 12288 };
    if (!s.b) { free(st); return httpd_resp_send_500(req); }
    s.b[0] = 0;
    char ip[16];
    uint32_t now = uptime_s();
    sb_printf(&s, "{\"uptime\":%lu,\"enabled\":%s,\"paused\":%lu,\"total\":%lu,\"blocked\":%lu,"
                  "\"forwarded\":%lu,\"allowed\":%lu,\"cached\":%lu,\"failed\":%lu,\"avg_ms\":%lu,"
                  "\"cache_entries\":%lu,\"list_count\":%lu,\"list_capacity\":%u,"
                  "\"heap\":%u,\"heap_min\":%u,\"ip\":\"%s\",\"rssi\":%d,",
              (unsigned long)now, filter_is_enabled() ? "true" : "false", (unsigned long)filter_paused_remaining(),
              (unsigned long)st->total, (unsigned long)st->blocked, (unsigned long)st->forwarded,
              (unsigned long)st->allowed, (unsigned long)st->cached, (unsigned long)st->failed,
              (unsigned long)(st->latency_n ? st->latency_sum_ms / st->latency_n : 0),
              (unsigned long)dns_cache_entries(), (unsigned long)blocklist_count(), (unsigned)blocklist_capacity(),
              (unsigned)esp_get_free_heap_size(), (unsigned)esp_get_minimum_free_heap_size(),
              wifi_ip_str(), wifi_rssi());

    sb_printf(&s, "\"log\":[");
    for (uint32_t i = 0; i < st->log_n; i++) {
        uint32_t idx = (st->log_head + STATS_LOG_N - 1 - i) % STATS_LOG_N;
        query_log_t *l = &st->log[idx];
        ip_str(l->ip, ip);
        sb_printf(&s, "%s{\"d\":\"%s\",\"c\":\"%s\",\"t\":%lu,\"q\":%u,\"ms\":%u,\"s\":%u}", i ? "," : "",
                  l->name, ip, (unsigned long)l->ts, l->qtype, l->ms, l->status);
    }
    const char *names[2] = { "top_blocked", "top_queried" };
    top_entry_t *tops[2] = { st->top_blocked, st->top_queried };
    for (int k = 0; k < 2; k++) {
        sb_printf(&s, "],\"%s\":[", names[k]);
        bool first = true;
        for (int i = 0; i < STATS_TOP_N; i++) {
            if (!tops[k][i].hits) continue;
            sb_printf(&s, "%s[\"%s\",%lu]", first ? "" : ",", tops[k][i].name, (unsigned long)tops[k][i].hits);
            first = false;
        }
    }
    sb_printf(&s, "],\"clients\":[");
    bool first = true;
    for (int i = 0; i < STATS_CLIENTS_N; i++) {
        client_entry_t *c = &st->clients[i];
        if (!c->total) continue;
        ip_str(c->ip, ip);
        sb_printf(&s, "%s{\"ip\":\"%s\",\"total\":%lu,\"blocked\":%lu,\"last\":%lu}", first ? "" : ",", ip,
                  (unsigned long)c->total, (unsigned long)c->blocked, (unsigned long)c->last);
        first = false;
    }
    sb_printf(&s, "]}");
    free(st);
    esp_err_t r = s.b ? send_json(req, s.b) : httpd_resp_send_500(req);
    free(s.b);
    return r;
}

static esp_err_t h_control(httpd_req_t *req)
{
    if (!guard(req)) return ESP_OK;
    char body[128], action[16] = "", min[12] = "0";
    if (read_body(req, body, sizeof(body)) < 0) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "body");
    form_get(body, "action", action, sizeof(action));
    form_get(body, "minutes", min, sizeof(min));
    if (!strcmp(action, "pause")) filter_pause((uint32_t)atoi(min) * 60);
    else if (!strcmp(action, "resume")) filter_pause(0);
    else if (!strcmp(action, "enable")) { filter_set_enabled(true); filter_pause(0); }
    else if (!strcmp(action, "disable")) filter_set_enabled(false);
    else if (!strcmp(action, "flush")) dns_cache_flush();
    else if (!strcmp(action, "reset_stats")) stats_reset();
    else if (!strcmp(action, "reboot")) { send_json(req, "{\"ok\":true}"); vTaskDelay(pdMS_TO_TICKS(300)); esp_restart(); }
    else return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "action");
    return send_json(req, "{\"ok\":true}");
}

static esp_err_t h_allow_get(httpd_req_t *req)
{
    static char items[ALLOWLIST_MAX][ALLOWLIST_NAME_MAX];
    size_t n = allowlist_list(items, ALLOWLIST_MAX);
    sb_t s = { .b = malloc(1024), .cap = 1024 };
    if (!s.b) return httpd_resp_send_500(req);
    s.b[0] = 0;
    sb_printf(&s, "[");
    for (size_t i = 0; i < n; i++) sb_printf(&s, "%s\"%s\"", i ? "," : "", items[i]);
    sb_printf(&s, "]");
    esp_err_t r = send_json(req, s.b);
    free(s.b);
    return r;
}

static esp_err_t h_allow_post(httpd_req_t *req)
{
    if (!guard(req)) return ESP_OK;
    char body[256], domain[ALLOWLIST_NAME_MAX], op[8] = "add";
    if (read_body(req, body, sizeof(body)) < 0 || !form_get(body, "domain", domain, sizeof(domain)))
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "domain");
    form_get(body, "op", op, sizeof(op));
    if (!clean_domain(domain)) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "domínio inválido");
    esp_err_t err = !strcmp(op, "remove") ? allowlist_remove(domain) : allowlist_add(domain);
    if (err != ESP_OK) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, esp_err_to_name(err));
    dns_cache_flush();
    return send_json(req, "{\"ok\":true}");
}

static esp_err_t h_check(httpd_req_t *req)
{
    char q[160], domain[128];
    if (httpd_req_get_url_query_str(req, q, sizeof(q)) != ESP_OK || !form_get(q, "domain", domain, sizeof(domain)) ||
        !clean_domain(domain))
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "domain");
    bool allowed = allowlist_match(domain);
    const char *hit = blocklist_match(domain);
    char out[300];
    snprintf(out, sizeof(out), "{\"domain\":\"%s\",\"allowlisted\":%s,\"in_list\":%s,\"match\":\"%s\",\"blocked\":%s}",
             domain, allowed ? "true" : "false", hit ? "true" : "false", hit ? hit : "",
             (hit && !allowed) ? "true" : "false");
    return send_json(req, out);
}

static esp_err_t h_blocklist_upload(httpd_req_t *req)
{
    if (!guard(req)) return ESP_OK;
    size_t total = req->content_len;
    esp_err_t err = blocklist_update_begin(total);
    if (err != ESP_OK) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "tamanho inválido para a partição");
    char *buf = malloc(4096);
    if (!buf) { blocklist_update_abort(); return httpd_resp_send_500(req); }
    size_t got = 0;
    while (got < total) {
        int r = httpd_req_recv(req, buf, total - got > 4096 ? 4096 : total - got);
        if (r == HTTPD_SOCK_ERR_TIMEOUT) continue;
        if (r <= 0 || blocklist_update_write(buf, r) != ESP_OK) { err = ESP_FAIL; break; }
        got += r;
    }
    free(buf);
    if (err != ESP_OK) {
        blocklist_update_abort();
        return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "falha na gravação");
    }
    err = blocklist_update_end();
    if (err != ESP_OK) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "arquivo não é um blocklist.bin válido");
    dns_cache_flush();
    char out[64];
    snprintf(out, sizeof(out), "{\"ok\":true,\"count\":%lu}", (unsigned long)blocklist_count());
    ESP_LOGI(TAG, "Blocklist atualizada: %lu domínios", (unsigned long)blocklist_count());
    return send_json(req, out);
}

static esp_err_t h_scan(httpd_req_t *req)
{
    char *buf = malloc(2400);
    if (!buf) return httpd_resp_send_500(req);
    wifi_scan_json(buf, 2400);
    esp_err_t r = send_json(req, buf);
    free(buf);
    return r;
}

static esp_err_t h_wifi_save(httpd_req_t *req)
{
    if (!guard(req)) return ESP_OK;
    char body[256], ssid[33] = "", pass[65] = "";
    if (read_body(req, body, sizeof(body)) < 0 || !form_get(body, "ssid", ssid, sizeof(ssid)) || !ssid[0])
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "ssid");
    form_get(body, "pass", pass, sizeof(pass));
    if (wifi_save_credentials(ssid, pass) != ESP_OK) return httpd_resp_send_500(req);
    send_json(req, "{\"ok\":true}");
    vTaskDelay(pdMS_TO_TICKS(500));
    esp_restart();
    return ESP_OK;
}

static esp_err_t h_wifi_reset(httpd_req_t *req)
{
    if (!guard(req)) return ESP_OK;
    wifi_clear_credentials();
    send_json(req, "{\"ok\":true}");
    vTaskDelay(pdMS_TO_TICKS(500));
    esp_restart();
    return ESP_OK;
}

/* Qualquer outra URL (ex.: detecção de portal cativo) cai na página principal */
static esp_err_t h_404(httpd_req_t *req, httpd_err_code_t err)
{
    httpd_resp_set_status(req, "302 Found");
    httpd_resp_set_hdr(req, "Location", "/");
    return httpd_resp_send(req, NULL, 0);
}

esp_err_t web_start(bool setup_mode)
{
    s_setup_mode = setup_mode;
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.max_uri_handlers = 16;
    cfg.stack_size = 8192;
    cfg.core_id = 0;
    cfg.recv_wait_timeout = 30;
    cfg.send_wait_timeout = 30;
    cfg.lru_purge_enable = true;
    httpd_handle_t srv;
    esp_err_t err = httpd_start(&srv, &cfg);
    if (err != ESP_OK) return err;

    const httpd_uri_t uris[] = {
        { .uri = "/", .method = HTTP_GET, .handler = h_index },
        { .uri = "/setup", .method = HTTP_GET, .handler = h_setup_page },
        { .uri = "/api/stats", .method = HTTP_GET, .handler = h_stats },
        { .uri = "/api/control", .method = HTTP_POST, .handler = h_control },
        { .uri = "/api/allow", .method = HTTP_GET, .handler = h_allow_get },
        { .uri = "/api/allow", .method = HTTP_POST, .handler = h_allow_post },
        { .uri = "/api/check", .method = HTTP_GET, .handler = h_check },
        { .uri = "/api/blocklist", .method = HTTP_POST, .handler = h_blocklist_upload },
        { .uri = "/api/scan", .method = HTTP_GET, .handler = h_scan },
        { .uri = "/api/wifi", .method = HTTP_POST, .handler = h_wifi_save },
        { .uri = "/api/wifi/reset", .method = HTTP_POST, .handler = h_wifi_reset },
    };
    for (size_t i = 0; i < sizeof(uris) / sizeof(uris[0]); i++) httpd_register_uri_handler(srv, &uris[i]);
    httpd_register_err_handler(srv, HTTPD_404_NOT_FOUND, h_404);
    ESP_LOGI(TAG, "Painel web ativo na porta 80");
    return ESP_OK;
}
