/*
 * Servidor DNS "sinkhole": responde 0.0.0.0 / :: para domínios da blocklist
 * e encaminha o resto ao DNS upstream, com cache em RAM.
 * Roda numa task FreeRTOS dedicada fixada no core 1 (Wi-Fi/HTTP ficam no core 0).
 */
#include "dns_server.h"
#include <string.h>
#include <ctype.h>
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "nvs.h"
#include "lwip/sockets.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "blocklist.h"
#include "allowlist.h"
#include "stats.h"
#include "sdkconfig.h"

#define TAG "dns"
#define DNS_PORT 53
#define PKT_MAX 1500
#define MAX_PENDING 48
#define QUERY_MAX 512
#define RETRY_MS 1200
#define GIVEUP_MS 4000
#define CACHE_N 128
#define CACHE_RESP_MAX 700
#define CACHE_TTL_MAX 3600
#define CACHE_TTL_NEG 120
#define BLOCK_TTL 60

#define T_A 1
#define T_AAAA 28

typedef struct {
    bool used;
    bool allowed;
    uint8_t tries;
    uint16_t client_id, up_id, qtype, qlen;
    struct sockaddr_in client;
    int64_t t0_us, tsend_us;
    char name[STATS_NAME_MAX];
    uint8_t query[QUERY_MAX];
} pending_t;

typedef struct {
    uint32_t key;
    uint32_t expires;   /* uptime_s */
    uint32_t last_use;
    uint16_t qtype, len;
    char name[STATS_NAME_MAX];
    uint8_t *resp;
} cache_t;

static pending_t s_pending[MAX_PENDING];
static cache_t s_cache[CACHE_N];
static SemaphoreHandle_t s_cache_lock;
static struct sockaddr_in s_upstream[2];
static int s_srv = -1, s_up = -1;
static volatile bool s_enabled = true;
static volatile uint32_t s_pause_until;

/* ---------- controle ---------- */

void filter_set_enabled(bool on)
{
    s_enabled = on;
    nvs_handle_t h;
    if (nvs_open("adblock", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_u8(h, "enabled", on);
        nvs_commit(h);
        nvs_close(h);
    }
}
bool filter_is_enabled(void) { return s_enabled; }
void filter_pause(uint32_t sec) { s_pause_until = sec ? uptime_s() + sec : 0; }
uint32_t filter_paused_remaining(void)
{
    uint32_t now = uptime_s();
    return s_pause_until > now ? s_pause_until - now : 0;
}
static bool filtering_active(void) { return s_enabled && filter_paused_remaining() == 0; }

/* ---------- utilidades DNS ---------- */

static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static inline void wr16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }

/* Lê o QNAME (sem compressão) em minúsculas. Retorna offset após o QNAME ou -1. */
static int parse_qname(const uint8_t *pkt, int len, int off, char *out, size_t outsz)
{
    size_t o = 0;
    while (off < len) {
        uint8_t l = pkt[off++];
        if (l == 0) { if (o == 0 && outsz) out[o++] = '.'; out[o < outsz ? o : outsz - 1] = 0; return off; }
        if (l & 0xC0 || l > 63 || off + l > len) return -1;
        if (o && o < outsz - 1) out[o++] = '.';
        for (int i = 0; i < l; i++) {
            char c = (char)tolower(pkt[off + i]);
            if (!(isalnum((unsigned char)c) || c == '-' || c == '_')) c = '?';
            if (o < outsz - 1) out[o++] = c;
        }
        off += l;
    }
    return -1;
}

/* Pula um nome (com ou sem ponteiro de compressão). */
static int skip_name(const uint8_t *pkt, int len, int off)
{
    while (off < len) {
        uint8_t l = pkt[off];
        if (l == 0) return off + 1;
        if ((l & 0xC0) == 0xC0) return off + 2;
        off += l + 1;
    }
    return -1;
}

static uint32_t name_key(const char *name, uint16_t qtype)
{
    uint32_t h = 2166136261u;
    for (const char *p = name; *p; p++) { h ^= (uint8_t)*p; h *= 16777619u; }
    h ^= qtype; h *= 16777619u;
    return h;
}

static void send_reply(const uint8_t *q, int qend, const struct sockaddr_in *to, uint16_t qtype, uint8_t rcode, bool sinkhole)
{
    uint8_t r[QUERY_MAX + 32];
    if (qend > QUERY_MAX) return;
    memcpy(r, q, qend);
    uint8_t rd = q[2] & 0x01, opcode = q[2] & 0x78;
    r[2] = 0x80 | opcode | rd;          /* QR=1 */
    r[3] = 0x80 | (rcode & 0x0f);       /* RA=1 */
    wr16(r + 4, 1); wr16(r + 6, 0); wr16(r + 8, 0); wr16(r + 10, 0);
    int n = qend;
    if (sinkhole && (qtype == T_A || qtype == T_AAAA)) {
        uint16_t rdlen = qtype == T_A ? 4 : 16;
        wr16(r + 6, 1);
        r[n++] = 0xC0; r[n++] = 0x0C;             /* ponteiro p/ o nome da pergunta */
        wr16(r + n, qtype); n += 2;
        wr16(r + n, 1); n += 2;                   /* IN */
        r[n++] = 0; r[n++] = 0; wr16(r + n, BLOCK_TTL); n += 2;
        wr16(r + n, rdlen); n += 2;
        memset(r + n, 0, rdlen); n += rdlen;      /* 0.0.0.0 ou :: */
    }
    sendto(s_srv, r, n, 0, (const struct sockaddr *)to, sizeof(*to));
}

/* ---------- cache ---------- */

static uint32_t response_min_ttl(const uint8_t *p, int len)
{
    uint16_t qd = rd16(p + 4), an = rd16(p + 6);
    uint8_t rcode = p[3] & 0x0f;
    int off = 12;
    for (int i = 0; i < qd; i++) { off = skip_name(p, len, off); if (off < 0) return 0; off += 4; }
    if (an == 0) return rcode == 3 || rcode == 0 ? CACHE_TTL_NEG : 0;
    uint32_t min = CACHE_TTL_MAX;
    for (int i = 0; i < an; i++) {
        off = skip_name(p, len, off);
        if (off < 0 || off + 10 > len) return 0;
        uint32_t ttl = ((uint32_t)p[off + 4] << 24) | ((uint32_t)p[off + 5] << 16) | ((uint32_t)p[off + 6] << 8) | p[off + 7];
        if (ttl < min) min = ttl;
        off += 10 + rd16(p + off + 8);
    }
    return min;
}

static void cache_put(const char *name, uint16_t qtype, const uint8_t *resp, int len)
{
    if (len > CACHE_RESP_MAX || strlen(name) >= STATS_NAME_MAX || strchr(name, '?')) return;
    uint8_t rcode = resp[3] & 0x0f;
    if ((rcode != 0 && rcode != 3) || (resp[2] & 0x02)) return;   /* só NOERROR/NXDOMAIN, sem TC */
    uint32_t ttl = response_min_ttl(resp, len);
    if (ttl == 0) return;
    uint32_t key = name_key(name, qtype), now = uptime_s();
    xSemaphoreTake(s_cache_lock, portMAX_DELAY);
    int slot = 0;
    for (int i = 0; i < CACHE_N; i++) {
        cache_t *c = &s_cache[i];
        if (c->resp && c->key == key && c->qtype == qtype && !strcmp(c->name, name)) { slot = i; break; }
        if (!c->resp || c->expires <= now) { slot = i; break; }
        if (c->last_use < s_cache[slot].last_use) slot = i;   /* LRU */
    }
    cache_t *c = &s_cache[slot];
    uint8_t *buf = realloc(c->resp, len);
    if (buf) {
        memcpy(buf, resp, len);
        c->resp = buf; c->len = len; c->key = key; c->qtype = qtype;
        strlcpy(c->name, name, sizeof(c->name));
        c->expires = now + ttl; c->last_use = now;
    }
    xSemaphoreGive(s_cache_lock);
}

static int cache_get(const char *name, uint16_t qtype, uint8_t *out)
{
    uint32_t key = name_key(name, qtype), now = uptime_s();
    int len = 0;
    xSemaphoreTake(s_cache_lock, portMAX_DELAY);
    for (int i = 0; i < CACHE_N; i++) {
        cache_t *c = &s_cache[i];
        if (c->resp && c->key == key && c->qtype == qtype && c->expires > now && !strcmp(c->name, name)) {
            memcpy(out, c->resp, c->len);
            len = c->len;
            c->last_use = now;
            break;
        }
    }
    xSemaphoreGive(s_cache_lock);
    return len;
}

void dns_cache_flush(void)
{
    xSemaphoreTake(s_cache_lock, portMAX_DELAY);
    for (int i = 0; i < CACHE_N; i++) { free(s_cache[i].resp); memset(&s_cache[i], 0, sizeof(cache_t)); }
    xSemaphoreGive(s_cache_lock);
}

uint32_t dns_cache_entries(void)
{
    uint32_t n = 0, now = uptime_s();
    for (int i = 0; i < CACHE_N; i++) if (s_cache[i].resp && s_cache[i].expires > now) n++;
    return n;
}

/* ---------- loop principal ---------- */

static void handle_client(uint8_t *pkt, int len, struct sockaddr_in *from)
{
    if (len < 12 || (pkt[2] & 0x80) || rd16(pkt + 4) < 1) return;
    char name[STATS_NAME_MAX * 4];
    int qend = parse_qname(pkt, len, 12, name, sizeof(name));
    if (qend < 0 || qend + 4 > len) { send_reply(pkt, 12, from, 0, 1, false); return; }
    uint16_t qtype = rd16(pkt + qend);
    qend += 4;
    char sname[STATS_NAME_MAX];
    strlcpy(sname, name, sizeof(sname));
    uint32_t ip = from->sin_addr.s_addr;

    bool allowed = false;
    if (filtering_active()) {
        if (allowlist_match(name)) {
            allowed = true;
        } else if (blocklist_match(name)) {
            send_reply(pkt, qend, from, qtype, 0, true);
            stats_record(sname, ip, qtype, Q_BLOCKED, 0);
            return;
        }
    }

    uint8_t cached[CACHE_RESP_MAX];
    int clen = cache_get(name, qtype, cached);
    if (clen) {
        memcpy(cached, pkt, 2);   /* devolve com o ID do cliente */
        sendto(s_srv, cached, clen, 0, (struct sockaddr *)from, sizeof(*from));
        stats_record(sname, ip, qtype, Q_CACHED, 0);
        return;
    }

    if (len > QUERY_MAX) { send_reply(pkt, qend, from, qtype, 2, false); return; }
    pending_t *p = NULL;
    for (int i = 0; i < MAX_PENDING; i++) if (!s_pending[i].used) { p = &s_pending[i]; break; }
    if (!p) { send_reply(pkt, qend, from, qtype, 2, false); stats_record(sname, ip, qtype, Q_FAILED, 0); return; }

    uint16_t up_id;
    bool clash;
    do {
        up_id = (uint16_t)esp_random();
        clash = false;
        for (int i = 0; i < MAX_PENDING; i++) if (s_pending[i].used && s_pending[i].up_id == up_id) clash = true;
    } while (clash);

    p->used = true;
    p->allowed = allowed;
    p->tries = 1;
    p->client_id = rd16(pkt);
    p->up_id = up_id;
    p->qtype = qtype;
    p->client = *from;
    p->qlen = len;
    strlcpy(p->name, sname, sizeof(p->name));
    memcpy(p->query, pkt, len);
    wr16(p->query, up_id);
    p->t0_us = p->tsend_us = esp_timer_get_time();
    sendto(s_up, p->query, len, 0, (struct sockaddr *)&s_upstream[0], sizeof(s_upstream[0]));
}

static void handle_upstream(uint8_t *pkt, int len, struct sockaddr_in *from)
{
    if (len < 12) return;
    if (from->sin_addr.s_addr != s_upstream[0].sin_addr.s_addr &&
        from->sin_addr.s_addr != s_upstream[1].sin_addr.s_addr) return;
    uint16_t id = rd16(pkt);
    for (int i = 0; i < MAX_PENDING; i++) {
        pending_t *p = &s_pending[i];
        if (!p->used || p->up_id != id) continue;
        char name[STATS_NAME_MAX * 4];
        if (parse_qname(pkt, len, 12, name, sizeof(name)) > 0) cache_put(name, p->qtype, pkt, len);
        wr16(pkt, p->client_id);
        sendto(s_srv, pkt, len, 0, (struct sockaddr *)&p->client, sizeof(p->client));
        uint32_t ms = (uint32_t)((esp_timer_get_time() - p->t0_us) / 1000);
        stats_record(p->name, p->client.sin_addr.s_addr, p->qtype, p->allowed ? Q_ALLOWED : Q_FORWARDED, ms);
        p->used = false;
        return;
    }
}

static void check_timeouts(void)
{
    int64_t now = esp_timer_get_time();
    for (int i = 0; i < MAX_PENDING; i++) {
        pending_t *p = &s_pending[i];
        if (!p->used) continue;
        if (now - p->t0_us > GIVEUP_MS * 1000LL) {
            wr16(p->query, p->client_id);
            int qend = skip_name(p->query, p->qlen, 12);
            if (qend > 0) send_reply(p->query, qend + 4, &p->client, p->qtype, 2, false);
            stats_record(p->name, p->client.sin_addr.s_addr, p->qtype, Q_FAILED, GIVEUP_MS);
            p->used = false;
        } else if (p->tries == 1 && now - p->tsend_us > RETRY_MS * 1000LL) {
            p->tries = 2;
            p->tsend_us = now;
            sendto(s_up, p->query, p->qlen, 0, (struct sockaddr *)&s_upstream[1], sizeof(s_upstream[1]));
        }
    }
}

static int udp_socket(uint16_t port)
{
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s < 0) return -1;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_ANY) };
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) < 0) { close(s); return -1; }
    return s;
}

static void dns_task(void *arg)
{
    static uint8_t buf[PKT_MAX];
    int64_t last_check = 0;
    for (;;) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(s_srv, &rf);
        FD_SET(s_up, &rf);
        struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
        int r = select((s_srv > s_up ? s_srv : s_up) + 1, &rf, NULL, NULL, &tv);
        if (r > 0) {
            struct sockaddr_in from;
            socklen_t fl = sizeof(from);
            if (FD_ISSET(s_srv, &rf)) {
                int n = recvfrom(s_srv, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
                if (n > 0) handle_client(buf, n, &from);
            }
            fl = sizeof(from);
            if (FD_ISSET(s_up, &rf)) {
                int n = recvfrom(s_up, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
                if (n > 0) handle_upstream(buf, n, &from);
            }
        }
        int64_t now = esp_timer_get_time();
        if (now - last_check > 200000) { check_timeouts(); last_check = now; }
    }
}

esp_err_t dns_server_start(void)
{
    nvs_handle_t h;
    if (nvs_open("adblock", NVS_READONLY, &h) == ESP_OK) {
        uint8_t v = 1;
        if (nvs_get_u8(h, "enabled", &v) == ESP_OK) s_enabled = v;
        nvs_close(h);
    }
    s_cache_lock = xSemaphoreCreateMutex();
    const char *ups[2] = { CONFIG_ADBLOCK_UPSTREAM_DNS1, CONFIG_ADBLOCK_UPSTREAM_DNS2 };
    for (int i = 0; i < 2; i++) {
        s_upstream[i].sin_family = AF_INET;
        s_upstream[i].sin_port = htons(DNS_PORT);
        if (!inet_aton(ups[i], &s_upstream[i].sin_addr)) inet_aton(i ? "9.9.9.9" : "1.1.1.1", &s_upstream[i].sin_addr);
    }
    s_srv = udp_socket(DNS_PORT);
    s_up = udp_socket(0);
    if (s_srv < 0 || s_up < 0) { ESP_LOGE(TAG, "Falha ao abrir sockets UDP"); return ESP_FAIL; }
    BaseType_t ok = xTaskCreatePinnedToCore(dns_task, "dns", 8192, NULL, configMAX_PRIORITIES - 5, NULL, 1);
    ESP_LOGI(TAG, "DNS ativo na porta 53 (upstream %s / %s)", ups[0], ups[1]);
    return ok == pdPASS ? ESP_OK : ESP_ERR_NO_MEM;
}
