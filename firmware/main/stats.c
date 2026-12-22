#include "stats.h"
#include <stdbool.h>
#include <string.h>
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

static stats_snapshot_t s;
static SemaphoreHandle_t s_lock;

uint32_t uptime_s(void) { return (uint32_t)(esp_timer_get_time() / 1000000); }

void adb_stats_init(void) { s_lock = xSemaphoreCreateMutex(); }

/* Algoritmo "space-saving": mantém os N mais frequentes com memória fixa. */
static void top_add(top_entry_t *t, const char *name)
{
    int min_i = 0;
    for (int i = 0; i < STATS_TOP_N; i++) {
        if (t[i].hits && strcmp(t[i].name, name) == 0) { t[i].hits++; return; }
        if (t[i].hits < t[min_i].hits) min_i = i;
    }
    uint32_t base = t[min_i].hits;
    strlcpy(t[min_i].name, name, STATS_NAME_MAX);
    t[min_i].hits = base + 1;
}

static void client_add(uint32_t ip, bool blocked)
{
    int idx = -1, free_i = -1, oldest = -1;
    for (int i = 0; i < STATS_CLIENTS_N; i++) {
        if (s.clients[i].total) {
            if (s.clients[i].ip == ip) { idx = i; break; }
            if (oldest < 0 || s.clients[i].last < s.clients[oldest].last) oldest = i;
        } else if (free_i < 0) {
            free_i = i;
        }
    }
    if (idx < 0) {
        idx = free_i >= 0 ? free_i : oldest;
        memset(&s.clients[idx], 0, sizeof(s.clients[idx]));
    }
    client_entry_t *c = &s.clients[idx];
    c->ip = ip;
    c->total++;
    if (blocked) c->blocked++;
    c->last = uptime_s();
}

void stats_record(const char *name, uint32_t ip, uint16_t qtype, query_status_t st, uint32_t ms)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s.total++;
    switch (st) {
    case Q_BLOCKED: s.blocked++; top_add(s.top_blocked, name); break;
    case Q_ALLOWED: s.allowed++; break;
    case Q_CACHED: s.cached++; break;
    case Q_FAILED: s.failed++; break;
    default: s.forwarded++; break;
    }
    if (st != Q_BLOCKED) top_add(s.top_queried, name);
    if (st == Q_FORWARDED || st == Q_ALLOWED) { s.latency_sum_ms += ms; s.latency_n++; }
    client_add(ip, st == Q_BLOCKED);

    query_log_t *l = &s.log[s.log_head];
    strlcpy(l->name, name, STATS_NAME_MAX);
    l->ip = ip; l->ts = uptime_s(); l->qtype = qtype; l->ms = ms > 65535 ? 65535 : ms; l->status = st;
    s.log_head = (s.log_head + 1) % STATS_LOG_N;
    if (s.log_n < STATS_LOG_N) s.log_n++;
    xSemaphoreGive(s_lock);
}

void stats_snapshot(stats_snapshot_t *out)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    memcpy(out, &s, sizeof(s));
    xSemaphoreGive(s_lock);
}

void stats_reset(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    memset(&s, 0, sizeof(s));
    xSemaphoreGive(s_lock);
}
