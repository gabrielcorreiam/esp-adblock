#pragma once
#include <stdint.h>
#include <stddef.h>

typedef enum { Q_FORWARDED = 0, Q_BLOCKED, Q_ALLOWED, Q_CACHED, Q_FAILED } query_status_t;

#define STATS_NAME_MAX 64
#define STATS_LOG_N 80
#define STATS_TOP_N 40
#define STATS_CLIENTS_N 32

typedef struct {
    char name[STATS_NAME_MAX];
    uint32_t ip;          /* network order */
    uint32_t ts;          /* segundos desde o boot */
    uint16_t qtype;
    uint16_t ms;
    uint8_t status;
} query_log_t;

typedef struct { char name[STATS_NAME_MAX]; uint32_t hits; } top_entry_t;
typedef struct { uint32_t ip; uint32_t total, blocked, last; } client_entry_t;

typedef struct {
    uint32_t total, blocked, forwarded, allowed, cached, failed;
    uint64_t latency_sum_ms;
    uint32_t latency_n;
    query_log_t log[STATS_LOG_N];
    uint32_t log_head, log_n;
    top_entry_t top_blocked[STATS_TOP_N];
    top_entry_t top_queried[STATS_TOP_N];
    client_entry_t clients[STATS_CLIENTS_N];
} stats_snapshot_t;

void adb_stats_init(void);
void stats_record(const char *name, uint32_t ip, uint16_t qtype, query_status_t st, uint32_t ms);
void stats_snapshot(stats_snapshot_t *out);
void stats_reset(void);
uint32_t uptime_s(void);
