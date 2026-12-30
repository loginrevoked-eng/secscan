#ifndef LOG_H
#define LOG_H

#include <stdbool.h>
#include <stddef.h>

typedef enum log_level_t
{
    LOG_LEVEL_TRACE = 0,
    LOG_LEVEL_DEBUG,
    LOG_LEVEL_INFO,
    LOG_LEVEL_WARN,
    LOG_LEVEL_ERROR,
    LOG_LEVEL_RAW
} log_level_t;

typedef struct log_event_t
{
    const char *level_str;
    const char *timestamp;
    const char *file;
    int line;
    const char *message;
    void *ud;
} log_event_t;

typedef struct log_sink_t log_sink_t;

typedef bool (*log_sink_init_fn)(log_sink_t *sink);
typedef void (*log_sink_log_fn)(log_sink_t *sink, log_level_t level, const log_event_t *event);
typedef void (*log_sink_flush_fn)(log_sink_t *sink);
typedef void (*log_sink_close_fn)(log_sink_t *sink);
typedef void (*log_sink_lock_fn)(log_sink_t *sink, bool lock);

struct log_sink_t
{
    void *ud;
    log_level_t level;
    log_sink_init_fn on_init;
    log_sink_log_fn on_log;
    log_sink_flush_fn on_flush;
    log_sink_close_fn on_close;
    log_sink_lock_fn lock;
};

void log_init(void);
bool log_add_sink(log_sink_t *sink);
bool log_remove_sink(log_sink_t *sink);
void log_flush(void);
void log_msg(log_level_t level, const char *file, int line, const char *fmt, ...);
void log_close(void);

log_sink_t *log_console_sink(log_level_t level);
log_sink_t *log_file_sink(const char *file_path, log_level_t level);

#define LOG_TRACE(...) log_msg(LOG_LEVEL_TRACE, __FILE__, __LINE__, __VA_ARGS__)
#define LOG_DEBUG(...) log_msg(LOG_LEVEL_DEBUG, __FILE__, __LINE__, __VA_ARGS__)
#define LOG_INFO(...)  log_msg(LOG_LEVEL_INFO,  __FILE__, __LINE__, __VA_ARGS__)
#define LOG_WARN(...)  log_msg(LOG_LEVEL_WARN,  __FILE__, __LINE__, __VA_ARGS__)
#define LOG_ERROR(...) log_msg(LOG_LEVEL_ERROR, __FILE__, __LINE__, __VA_ARGS__)
#define LOG_RAW(...)   log_msg(LOG_LEVEL_RAW,   __FILE__, __LINE__, __VA_ARGS__)

#endif
