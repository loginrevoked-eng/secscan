#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <io.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "log.h"

#define LOG_MAX_SINKS 16

static log_sink_t *g_sinks[LOG_MAX_SINKS];
static size_t g_sink_count = 0;

typedef struct file_sink_ud_t
{
    char *path;
    FILE *fp;
    CRITICAL_SECTION cs;
} file_sink_ud_t;

typedef struct console_sink_ud_t
{
    CRITICAL_SECTION cs;
    bool stdout_color;
    bool stderr_color;
} console_sink_ud_t;

static const char *LevelToStr(log_level_t level)
{
    switch (level)
    {
        case LOG_LEVEL_TRACE:
            return "TRACE";

        case LOG_LEVEL_DEBUG:
            return "DEBUG";

        case LOG_LEVEL_INFO:
            return "INFO";

        case LOG_LEVEL_WARN:
            return "WARN";

        case LOG_LEVEL_ERROR:
            return "ERROR";

        case LOG_LEVEL_RAW:
            return "RAW";

        default:
            return "UNKNOWN";
    }
}

static const char *LevelToColor(log_level_t level)
{
    switch (level)
    {
        case LOG_LEVEL_TRACE:
            return "\x1b[90m";   /* Bright Black / Gray */

        case LOG_LEVEL_DEBUG:
            return "\x1b[36m";   /* Cyan */

        case LOG_LEVEL_INFO:
            return "\x1b[32m";   /* Green */

        case LOG_LEVEL_WARN:
            return "\x1b[33m";   /* Yellow */

        case LOG_LEVEL_ERROR:
            return "\x1b[1;31m"; /* Bold Red */

        default:
            return "\x1b[0m";
    }
}

static bool EnableConsoleVT(DWORD std_handle_id, FILE *fp)
{
    if (!_isatty(_fileno(fp)))
    {
        return false;
    }

    HANDLE h = GetStdHandle(std_handle_id);
    if (h == INVALID_HANDLE_VALUE || h == NULL)
    {
        return false;
    }

    DWORD mode = 0;
    if (!GetConsoleMode(h, &mode))
    {
        return false;
    }

    if (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING)
    {
        return true;
    }

    return SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0;
}

static bool GetProgName(char *out, size_t out_sz)
{
    char mod_path[MAX_PATH];
    DWORD len = GetModuleFileNameA(NULL, mod_path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH)
    {
        return false;
    }

    char *slash = strrchr(mod_path, '\\');
    char *fslash = strrchr(mod_path, '/');
    char *base = mod_path;
    if (slash && (!fslash || slash > fslash))
    {
        base = slash + 1;
    }
    else if (fslash)
    {
        base = fslash + 1;
    }

    char *dot = strrchr(base, '.');
    if (dot && _stricmp(dot, ".exe") == 0)
    {
        *dot = '\0';
    }

    if (base[0] == '\0')
    {
        return false;
    }

    int written = snprintf(out, out_sz, "%s", base);
    return written > 0 && (size_t)written < out_sz;
}

static bool GetFileTimestamp(char *out, size_t out_sz)
{
    time_t now = time(NULL);
    if (now == (time_t)-1)
    {
        return false;
    }

    struct tm tm_info;
    if (localtime_s(&tm_info, &now) != 0)
    {
        return false;
    }

    return strftime(out, out_sz, "%Y%m%d_%H%M%S", &tm_info) > 0;
}

static char *ExpandFilePathTemplates(const char *tmpl)
{
    if (!tmpl || tmpl[0] == '\0')
    {
        return NULL;
    }

    char prog[MAX_PATH];
    char ts[32];
    bool has_prog = false;
    bool has_ts = false;
    size_t prog_len = 0;
    size_t ts_len = 0;
    size_t total_len = 0;

    const char *p = tmpl;
    while (*p)
    {
        if (strncmp(p, "{prog}", 6) == 0)
        {
            if (!has_prog)
            {
                if (!GetProgName(prog, sizeof(prog)))
                {
                    return NULL;
                }
                prog_len = strlen(prog);
                has_prog = true;
            }
            total_len += prog_len;
            p += 6;
        }
        else if (strncmp(p, "{ts}", 4) == 0)
        {
            if (!has_ts)
            {
                if (!GetFileTimestamp(ts, sizeof(ts)))
                {
                    return NULL;
                }
                ts_len = strlen(ts);
                has_ts = true;
            }
            total_len += ts_len;
            p += 4;
        }
        else
        {
            total_len++;
            p++;
        }
    }

    char *res = (char *)malloc(total_len + 1);
    if (!res)
    {
        return NULL;
    }

    char *dst = res;
    p = tmpl;
    while (*p)
    {
        if (strncmp(p, "{prog}", 6) == 0)
        {
            memcpy(dst, prog, prog_len);
            dst += prog_len;
            p += 6;
        }
        else if (strncmp(p, "{ts}", 4) == 0)
        {
            memcpy(dst, ts, ts_len);
            dst += ts_len;
            p += 4;
        }
        else
        {
            *dst++ = *p++;
        }
    }
    *dst = '\0';

    return res;
}

static bool ConsoleSinkInit(log_sink_t *sink)
{
    console_sink_ud_t *ctx = (console_sink_ud_t *)calloc(1, sizeof(console_sink_ud_t));
    if (!ctx)
    {
        return false;
    }
    InitializeCriticalSection(&ctx->cs);
    ctx->stdout_color = EnableConsoleVT(STD_OUTPUT_HANDLE, stdout);
    ctx->stderr_color = EnableConsoleVT(STD_ERROR_HANDLE, stderr);
    sink->ud = ctx;
    return true;
}

static void ConsoleSinkLock(log_sink_t *sink, bool lock)
{
    console_sink_ud_t *ctx = (console_sink_ud_t *)sink->ud;
    if (!ctx)
    {
        return;
    }
    if (lock)
    {
        EnterCriticalSection(&ctx->cs);
    }
    else
    {
        LeaveCriticalSection(&ctx->cs);
    }
}

static void ConsoleSinkLog(log_sink_t *sink, log_level_t level, const log_event_t *event)
{
    console_sink_ud_t *ctx = (console_sink_ud_t *)sink->ud;
    bool is_err = (level == LOG_LEVEL_WARN || level == LOG_LEVEL_ERROR);
    FILE *out = is_err ? stderr : stdout;
    if (!out)
    {
        return;
    }

    if (level == LOG_LEVEL_RAW)
    {
        fprintf(out, "%s", event->message);
    }
    else
    {
        bool use_color = ctx ? (is_err ? ctx->stderr_color : ctx->stdout_color) : false;
        if (use_color)
        {
            fprintf(out, "[%s] %s[%s]\x1b[0m %s:%d: %s\n",
                    event->timestamp, LevelToColor(level), event->level_str,
                    event->file, event->line, event->message);
        }
        else
        {
            fprintf(out, "[%s] [%s] %s:%d: %s\n",
                    event->timestamp, event->level_str, event->file, event->line, event->message);
        }
    }
}

static void ConsoleSinkFlush(log_sink_t *sink)
{
    (void)sink;
    fflush(stdout);
    fflush(stderr);
}

static void ConsoleSinkClose(log_sink_t *sink)
{
    if (!sink)
    {
        return;
    }
    console_sink_ud_t *ctx = (console_sink_ud_t *)sink->ud;
    if (ctx)
    {
        DeleteCriticalSection(&ctx->cs);
        free(ctx);
        sink->ud = NULL;
    }
    free(sink);
}

log_sink_t *log_console_sink(log_level_t level)
{
    log_sink_t *sink = (log_sink_t *)calloc(1, sizeof(log_sink_t));
    if (!sink)
    {
        return NULL;
    }
    sink->level = level;
    sink->on_init = ConsoleSinkInit;
    sink->on_log = ConsoleSinkLog;
    sink->on_flush = ConsoleSinkFlush;
    sink->on_close = ConsoleSinkClose;
    sink->lock = ConsoleSinkLock;
    return sink;
}

static bool FileSinkInit(log_sink_t *sink)
{
    file_sink_ud_t *ctx = (file_sink_ud_t *)sink->ud;
    if (!ctx || !ctx->path || ctx->path[0] == '\0')
    {
        return false;
    }

    ctx->fp = fopen(ctx->path, "a");
    if (!ctx->fp)
    {
        return false;
    }

    InitializeCriticalSection(&ctx->cs);
    return true;
}

static void FileSinkLock(log_sink_t *sink, bool lock)
{
    file_sink_ud_t *ctx = (file_sink_ud_t *)sink->ud;
    if (!ctx)
    {
        return;
    }
    if (lock)
    {
        EnterCriticalSection(&ctx->cs);
    }
    else
    {
        LeaveCriticalSection(&ctx->cs);
    }
}

static void FileSinkLog(log_sink_t *sink, log_level_t level, const log_event_t *event)
{
    file_sink_ud_t *ctx = (file_sink_ud_t *)sink->ud;
    if (!ctx || !ctx->fp)
    {
        return;
    }

    if (level == LOG_LEVEL_RAW)
    {
        fprintf(ctx->fp, "%s", event->message);
    }
    else
    {
        fprintf(ctx->fp, "[%s] [%s] %s:%d: %s\n",
                event->timestamp, event->level_str, event->file, event->line, event->message);
    }
}

static void FileSinkFlush(log_sink_t *sink)
{
    file_sink_ud_t *ctx = (file_sink_ud_t *)sink->ud;
    if (ctx && ctx->fp)
    {
        fflush(ctx->fp);
    }
}

static void FileSinkClose(log_sink_t *sink)
{
    if (!sink)
    {
        return;
    }
    file_sink_ud_t *ctx = (file_sink_ud_t *)sink->ud;
    if (ctx)
    {
        if (ctx->fp)
        {
            fflush(ctx->fp);
            fclose(ctx->fp);
            DeleteCriticalSection(&ctx->cs);
        }
        free(ctx->path);
        free(ctx);
        sink->ud = NULL;
    }
    free(sink);
}

log_sink_t *log_file_sink(const char *file_path, log_level_t level)
{
    log_sink_t *sink = (log_sink_t *)calloc(1, sizeof(log_sink_t));
    if (!sink)
    {
        return NULL;
    }

    sink->level = level;
    sink->on_init = FileSinkInit;
    sink->on_log = FileSinkLog;
    sink->on_flush = FileSinkFlush;
    sink->on_close = FileSinkClose;
    sink->lock = FileSinkLock;

    if (file_path && file_path[0] != '\0')
    {
        file_sink_ud_t *ctx = (file_sink_ud_t *)calloc(1, sizeof(file_sink_ud_t));
        if (ctx)
        {
            ctx->path = ExpandFilePathTemplates(file_path);
            if (ctx->path)
            {
                sink->ud = ctx;
            }
            else
            {
                free(ctx);
            }
        }
    }

    return sink;
}

void log_init(void)
{
    log_close();
}

bool log_add_sink(log_sink_t *sink)
{
    if (!sink)
    {
        return false;
    }

    if (!sink->on_log || g_sink_count >= LOG_MAX_SINKS)
    {
        if (sink->on_close)
        {
            sink->on_close(sink);
        }
        return false;
    }

    if (sink->on_init && !sink->on_init(sink))
    {
        if (sink->on_close)
        {
            sink->on_close(sink);
        }
        return false;
    }

    g_sinks[g_sink_count++] = sink;
    return true;
}

bool log_remove_sink(log_sink_t *sink)
{
    if (!sink)
    {
        return false;
    }

    for (size_t i = 0; i < g_sink_count; i++)
    {
        if (g_sinks[i] == sink)
        {
            if (sink->lock)
            {
                sink->lock(sink, true);
            }
            if (sink->on_flush)
            {
                sink->on_flush(sink);
            }
            if (sink->lock)
            {
                sink->lock(sink, false);
            }
            if (sink->on_close)
            {
                sink->on_close(sink);
            }

            for (size_t j = i; j + 1 < g_sink_count; j++)
            {
                g_sinks[j] = g_sinks[j + 1];
            }
            g_sink_count--;
            g_sinks[g_sink_count] = NULL;
            return true;
        }
    }

    return false;
}

void log_flush(void)
{
    for (size_t i = 0; i < g_sink_count; i++)
    {
        log_sink_t *s = g_sinks[i];
        if (s->lock)
        {
            s->lock(s, true);
        }
        if (s->on_flush)
        {
            s->on_flush(s);
        }
        if (s->lock)
        {
            s->lock(s, false);
        }
    }
}

void log_msg(log_level_t level, const char *file, int line, const char *fmt, ...)
{
    if (g_sink_count == 0)
    {
        return;
    }

    time_t now = time(NULL);
    struct tm tm_info;
#ifdef _WIN32
    localtime_s(&tm_info, &now);
#else
    localtime_r(&now, &tm_info);
#endif

    char time_buf[32];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", &tm_info);

    const char *lvl_str = LevelToStr(level);

    va_list args;
    va_start(args, fmt);
    int needed = vsnprintf(NULL, 0, fmt, args);
    va_end(args);

    if (needed < 0)
    {
        return;
    }

    char stack_buf[512];
    char *msg_buf = stack_buf;
    if ((size_t)needed + 1 > sizeof(stack_buf))
    {
        msg_buf = (char *)malloc((size_t)needed + 1);
        if (!msg_buf)
        {
            return;
        }
    }

    va_start(args, fmt);
    vsnprintf(msg_buf, (size_t)needed + 1, fmt, args);
    va_end(args);

    for (size_t i = 0; i < g_sink_count; i++)
    {
        log_sink_t *s = g_sinks[i];
        if (level == LOG_LEVEL_RAW || level >= s->level)
        {
            log_event_t ev;
            ev.level_str = lvl_str;
            ev.timestamp = time_buf;
            ev.file = file;
            ev.line = line;
            ev.message = msg_buf;
            ev.ud = s->ud;

            if (s->lock)
            {
                s->lock(s, true);
            }
            s->on_log(s, level, &ev);
            if (s->on_flush && level >= LOG_LEVEL_WARN)
            {
                s->on_flush(s);
            }
            if (s->lock)
            {
                s->lock(s, false);
            }
        }
    }

    if (msg_buf != stack_buf)
    {
        free(msg_buf);
    }
}

void log_close(void)
{
    for (size_t i = 0; i < g_sink_count; i++)
    {
        log_sink_t *s = g_sinks[i];
        if (s->lock)
        {
            s->lock(s, true);
        }
        if (s->on_flush)
        {
            s->on_flush(s);
        }
        if (s->lock)
        {
            s->lock(s, false);
        }
        if (s->on_close)
        {
            s->on_close(s);
        }
    }
    memset(g_sinks, 0, sizeof(g_sinks));
    g_sink_count = 0;
}
