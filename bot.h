#ifndef BOT_H
#define BOT_H

#include <stdbool.h>
#include <stddef.h>
#include <windows.h>
#include <curl/curl.h>

#if defined(__GNUC__) || defined(__clang__)
#define BOT_PRINTF_ATTR(fmt_idx, arg_idx) __attribute__((format(printf, fmt_idx, arg_idx)))
#else
#define BOT_PRINTF_ATTR(fmt_idx, arg_idx)
#endif

typedef struct
{
    char token[128];
    char *baseurl;
    CURL *curl;
    long long offset;
    int poll_timeout;
    HANDLE stop;
    CRITICAL_SECTION lock;
}
bot_t;

typedef struct
{
    long long user_id;
    long long chat_id;
    char text[4096];
}
bot_msg_t;

bool bot_init(bot_t *bot, const char *token, const char *base_url, HANDLE stop_signal);
bool bot_send(bot_t *bot, long long chat_id, const char *fmt, ...) BOT_PRINTF_ATTR(3, 4);
bool bot_sendfile(bot_t *bot, long long chat_id, const char *filename, const char *file, size_t len);
bool bot_wait(bot_t *bot, long long target_user_id, bot_msg_t *out_msg);
void bot_destroy(bot_t *bot);

#endif /* BOT_H */
