#include "bot.h"
#include "log.h"
#include <cjson/cJSON.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct
{
    char *data;
    size_t size;
}
mem_buf_t;

static size_t write_cb(void *contents, size_t size, size_t nmemb, void *userp)
{
    size_t total = size * nmemb;
    mem_buf_t *buf = (mem_buf_t *)userp;

    char *ptr = realloc(buf->data, buf->size + total + 1);
    if (!ptr) {
        LOG_DEBUG("write_cb: failed to reallocate %zu bytes", buf->size + total + 1);
        return 0;
    }

    buf->data = ptr;
    memcpy(buf->data + buf->size, contents, total);
    buf->size += total;
    buf->data[buf->size] = '\0';

    LOG_TRACE("write_cb: received %zu bytes (total %zu)", total, buf->size);
    return total;
}

static int progress_cb(void *clientp, curl_off_t dltotal, curl_off_t dlnow,
                       curl_off_t ultotal, curl_off_t ulnow)
{
    (void)dltotal; (void)dlnow; (void)ultotal; (void)ulnow;
    bot_t *bot = (bot_t *)clientp;
    if (bot->stop && WaitForSingleObject(bot->stop, 0) == WAIT_OBJECT_0) {
        LOG_DEBUG("progress_cb: stop signal detected, aborting curl transfer");
        return 1; /* Abort transfer immediately when stop event is signaled */
    }
    return 0;
}

/* Note: Caller must hold bot->lock before calling post_json */
static cJSON *post_json(bot_t *bot, const char *method, cJSON *payload, long timeout_sec, bool abort_on_stop)
{
    if (!bot || !bot->curl || !payload) {
        LOG_DEBUG("post_json: invalid arguments for method=%s", method ? method : "(null)");
        return NULL;
    }

    char *json_str = cJSON_PrintUnformatted(payload);
    if (!json_str) {
        LOG_DEBUG("post_json: failed to serialize JSON payload for %s", method);
        return NULL;
    }

    char url[512];
    const char *base = bot->baseurl ? bot->baseurl : "https://api.telegram.org";
    snprintf(url, sizeof(url), "%s/bot%s/%s", base, bot->token, method);

    LOG_DEBUG("post_json: POST %s/%s (timeout=%lds)", base, method, timeout_sec);
    LOG_TRACE("post_json: request body=%s", json_str);

    mem_buf_t resp = {0};
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/json");

    curl_easy_reset(bot->curl);
    curl_easy_setopt(bot->curl, CURLOPT_URL, url);
    curl_easy_setopt(bot->curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(bot->curl, CURLOPT_POSTFIELDS, json_str);
    curl_easy_setopt(bot->curl, CURLOPT_SSL_OPTIONS, CURLSSLOPT_NATIVE_CA);
    curl_easy_setopt(bot->curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(bot->curl, CURLOPT_WRITEDATA, &resp);
    curl_easy_setopt(bot->curl, CURLOPT_TIMEOUT, timeout_sec);

    if (abort_on_stop && bot->stop) {
        curl_easy_setopt(bot->curl, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(bot->curl, CURLOPT_XFERINFOFUNCTION, progress_cb);
        curl_easy_setopt(bot->curl, CURLOPT_XFERINFODATA, bot);
    }

    CURLcode res = curl_easy_perform(bot->curl);

    long http_code = 0;
    curl_easy_getinfo(bot->curl, CURLINFO_RESPONSE_CODE, &http_code);

    curl_slist_free_all(headers);
    free(json_str);

    if (res != CURLE_OK || !resp.data) {
        LOG_DEBUG("post_json: %s curl error (%d): %s", method, (int)res, curl_easy_strerror(res));
        free(resp.data);
        return NULL;
    }

    LOG_DEBUG("post_json: %s completed with HTTP %ld (%zu bytes)", method, http_code, resp.size);
    LOG_TRACE("post_json: response body=%s", resp.data);

    cJSON *root = cJSON_Parse(resp.data);
    if (!root) {
        LOG_DEBUG("post_json: failed to parse JSON response for %s", method);
    }

    free(resp.data);
    return root;
}

/* Note: Caller must hold bot->lock before calling post_file */
static cJSON *post_file(bot_t *bot, long long chat_id, const char *filename,
                        const char *file, size_t len, long timeout_sec)
{
    if (!bot || !bot->curl || !file) {
        LOG_DEBUG("post_file: invalid arguments");
        return NULL;
    }

    char url[512];
    const char *base = bot->baseurl ? bot->baseurl : "https://api.telegram.org";
    snprintf(url, sizeof(url), "%s/bot%s/sendDocument", base, bot->token);

    char chat_str[32];
    snprintf(chat_str, sizeof(chat_str), "%lld", chat_id);
    const char *fname = (filename && filename[0]) ? filename : "file.txt";

    LOG_DEBUG("post_file: POST %s/sendDocument (filename=%s, len=%zu, timeout=%lds)",
              base, fname, len, timeout_sec);

    curl_easy_reset(bot->curl);

    curl_mime *mime = curl_mime_init(bot->curl);
    if (!mime) {
        LOG_DEBUG("post_file: curl_mime_init failed");
        return NULL;
    }

    curl_mimepart *part = curl_mime_addpart(mime);
    curl_mime_name(part, "chat_id");
    curl_mime_data(part, chat_str, CURL_ZERO_TERMINATED);

    part = curl_mime_addpart(mime);
    curl_mime_name(part, "document");
    curl_mime_filename(part, fname);
    curl_mime_data(part, file, len);

    mem_buf_t resp = {0};
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Expect:");

    curl_easy_setopt(bot->curl, CURLOPT_URL, url);
    curl_easy_setopt(bot->curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(bot->curl, CURLOPT_MIMEPOST, mime);
    curl_easy_setopt(bot->curl, CURLOPT_SSL_OPTIONS, CURLSSLOPT_NATIVE_CA);
    curl_easy_setopt(bot->curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(bot->curl, CURLOPT_WRITEDATA, &resp);
    curl_easy_setopt(bot->curl, CURLOPT_TIMEOUT, timeout_sec);

    CURLcode res = curl_easy_perform(bot->curl);

    long http_code = 0;
    curl_easy_getinfo(bot->curl, CURLINFO_RESPONSE_CODE, &http_code);

    curl_slist_free_all(headers);
    curl_mime_free(mime);

    if (res != CURLE_OK || !resp.data) {
        LOG_DEBUG("post_file: sendDocument curl error (%d): %s", (int)res, curl_easy_strerror(res));
        free(resp.data);
        return NULL;
    }

    LOG_DEBUG("post_file: sendDocument completed with HTTP %ld (%zu bytes)", http_code, resp.size);
    LOG_TRACE("post_file: response body=%s", resp.data);

    cJSON *root = cJSON_Parse(resp.data);
    if (!root) {
        LOG_DEBUG("post_file: failed to parse JSON response for sendDocument");
    }

    free(resp.data);
    return root;
}

bool bot_init(bot_t *bot, const char *token, const char *base_url, HANDLE stop_signal)
{
    LOG_TRACE("bot_init: initializing bot instance");

    if (!bot || !token || !token[0]) {
        LOG_DEBUG("bot_init: invalid bot pointer or empty token");
        return false;
    }

    memset(bot, 0, sizeof(*bot));
    snprintf(bot->token, sizeof(bot->token), "%s", token);

    const char *url = (base_url && base_url[0]) ? base_url : "https://api.telegram.org";
    bot->baseurl = _strdup(url);
    if (!bot->baseurl) {
        LOG_DEBUG("bot_init: failed to allocate baseurl");
        return false;
    }

    /* Strip trailing slash if present */
    size_t len = strlen(bot->baseurl);
    if (len > 0 && bot->baseurl[len - 1] == '/') {
        bot->baseurl[len - 1] = '\0';
    }

    bot->curl = curl_easy_init();
    if (!bot->curl) {
        LOG_DEBUG("bot_init: curl_easy_init failed");
        free(bot->baseurl);
        bot->baseurl = NULL;
        return false;
    }

    bot->offset = 0;
    bot->poll_timeout = 10;
    bot->stop = stop_signal;
    InitializeCriticalSection(&bot->lock);

    LOG_DEBUG("bot_init: ready (base_url=%s, poll_timeout=%ds)", bot->baseurl, bot->poll_timeout);
    return true;
}

bool bot_send(bot_t *bot, long long chat_id, const char *fmt, ...)
{
    if (!bot || !fmt) {
        LOG_DEBUG("bot_send: invalid bot or format string");
        return false;
    }

    char stack_buf[4096];
    va_list args;
    va_start(args, fmt);
    int needed = vsnprintf(stack_buf, sizeof(stack_buf), fmt, args);
    va_end(args);

    if (needed < 0) {
        LOG_DEBUG("bot_send: vsnprintf formatting error");
        return false;
    }

    const char *text = stack_buf;
    char *heap_buf = NULL;

    if ((size_t)needed >= sizeof(stack_buf)) {
        heap_buf = malloc((size_t)needed + 1);
        if (!heap_buf) {
            LOG_DEBUG("bot_send: failed to allocate %d bytes for formatted text", needed + 1);
            return false;
        }

        va_start(args, fmt);
        vsnprintf(heap_buf, (size_t)needed + 1, fmt, args);
        va_end(args);
        text = heap_buf;
    }

    LOG_DEBUG("bot_send: sending message to chat_id=%lld (len=%d)", chat_id, needed);
    LOG_TRACE("bot_send: text=\"%s\"", text);

    cJSON *payload = cJSON_CreateObject();
    if (!payload) {
        free(heap_buf);
        return false;
    }

    cJSON_AddNumberToObject(payload, "chat_id", (double)chat_id);
    cJSON_AddStringToObject(payload, "text", text);
    free(heap_buf);

    LOG_TRACE("bot_send: acquiring lock");
    EnterCriticalSection(&bot->lock);
    cJSON *root = post_json(bot, "sendMessage", payload, 15L, false);
    LeaveCriticalSection(&bot->lock);
    LOG_TRACE("bot_send: released lock");

    cJSON_Delete(payload);

    if (!root) {
        LOG_DEBUG("bot_send: no valid response from sendMessage");
        return false;
    }

    cJSON *ok = cJSON_GetObjectItemCaseSensitive(root, "ok");
    bool success = cJSON_IsTrue(ok);
    if (!success) {
        cJSON *desc = cJSON_GetObjectItemCaseSensitive(root, "description");
        LOG_DEBUG("bot_send: API rejected sendMessage: %s",
                  cJSON_IsString(desc) ? desc->valuestring : "unknown error");
    } else {
        LOG_DEBUG("bot_send: message delivered to chat_id=%lld", chat_id);
    }

    cJSON_Delete(root);
    return success;
}

bool bot_sendfile(bot_t *bot, long long chat_id, const char *filename, const char *file, size_t len)
{
    if (!bot || !file || len == 0) {
        LOG_DEBUG("bot_sendfile: invalid bot, file buffer, or empty length");
        return false;
    }

    LOG_DEBUG("bot_sendfile: sending file \"%s\" to chat_id=%lld (len=%zu)",
              filename ? filename : "file.txt", chat_id, len);

    LOG_TRACE("bot_sendfile: acquiring lock");
    EnterCriticalSection(&bot->lock);
    cJSON *root = post_file(bot, chat_id, filename, file, len, 30L);
    LeaveCriticalSection(&bot->lock);
    LOG_TRACE("bot_sendfile: released lock");

    if (!root) {
        LOG_DEBUG("bot_sendfile: no valid response from sendDocument");
        return false;
    }

    cJSON *ok = cJSON_GetObjectItemCaseSensitive(root, "ok");
    bool success = cJSON_IsTrue(ok);
    if (!success) {
        cJSON *desc = cJSON_GetObjectItemCaseSensitive(root, "description");
        LOG_DEBUG("bot_sendfile: API rejected sendDocument: %s",
                  cJSON_IsString(desc) ? desc->valuestring : "unknown error");
    } else {
        LOG_DEBUG("bot_sendfile: file delivered to chat_id=%lld", chat_id);
    }

    cJSON_Delete(root);
    return success;
}

bool bot_wait(bot_t *bot, long long target_user_id, bot_msg_t *out_msg)
{
    if (!bot || !out_msg) {
        LOG_DEBUG("bot_wait: invalid bot or out_msg");
        return false;
    }

    LOG_DEBUG("bot_wait: polling updates (target_user_id=%lld)", target_user_id);

    while (!bot->stop || WaitForSingleObject(bot->stop, 0) != WAIT_OBJECT_0) {
        cJSON *payload = cJSON_CreateObject();
        if (!payload) return false;

        LOG_TRACE("bot_wait: acquiring lock for getUpdates");
        EnterCriticalSection(&bot->lock);
        long long current_offset = bot->offset;
        int poll_sec = bot->poll_timeout > 0 ? bot->poll_timeout : 10;

        LOG_TRACE("bot_wait: polling with offset=%lld, timeout=%ds", current_offset, poll_sec);

        cJSON_AddNumberToObject(payload, "offset", (double)current_offset);
        cJSON_AddNumberToObject(payload, "timeout", poll_sec);

        cJSON *allowed = cJSON_CreateArray();
        cJSON_AddItemToArray(allowed, cJSON_CreateString("message"));
        cJSON_AddItemToObject(payload, "allowed_updates", allowed);

        cJSON *root = post_json(bot, "getUpdates", payload, (long)poll_sec + 5L, true);
        cJSON_Delete(payload);

        if (!root) {
            LeaveCriticalSection(&bot->lock);
            LOG_TRACE("bot_wait: empty/failed poll response, sleeping 500ms");
            Sleep(500);
            continue;
        }

        cJSON *ok = cJSON_GetObjectItemCaseSensitive(root, "ok");
        cJSON *result = cJSON_GetObjectItemCaseSensitive(root, "result");

        if (!cJSON_IsTrue(ok) || !cJSON_IsArray(result)) {
            cJSON *desc = cJSON_GetObjectItemCaseSensitive(root, "description");
            LOG_DEBUG("bot_wait: getUpdates returned error: %s",
                      cJSON_IsString(desc) ? desc->valuestring : "invalid response");
            cJSON_Delete(root);
            LeaveCriticalSection(&bot->lock);
            Sleep(500);
            continue;
        }

        int count = cJSON_GetArraySize(result);
        LOG_TRACE("bot_wait: received %d update(s)", count);

        bool found = false;
        cJSON *update = NULL;
        cJSON_ArrayForEach(update, result) {
            cJSON *upd_id = cJSON_GetObjectItemCaseSensitive(update, "update_id");
            if (cJSON_IsNumber(upd_id)) {
                long long id = (long long)upd_id->valuedouble;
                if (id >= bot->offset) {
                    bot->offset = id + 1;
                    LOG_TRACE("bot_wait: advanced offset to %lld", bot->offset);
                }
            }

            if (found) continue; /* Keep advancing offset for remaining updates */

            cJSON *msg = cJSON_GetObjectItemCaseSensitive(update, "message");
            if (!cJSON_IsObject(msg)) continue;

            cJSON *from = cJSON_GetObjectItemCaseSensitive(msg, "from");
            cJSON *chat = cJSON_GetObjectItemCaseSensitive(msg, "chat");
            cJSON *text = cJSON_GetObjectItemCaseSensitive(msg, "text");

            cJSON *from_id = cJSON_GetObjectItemCaseSensitive(from, "id");
            cJSON *chat_id = cJSON_GetObjectItemCaseSensitive(chat, "id");

            if (cJSON_IsNumber(from_id) && cJSON_IsNumber(chat_id) && cJSON_IsString(text)) {
                long long uid = (long long)from_id->valuedouble;
                long long cid = (long long)chat_id->valuedouble;
                LOG_TRACE("bot_wait: message from user_id=%lld in chat_id=%lld", uid, cid);

                if (target_user_id == 0 || uid == target_user_id) {
                    out_msg->user_id = uid;
                    out_msg->chat_id = cid;
                    snprintf(out_msg->text, sizeof(out_msg->text), "%s", text->valuestring);
                    found = true;
                    LOG_DEBUG("bot_wait: matched message from user_id=%lld (chat_id=%lld)", uid, cid);
                }
            }
        }

        cJSON_Delete(root);
        LeaveCriticalSection(&bot->lock);
        LOG_TRACE("bot_wait: released lock");

        if (found) return true;
    }

    LOG_DEBUG("bot_wait: exiting due to stop signal");
    return false;
}

void bot_destroy(bot_t *bot)
{
    if (!bot) return;

    LOG_TRACE("bot_destroy: cleaning up bot resources");
    EnterCriticalSection(&bot->lock);
    if (bot->curl) {
        curl_easy_cleanup(bot->curl);
        bot->curl = NULL;
    }
    free(bot->baseurl);
    bot->baseurl = NULL;
    LeaveCriticalSection(&bot->lock);

    DeleteCriticalSection(&bot->lock);
    LOG_DEBUG("bot_destroy: cleanup complete");
}
