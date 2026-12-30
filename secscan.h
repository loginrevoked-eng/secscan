#ifndef SECSCAN_H
#define SECSCAN_H

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#include <inttypes.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <windows.h>

typedef struct secscan_signature_s secscan_signature_t;

typedef struct 
{
	const secscan_signature_t *sig;
	const char *label;
	const char *path;
	const char *match;
	size_t len;
	size_t off;
}
secscan_match_t;

#define MATCH_MAX_PREVIEW 3800

#define MATCH_FMT \
	"[%s]\n" \
	"File: %s%s\n" \
	"%s%.*s%s"

#define MATCH_ARG(m) \
	((m)->label ? (m)->label : "unknown"), \
	((m)->path ? (m)->path : "(null)"), \
	((m)->len > 0 ? "" : " (file match)"), \
	((m)->len > 0 && (m)->match ? "Match:\n" : ""), \
	(int)((m)->len > MATCH_MAX_PREVIEW ? MATCH_MAX_PREVIEW : (m)->len), \
	((m)->match ? (m)->match : ""), \
	((m)->len > MATCH_MAX_PREVIEW ? "\n...(truncated)" : "")

typedef bool (*secscan_signature_match_cb_t)(const secscan_match_t *match, void *ud);

typedef struct secscan_signature_s
{
	char *label;
	char *file_pat;
	char *content_pat;
	char *abspath;
	pcre2_code *file_re;
	pcre2_code *content_re;
	secscan_signature_match_cb_t cb;
	void *ud;
}
secscan_signature_t;

typedef struct 
{
	secscan_signature_t *items;
	size_t len;
	size_t cap;
	SRWLOCK lock;
}
secscan_signature_list_t;

typedef struct 
{
	char **items;
	size_t len;
	size_t cap;
	SRWLOCK lock;
}
strlist_t;

typedef struct 
{
	HANDLE *items;
	size_t len;
	size_t cap;
	SRWLOCK lock;
}
handle_list_t;

enum
{
	SECSCAN_OPT_START_DIR     = 1 << 0,
	SECSCAN_OPT_THREAD_COUNT  = 1 << 1,
	SECSCAN_OPT_MAX_FILE_SIZE = 1 << 2
};

typedef struct 
{
	uint32_t set_mask;
	char *start_dir;
	size_t thread_count;
	size_t max_file_size;
	SRWLOCK lock;
}
secscan_opt_t;

typedef struct
{
	atomic_uint_fast64_t dirs_scanned;
	atomic_uint_fast64_t files_seen;
	atomic_uint_fast64_t files_queued;
	atomic_uint_fast64_t files_scanned;
	atomic_uint_fast64_t files_skipped;
	atomic_uint_fast64_t files_failed;
	atomic_uint_fast64_t bytes_scanned;
	atomic_uint_fast64_t matches_found;
	atomic_uint_fast64_t start_ms;
	atomic_uint_fast64_t end_ms;
}
secscan_stats_t;

#define STATS_FMT \
	"____stats__\n" \
	"dirs_scanned: %" PRIu64 "\n" \
	"files_seen: %" PRIu64 "\n" \
	"files_queued: %" PRIu64 "\n" \
	"files_scanned: %" PRIu64 "\n" \
	"files_skipped: %" PRIu64 "\n" \
	"files_failed: %" PRIu64 "\n" \
	"bytes_scanned: %" PRIu64 "\n" \
	"matches_found: %" PRIu64 "\n" \
	"elapsed_ms: %" PRIu64

#define STATS_ARG(st) \
	(uint64_t)atomic_load(&(st)->dirs_scanned), \
	(uint64_t)atomic_load(&(st)->files_seen), \
	(uint64_t)atomic_load(&(st)->files_queued), \
	(uint64_t)atomic_load(&(st)->files_scanned), \
	(uint64_t)atomic_load(&(st)->files_skipped), \
	(uint64_t)atomic_load(&(st)->files_failed), \
	(uint64_t)atomic_load(&(st)->bytes_scanned), \
	(uint64_t)atomic_load(&(st)->matches_found), \
	(uint64_t)((atomic_load(&(st)->end_ms) >= atomic_load(&(st)->start_ms)) \
		? (atomic_load(&(st)->end_ms) - atomic_load(&(st)->start_ms)) : 0)

typedef struct 
{
	secscan_signature_list_t signatures;
	strlist_t filequeue;
	CONDITION_VARIABLE queue_cv;
	bool enum_done;
	bool started;
	HANDLE enumerator;
	HANDLE stop;
	secscan_opt_t options;
	handle_list_t workers;
	secscan_stats_t stats;
	pcre2_code *ignore_re;
	SRWLOCK lock;
}
secscan_t;

void secscan_set_start_dir(secscan_t *scanner, const char *start_dir);
void secscan_set_thread_count(secscan_t *scanner, size_t thread_count);
void secscan_set_max_file_size(secscan_t *scanner, size_t max_file_size);

bool secscan_add(secscan_t *scanner, const char *label, const char *file_pat, const char *content_pat, const char *abspath, secscan_signature_match_cb_t cb, void *ud);
bool secscan_start(secscan_t *scanner, const char *startdir, HANDLE stop, const char *ignore_pat);
void secscan_wait(secscan_t *scanner);
void secscan_clear(secscan_t *scanner);
bool secscan_load_ini(const char *ini_path,
                      secscan_t *scanner,
                      secscan_signature_match_cb_t cb,
                      void *ud,
                      char *out,
                      size_t cap);
#endif /* SECSCAN_H */
