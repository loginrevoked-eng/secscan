#ifndef INTERNAL_H
#define INTERNAL_H

#include "secscan.h"
#include "list.h"

HANDLE start_enum_thread(secscan_t *s);
HANDLE start_worker_thread(secscan_t *s);

pcre2_code *pat_compile(const char *pat, uint32_t flags);
bool pat_compile_sig(secscan_signature_t *sig);
bool pat_match(pcre2_code *re, const char *str, size_t len, pcre2_match_data *md);

void scan_abspath_signatures(secscan_t *s);

bool secscan_queue_push(secscan_t *s, char *path);
char *secscan_queue_pop(secscan_t *s);
void secscan_queue_finish(secscan_t *s);

#endif /* INTERNAL_H */
