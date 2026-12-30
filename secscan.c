#include "internal.h"
#include "log.h"
#include <stdlib.h>

static void stats_reset(secscan_stats_t *st)
{
	atomic_store_explicit(&st->dirs_scanned, 0, memory_order_relaxed);
	atomic_store_explicit(&st->files_seen, 0, memory_order_relaxed);
	atomic_store_explicit(&st->files_queued, 0, memory_order_relaxed);
	atomic_store_explicit(&st->files_scanned, 0, memory_order_relaxed);
	atomic_store_explicit(&st->files_skipped, 0, memory_order_relaxed);
	atomic_store_explicit(&st->files_failed, 0, memory_order_relaxed);
	atomic_store_explicit(&st->bytes_scanned, 0, memory_order_relaxed);
	atomic_store_explicit(&st->matches_found, 0, memory_order_relaxed);
	atomic_store_explicit(&st->start_ms, (uint_fast64_t)GetTickCount64(), memory_order_relaxed);
	atomic_store_explicit(&st->end_ms, 0, memory_order_relaxed);
}

static bool is_stopped(secscan_t *s)
{
	return s->stop && WaitForSingleObject(s->stop, 0) == WAIT_OBJECT_0;
}

static bool compile_all_sigs(secscan_t *s)
{
	AcquireSRWLockExclusive(&s->signatures.lock);

	for (size_t i = 0; i < s->signatures.len; i++)
	{
		if (!pat_compile_sig(&s->signatures.items[i]))
		{
			ReleaseSRWLockExclusive(&s->signatures.lock);
			return false;
		}
	}

	ReleaseSRWLockExclusive(&s->signatures.lock);
	return true;
}

static size_t get_worker_count(secscan_t *s)
{
	AcquireSRWLockShared(&s->options.lock);
	size_t count = (s->options.set_mask & SECSCAN_OPT_THREAD_COUNT) && s->options.thread_count > 0
		? s->options.thread_count
		: 0;
	ReleaseSRWLockShared(&s->options.lock);

	if (count > 0)
		return count;

	SYSTEM_INFO si;
	GetSystemInfo(&si);
	return si.dwNumberOfProcessors > 0 ? (size_t)si.dwNumberOfProcessors : 4;
}

static bool spawn_workers(secscan_t *s, size_t count)
{
	for (size_t i = 0; i < count; i++)
	{
		HANDLE h = start_worker_thread(s);
		if (!h)
			return false;

		if (!handle_list_push(&s->workers, h))
		{
			CloseHandle(h);
			return false;
		}
	}

	LOG_DEBUG("spawned %zu worker threads", count);
	return true;
}

bool secscan_queue_push(secscan_t *s, char *path)
{
	if (!s || !path)
		return false;

	if (!strlist_push(&s->filequeue, path))
		return false;

	WakeConditionVariable(&s->queue_cv);
	return true;
}

char *secscan_queue_pop(secscan_t *s)
{
	if (!s)
		return NULL;

	AcquireSRWLockExclusive(&s->filequeue.lock);

	while (s->filequeue.len == 0 && !s->enum_done && !is_stopped(s))
		SleepConditionVariableSRW(&s->queue_cv, &s->filequeue.lock, INFINITE, 0);

	char *path = s->filequeue.len > 0 ? s->filequeue.items[--s->filequeue.len] : NULL;

	ReleaseSRWLockExclusive(&s->filequeue.lock);
	return path;
}

void secscan_queue_finish(secscan_t *s)
{
	if (!s)
		return;

	AcquireSRWLockExclusive(&s->filequeue.lock);
	s->enum_done = true;
	ReleaseSRWLockExclusive(&s->filequeue.lock);

	WakeAllConditionVariable(&s->queue_cv);
}

bool secscan_start(secscan_t *scanner, const char *startdir, HANDLE stop, const char *ignore_pat)
{
	if (!scanner)
		return false;

	if (startdir)
		secscan_set_start_dir(scanner, startdir);

	AcquireSRWLockExclusive(&scanner->lock);
	if (scanner->started)
	{
		ReleaseSRWLockExclusive(&scanner->lock);
		LOG_WARN("secscan_start called when already started");
		return false;
	}

	if (!scanner->options.start_dir)
	{
		ReleaseSRWLockExclusive(&scanner->lock);
		LOG_ERROR("secscan_start called with no start_dir");
		return false;
	}

	if (scanner->ignore_re)
	{
		pcre2_code_free(scanner->ignore_re);
		scanner->ignore_re = NULL;
	}

	if (ignore_pat && *ignore_pat)
	{
		scanner->ignore_re = pat_compile(ignore_pat, 0);
		if (!scanner->ignore_re)
		{
			ReleaseSRWLockExclusive(&scanner->lock);
			LOG_ERROR("failed to compile ignore pattern '%s'", ignore_pat);
			return false;
		}
	}

	scanner->started = true;
	scanner->stop = stop;
	scanner->enum_done = false;
	stats_reset(&scanner->stats);
	ReleaseSRWLockExclusive(&scanner->lock);

	if (!compile_all_sigs(scanner))
	{
		LOG_ERROR("failed to compile signatures");
		goto fail;
	}

	scan_abspath_signatures(scanner);

	size_t nworkers = get_worker_count(scanner);
	if (!spawn_workers(scanner, nworkers))
	{
		LOG_ERROR("failed to spawn workers");
		goto fail;
	}

	scanner->enumerator = start_enum_thread(scanner);
	if (!scanner->enumerator)
	{
		LOG_ERROR("failed to start enumerator");
		goto fail;
	}

	LOG_INFO("secscan started on '%s' with %zu workers", scanner->options.start_dir, nworkers);
	return true;

fail:
	secscan_queue_finish(scanner);
	atomic_store_explicit(&scanner->stats.end_ms, (uint_fast64_t)GetTickCount64(), memory_order_relaxed);
	AcquireSRWLockExclusive(&scanner->lock);
	if (scanner->ignore_re)
	{
		pcre2_code_free(scanner->ignore_re);
		scanner->ignore_re = NULL;
	}
	scanner->started = false;
	ReleaseSRWLockExclusive(&scanner->lock);
	return false;
}

void secscan_wait(secscan_t *scanner)
{
	if (!scanner)
		return;

	if (scanner->enumerator)
	{
		WaitForSingleObject(scanner->enumerator, INFINITE);
		CloseHandle(scanner->enumerator);
		scanner->enumerator = NULL;
	}

	secscan_queue_finish(scanner);

	HANDLE h;
	while ((h = handle_list_pop(&scanner->workers)) != NULL)
	{
		WaitForSingleObject(h, INFINITE);
		CloseHandle(h);
	}

	handle_list_clear(&scanner->workers);

	AcquireSRWLockExclusive(&scanner->lock);
	if (scanner->started)
	{
		atomic_store_explicit(&scanner->stats.end_ms, (uint_fast64_t)GetTickCount64(), memory_order_relaxed);
		scanner->started = false;
	}
	ReleaseSRWLockExclusive(&scanner->lock);

	LOG_DEBUG("secscan finished waiting");
}

void secscan_clear(secscan_t *scanner)
{
	if (!scanner)
		return;

	secscan_wait(scanner);

	strlist_clear(&scanner->filequeue);
	siglist_clear(&scanner->signatures);

	AcquireSRWLockExclusive(&scanner->options.lock);
	free(scanner->options.start_dir);
	scanner->options.start_dir = NULL;
	scanner->options.set_mask = 0;
	ReleaseSRWLockExclusive(&scanner->options.lock);

	AcquireSRWLockExclusive(&scanner->lock);
	if (scanner->ignore_re)
	{
		pcre2_code_free(scanner->ignore_re);
		scanner->ignore_re = NULL;
	}
	scanner->enum_done = false;
	scanner->stop = NULL;
	ReleaseSRWLockExclusive(&scanner->lock);

	LOG_DEBUG("secscan cleared");
}
