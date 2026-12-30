#include "internal.h"
#include "log.h"
#include <stdlib.h>
#include <string.h>

static bool is_started(secscan_t *s)
{
	AcquireSRWLockShared(&s->lock);
	bool started = s->started;
	ReleaseSRWLockShared(&s->lock);
	return started;
}

void secscan_set_start_dir(secscan_t *scanner, const char *start_dir)
{
	if (!scanner || !start_dir || is_started(scanner))
	{
		LOG_WARN("ignoring secscan_set_start_dir");
		return;
	}

	char *dup = _strdup(start_dir);
	if (!dup)
	{
		LOG_ERROR("failed to duplicate start_dir");
		return;
	}

	AcquireSRWLockExclusive(&scanner->options.lock);
	free(scanner->options.start_dir);
	scanner->options.start_dir = dup;
	scanner->options.set_mask |= SECSCAN_OPT_START_DIR;
	ReleaseSRWLockExclusive(&scanner->options.lock);
}

void secscan_set_thread_count(secscan_t *scanner, size_t thread_count)
{
	if (!scanner || thread_count == 0 || is_started(scanner))
	{
		LOG_WARN("ignoring secscan_set_thread_count");
		return;
	}

	AcquireSRWLockExclusive(&scanner->options.lock);
	scanner->options.thread_count = thread_count;
	scanner->options.set_mask |= SECSCAN_OPT_THREAD_COUNT;
	ReleaseSRWLockExclusive(&scanner->options.lock);
}

void secscan_set_max_file_size(secscan_t *scanner, size_t max_file_size)
{
	if (!scanner || max_file_size == 0 || is_started(scanner))
	{
		LOG_WARN("ignoring secscan_set_max_file_size");
		return;
	}

	AcquireSRWLockExclusive(&scanner->options.lock);
	scanner->options.max_file_size = max_file_size;
	scanner->options.set_mask |= SECSCAN_OPT_MAX_FILE_SIZE;
	ReleaseSRWLockExclusive(&scanner->options.lock);
}

bool secscan_add(secscan_t *scanner, const char *label, const char *file_pat, const char *content_pat, const char *abspath, secscan_signature_match_cb_t cb, void *ud)
{
	if (!scanner || !cb || is_started(scanner))
	{
		LOG_WARN("rejecting secscan_add");
		return false;
	}

	if (!file_pat && !content_pat && !abspath)
	{
		LOG_ERROR("secscan_add requires at least one pattern or abspath");
		return false;
	}

	secscan_signature_t sig = { 0 };
	sig.cb = cb;
	sig.ud = ud;

	if (label && !(sig.label = _strdup(label)))
		goto fail;
	if (file_pat && !(sig.file_pat = _strdup(file_pat)))
		goto fail;
	if (content_pat && !(sig.content_pat = _strdup(content_pat)))
		goto fail;
	if (abspath && !(sig.abspath = _strdup(abspath)))
		goto fail;

	if (!siglist_push(&scanner->signatures, &sig))
		goto fail;

	LOG_TRACE("added signature '%s' (file='%s', content='%s', abspath='%s')",
		label ? label : "",
		file_pat ? file_pat : "",
		content_pat ? content_pat : "",
		abspath ? abspath : "");
	return true;

fail:
	LOG_ERROR("secscan_add allocation failure");
	free(sig.label);
	free(sig.file_pat);
	free(sig.content_pat);
	free(sig.abspath);
	return false;
}
