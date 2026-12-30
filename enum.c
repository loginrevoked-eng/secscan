#include "internal.h"
#include "log.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static bool stopped(secscan_t *s)
{
	return s->stop && WaitForSingleObject(s->stop, 0) == WAIT_OBJECT_0;
}

static char *path_join(const char *dir, const char *name)
{
	char *buf;
	int len = snprintf(NULL, 0, "%s\\%s", dir, name);
	if (len < 0 || !(buf = malloc((size_t)len + 1)))
		return NULL;

	snprintf(buf, (size_t)len + 1, "%s\\%s", dir, name);
	return buf;
}

static bool is_dot_dir(const char *name)
{
	return name[0] == '.' && (!name[1] || (name[1] == '.' && !name[2]));
}

static uint64_t get_max_size(const secscan_t *s)
{
	return (s->options.set_mask & SECSCAN_OPT_MAX_FILE_SIZE)
		? s->options.max_file_size
		: UINT64_MAX;
}

static bool is_ignored(const secscan_t *s, const char *path, pcre2_match_data *md)
{
	if (!s->ignore_re)
		return false;

	return pat_match(s->ignore_re, path, PCRE2_ZERO_TERMINATED, md);
}

static bool init_dirs(const secscan_t *s, strlist_t *dirs, pcre2_match_data *md)
{
	if (!s->options.start_dir)
		return false;

	DWORD needed = GetFullPathNameA(s->options.start_dir, 0, NULL, NULL);
	if (needed == 0)
		return false;

	char *root = malloc(needed);
	if (!root)
		return false;

	DWORD written = GetFullPathNameA(s->options.start_dir, needed, root, NULL);
	if (written == 0 || written >= needed)
	{
		free(root);
		return false;
	}

	/* Strip trailing slash unless root is a drive root like "C:\" */
	if (written > 3 && (root[written - 1] == '\\' || root[written - 1] == '/'))
		root[written - 1] = '\0';

	if (is_ignored(s, root, md))
	{
		LOG_TRACE("enum: skipping ignored root '%s'", root);
		free(root);
		return true;
	}

	if (!strlist_push(dirs, root))
	{
		free(root);
		return false;
	}

	return true;
}

static bool sig_matches_file(const secscan_signature_t *sig, const char *name, pcre2_match_data *md)
{
	if (sig->abspath || !sig->file_re)
		return false;

	return pat_match(sig->file_re, name, PCRE2_ZERO_TERMINATED, md);
}


static bool any_sig_matches(secscan_t *s, const char *name, pcre2_match_data *md)
{
	bool matched = false;

	AcquireSRWLockShared(&s->signatures.lock);

	for (size_t i = 0; i < s->signatures.len; i++)
	{
		if (sig_matches_file(&s->signatures.items[i], name, md))
		{
			matched = true;
			break;
		}
	}

	ReleaseSRWLockShared(&s->signatures.lock);
	return matched;
}

static void handle_entry(secscan_t *s, strlist_t *dirs, const char *dir, const WIN32_FIND_DATAA *fd, uint64_t max_size, pcre2_match_data *md)
{
	if (is_dot_dir(fd->cFileName))
		return;

	if (fd->dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
	{
		LOG_TRACE("enum: skipping reparse point '%s\\%s'", dir, fd->cFileName);
		return;
	}

	bool is_dir = (fd->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
	if (!is_dir)
		atomic_fetch_add_explicit(&s->stats.files_seen, 1, memory_order_relaxed);

	char *full = path_join(dir, fd->cFileName);
	if (!full)
	{
		LOG_ERROR("enum: path_join failed for '%s\\%s'", dir, fd->cFileName);
		if (!is_dir)
			atomic_fetch_add_explicit(&s->stats.files_failed, 1, memory_order_relaxed);
		return;
	}

	if (is_ignored(s, full, md))
	{
		LOG_TRACE("enum: skipping ignored %s '%s'", is_dir ? "dir" : "file", full);
		if (!is_dir)
			atomic_fetch_add_explicit(&s->stats.files_skipped, 1, memory_order_relaxed);
		free(full);
		return;
	}

	if (is_dir)
	{
		if (!strlist_push(dirs, full))
		{
			LOG_ERROR("enum: failed to push subdir '%s' to walk stack", full);
			free(full);
			return;
		}
		LOG_TRACE("enum: discovered subdir '%s'", full);
		return;
	}

	uint64_t size = ((uint64_t)fd->nFileSizeHigh << 32) | fd->nFileSizeLow;
	if (size == 0 || size > max_size)
	{
		LOG_TRACE("enum: skipping file '%s' (size %llu)", full, (unsigned long long)size);
		atomic_fetch_add_explicit(&s->stats.files_skipped, 1, memory_order_relaxed);
		free(full);
		return;
	}

	if (!any_sig_matches(s, fd->cFileName, md))
	{
		LOG_TRACE("enum: skipping unmatched file '%s'", full);
		atomic_fetch_add_explicit(&s->stats.files_skipped, 1, memory_order_relaxed);
		free(full);
		return;
	}

	if (!secscan_queue_push(s, full))
	{
		LOG_ERROR("enum: failed to push file '%s' to scan queue", full);
		atomic_fetch_add_explicit(&s->stats.files_failed, 1, memory_order_relaxed);
		free(full);
		return;
	}

	atomic_fetch_add_explicit(&s->stats.files_queued, 1, memory_order_relaxed);
	LOG_TRACE("enum: queued file '%s' for scan (%llu bytes)", full, (unsigned long long)size);
}


static void scan_dir(secscan_t *s, strlist_t *dirs, const char *dir, uint64_t max_size, pcre2_match_data *md)
{
	LOG_DEBUG("scanning dir '%s'", dir);

	char *pat = path_join(dir, "*");
	if (!pat)
	{
		LOG_ERROR("path_join failed for '%s'", dir);
		return;
	}

	WIN32_FIND_DATAA fd;
	HANDLE h = FindFirstFileA(pat, &fd);
	free(pat);

	if (h == INVALID_HANDLE_VALUE)
	{
		LOG_WARN("failed to open dir '%s' (err %lu)", dir, GetLastError());
		return;
	}

	atomic_fetch_add_explicit(&s->stats.dirs_scanned, 1, memory_order_relaxed);

	do
	{
		if (stopped(s))
		{
			LOG_INFO("enumerator received stop signal");
			break;
		}
		handle_entry(s, dirs, dir, &fd, max_size, md);
	}
	while (FindNextFileA(h, &fd));

	FindClose(h);
}

static DWORD WINAPI enum_thread(LPVOID param)
{
	secscan_t *s = param;
	strlist_t dirs = { 0 };

	pcre2_match_data *md = pcre2_match_data_create(16, NULL);
	if (!md)
	{
		LOG_ERROR("failed to allocate pcre2 match data");
		secscan_queue_finish(s);
		return 1;
	}

	if (!init_dirs(s, &dirs, md))
	{
		LOG_ERROR("failed to initialize root dir '%s'", s->options.start_dir ? s->options.start_dir : "(null)");
		pcre2_match_data_free(md);
		secscan_queue_finish(s);
		return 1;
	}

	uint64_t max_size = get_max_size(s);
	LOG_INFO("enumerator started at '%s'", s->options.start_dir);

	while (dirs.len > 0 && !stopped(s))
	{
		char *dir = strlist_pop(&dirs);
		scan_dir(s, &dirs, dir, max_size, md);
		free(dir);
	}

	pcre2_match_data_free(md);
	strlist_clear(&dirs);
	secscan_queue_finish(s);
	LOG_INFO("enumerator finished");
	return 0;
}

HANDLE start_enum_thread(secscan_t *s)
{
	if (!s)
	{
		LOG_ERROR("start_enum_thread called with NULL scanner");
		return NULL;
	}

	HANDLE h = CreateThread(NULL, 0, enum_thread, s, 0, NULL);
	if (!h)
	{
		LOG_ERROR("CreateThread failed for enumerator (err %lu)", GetLastError());
		return NULL;
	}

	LOG_DEBUG("enumerator thread created");
	return h;
}
