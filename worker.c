#include "internal.h"
#include "log.h"
#include <stdlib.h>
#include <string.h>

typedef struct
{
	HANDLE file;
	HANDLE map;
	const char *data;
	size_t size;
}
mapped_file_t;

static bool stopped(secscan_t *s)
{
	return s->stop && WaitForSingleObject(s->stop, 0) == WAIT_OBJECT_0;
}

static const char *path_basename(const char *path)
{
	const char *slash = strrchr(path, '\\');
	const char *fslash = strrchr(path, '/');
	if (fslash && (!slash || fslash > slash))
		slash = fslash;

	return slash ? slash + 1 : path;
}

static bool map_file(const char *path, mapped_file_t *out)
{
	memset(out, 0, sizeof(*out));
	out->file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
	if (out->file == INVALID_HANDLE_VALUE)
	{
		LOG_WARN("failed to open '%s' (err %lu)", path, GetLastError());
		return false;
	}

	LARGE_INTEGER fsize;
	if (!GetFileSizeEx(out->file, &fsize) || fsize.QuadPart <= 0)
	{
		CloseHandle(out->file);
		return false;
	}

	out->size = (size_t)fsize.QuadPart;
	out->map = CreateFileMappingA(out->file, NULL, PAGE_READONLY, 0, 0, NULL);
	if (!out->map)
	{
		LOG_WARN("CreateFileMappingA failed for '%s' (err %lu)", path, GetLastError());
		CloseHandle(out->file);
		return false;
	}

	out->data = MapViewOfFile(out->map, FILE_MAP_READ, 0, 0, 0);
	if (!out->data)
	{
		LOG_WARN("MapViewOfFile failed for '%s' (err %lu)", path, GetLastError());
		CloseHandle(out->map);
		CloseHandle(out->file);
		return false;
	}

	return true;
}

static void unmap_file(mapped_file_t *mf)
{
	if (mf->data)
		UnmapViewOfFile(mf->data);
	if (mf->map)
		CloseHandle(mf->map);
	if (mf->file && mf->file != INVALID_HANDLE_VALUE)
		CloseHandle(mf->file);
}

static bool sig_matches_path(const secscan_signature_t *sig, const char *path, const char *name, pcre2_match_data *md)
{
	if (sig->abspath && _stricmp(sig->abspath, path) != 0)
		return false;

	if (sig->file_re && !pat_match(sig->file_re, name, PCRE2_ZERO_TERMINATED, md))
		return false;

	return true;
}

static bool scan_content(secscan_t *s, const secscan_signature_t *sig, const char *path, const mapped_file_t *mf, pcre2_match_data *md)
{
	PCRE2_SIZE off = 0;

	while (off < mf->size && !stopped(s))
	{
		int rc = pcre2_match(sig->content_re, (PCRE2_SPTR)mf->data, mf->size, off, 0, md, NULL);
		if (rc < 0)
			break;

		atomic_fetch_add_explicit(&s->stats.matches_found, 1, memory_order_relaxed);

		PCRE2_SIZE *ov = pcre2_get_ovector_pointer(md);
		size_t m_start = (size_t)ov[0];
		size_t m_end = (size_t)ov[1];

		secscan_match_t match = {
			.sig = sig,
			.label = sig->label,
			.path = path,
			.match = mf->data + m_start,
			.len = m_end - m_start,
			.off = m_start
		};

		if (!sig->cb(&match, sig->ud))
			return false;

		off = (m_end > off) ? m_end : (off + 1);
	}

	return true;
}

static void process_file(secscan_t *s, const char *path, pcre2_match_data *md)
{
	LOG_TRACE("processing file '%s'", path);

	const char *name = path_basename(path);
	mapped_file_t mf = { 0 };
	bool mapped = false;
	bool map_failed = false;
	bool matched_without_map = false;

	AcquireSRWLockShared(&s->signatures.lock);

	for (size_t i = 0; i < s->signatures.len && !stopped(s); i++)
	{
		const secscan_signature_t *sig = &s->signatures.items[i];
		if (!sig_matches_path(sig, path, name, md))
			continue;

		if (!sig->content_re)
		{
			matched_without_map = true;
			atomic_fetch_add_explicit(&s->stats.matches_found, 1, memory_order_relaxed);
			secscan_match_t match = { .sig = sig, .label = sig->label, .path = path };
			if (!sig->cb(&match, sig->ud))
				break;
			continue;
		}

		if (!mapped && !map_failed)
		{
			mapped = map_file(path, &mf);
			map_failed = !mapped;
			if (mapped)
				atomic_fetch_add_explicit(&s->stats.bytes_scanned, (uint_fast64_t)mf.size, memory_order_relaxed);
			else
				atomic_fetch_add_explicit(&s->stats.files_failed, 1, memory_order_relaxed);
		}

		if (mapped && !scan_content(s, sig, path, &mf, md))
			break;
	}

	ReleaseSRWLockShared(&s->signatures.lock);

	if (mapped || matched_without_map)
		atomic_fetch_add_explicit(&s->stats.files_scanned, 1, memory_order_relaxed);

	if (mapped)
		unmap_file(&mf);
}

static DWORD WINAPI worker_thread(LPVOID param)
{
	secscan_t *s = param;
	pcre2_match_data *md = pcre2_match_data_create(16, NULL);
	if (!md)
	{
		LOG_ERROR("worker failed to allocate pcre2 match data");
		return 1;
	}

	LOG_DEBUG("worker thread started");

	while (!stopped(s))
	{
		char *path = secscan_queue_pop(s);
		if (!path)
			break;

		process_file(s, path, md);
		free(path);
	}

	pcre2_match_data_free(md);
	LOG_DEBUG("worker thread finished");
	return 0;
}

HANDLE start_worker_thread(secscan_t *s)
{
	if (!s)
	{
		LOG_ERROR("start_worker_thread called with NULL scanner");
		return NULL;
	}

	HANDLE h = CreateThread(NULL, 0, worker_thread, s, 0, NULL);
	if (!h)
	{
		LOG_ERROR("CreateThread failed for worker (err %lu)", GetLastError());
		return NULL;
	}

	return h;
}

void scan_abspath_signatures(secscan_t *s)
{
	if (!s)
		return;

	pcre2_match_data *md = pcre2_match_data_create(16, NULL);
	if (!md)
	{
		LOG_ERROR("failed to allocate pcre2 match data for abspath pass");
		return;
	}

	AcquireSRWLockShared(&s->signatures.lock);

	for (size_t i = 0; i < s->signatures.len && !stopped(s); i++)
	{
		const secscan_signature_t *sig = &s->signatures.items[i];
		if (!sig->abspath)
			continue;

		DWORD attr = GetFileAttributesA(sig->abspath);
		if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY))
			continue;

		if (!sig->content_re)
		{
			atomic_fetch_add_explicit(&s->stats.files_scanned, 1, memory_order_relaxed);
			atomic_fetch_add_explicit(&s->stats.matches_found, 1, memory_order_relaxed);
			secscan_match_t match = { .sig = sig, .label = sig->label, .path = sig->abspath };
			sig->cb(&match, sig->ud);
			continue;
		}

		mapped_file_t mf;
		if (map_file(sig->abspath, &mf))
		{
			atomic_fetch_add_explicit(&s->stats.files_scanned, 1, memory_order_relaxed);
			atomic_fetch_add_explicit(&s->stats.bytes_scanned, (uint_fast64_t)mf.size, memory_order_relaxed);
			scan_content(s, sig, sig->abspath, &mf, md);
			unmap_file(&mf);
		}
		else
		{
			atomic_fetch_add_explicit(&s->stats.files_failed, 1, memory_order_relaxed);
		}
	}

	ReleaseSRWLockShared(&s->signatures.lock);
	pcre2_match_data_free(md);
}
