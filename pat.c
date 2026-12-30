#include "internal.h"
#include "log.h"
#include <stdlib.h>

static char *expand_env_path(const char *path)
{
	if (!path)
		return NULL;

	DWORD len = ExpandEnvironmentStringsA(path, NULL, 0);
	if (len == 0)
		return NULL;

	char *expanded = malloc((size_t)len);
	if (!expanded)
		return NULL;

	if (ExpandEnvironmentStringsA(path, expanded, len) == 0)
	{
		free(expanded);
		return NULL;
	}

	return expanded;
}

pcre2_code *pat_compile(const char *pat, uint32_t flags)
{
	if (!pat)
		return NULL;

	int err;
	PCRE2_SIZE erroff;
	pcre2_code *re = pcre2_compile((PCRE2_SPTR)pat, PCRE2_ZERO_TERMINATED, flags, &err, &erroff, NULL);
	if (!re)
	{
		PCRE2_UCHAR buf[128];
		pcre2_get_error_message(err, buf, sizeof(buf));
		LOG_ERROR("pcre2_compile failed for '%s' at %zu: %s", pat, (size_t)erroff, (char *)buf);
		return NULL;
	}

	if (pcre2_jit_compile(re, PCRE2_JIT_COMPLETE) < 0)
		LOG_DEBUG("pcre2 JIT unavailable for '%s', using interpreter", pat);

	return re;
}

bool pat_compile_sig(secscan_signature_t *sig)
{
	if (!sig)
		return false;

	if (sig->abspath)
	{
		char *resolved = expand_env_path(sig->abspath);
		if (!resolved)
		{
			LOG_ERROR("failed to expand abspath '%s'", sig->abspath);
			return false;
		}
		free(sig->abspath);
		sig->abspath = resolved;
	}

	if (sig->file_pat && !sig->file_re)
	{
		sig->file_re = pat_compile(sig->file_pat, PCRE2_CASELESS);
		if (!sig->file_re)
			return false;
	}

	if (sig->content_pat && !sig->content_re)
	{
		sig->content_re = pat_compile(sig->content_pat, 0);
		if (!sig->content_re)
		{
			pcre2_code_free(sig->file_re);
			sig->file_re = NULL;
			return false;
		}
	}

	return true;
}

bool pat_match(pcre2_code *re, const char *str, size_t len, pcre2_match_data *md)
{
	if (!re || !str || !md)
		return false;

	return pcre2_match(re, (PCRE2_SPTR)str, len, 0, 0, md, NULL) >= 0;
}
