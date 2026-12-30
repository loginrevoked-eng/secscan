#include "list.h"
#include <stdlib.h>

static void sig_free_fields(secscan_signature_t *sig)
{
	free(sig->label);
	free(sig->file_pat);
	free(sig->content_pat);
	free(sig->abspath);
	pcre2_code_free(sig->file_re);
	pcre2_code_free(sig->content_re);
}

bool strlist_push(strlist_t *list, char *str)
{
	if (!list || !str)
		return false;

	AcquireSRWLockExclusive(&list->lock);

	if (list->len == list->cap)
	{
		size_t new_cap = list->cap ? list->cap * 2 : 16;
		char **new_items = realloc(list->items, new_cap * sizeof(char *));
		if (!new_items)
		{
			ReleaseSRWLockExclusive(&list->lock);
			return false;
		}

		list->items = new_items;
		list->cap = new_cap;
	}

	list->items[list->len++] = str;
	ReleaseSRWLockExclusive(&list->lock);
	return true;
}

char *strlist_pop(strlist_t *list)
{
	if (!list)
		return NULL;

	AcquireSRWLockExclusive(&list->lock);

	char *out = list->len > 0 ? list->items[--list->len] : NULL;

	ReleaseSRWLockExclusive(&list->lock);
	return out;
}

char *strlist_last(strlist_t *list)
{
	if (!list)
		return NULL;

	AcquireSRWLockShared(&list->lock);

	char *out = list->len > 0 ? list->items[list->len - 1] : NULL;

	ReleaseSRWLockShared(&list->lock);
	return out;
}

void strlist_clear(strlist_t *list)
{
	if (!list)
		return;

	AcquireSRWLockExclusive(&list->lock);

	for (size_t i = 0; i < list->len; i++)
		free(list->items[i]);

	free(list->items);
	list->items = NULL;
	list->len = 0;
	list->cap = 0;

	ReleaseSRWLockExclusive(&list->lock);
}

bool handle_list_push(handle_list_t *list, HANDLE h)
{
	if (!list)
		return false;

	AcquireSRWLockExclusive(&list->lock);

	if (list->len == list->cap)
	{
		size_t new_cap = list->cap ? list->cap * 2 : 8;
		HANDLE *new_items = realloc(list->items, new_cap * sizeof(HANDLE));
		if (!new_items)
		{
			ReleaseSRWLockExclusive(&list->lock);
			return false;
		}

		list->items = new_items;
		list->cap = new_cap;
	}

	list->items[list->len++] = h;
	ReleaseSRWLockExclusive(&list->lock);
	return true;
}

HANDLE handle_list_pop(handle_list_t *list)
{
	if (!list)
		return NULL;

	AcquireSRWLockExclusive(&list->lock);

	HANDLE out = list->len > 0 ? list->items[--list->len] : NULL;

	ReleaseSRWLockExclusive(&list->lock);
	return out;
}

HANDLE handle_list_last(handle_list_t *list)
{
	if (!list)
		return NULL;

	AcquireSRWLockShared(&list->lock);

	HANDLE out = list->len > 0 ? list->items[list->len - 1] : NULL;

	ReleaseSRWLockShared(&list->lock);
	return out;
}

void handle_list_clear(handle_list_t *list)
{
	if (!list)
		return;

	AcquireSRWLockExclusive(&list->lock);

	for (size_t i = 0; i < list->len; i++)
	{
		if (list->items[i] && list->items[i] != INVALID_HANDLE_VALUE)
			CloseHandle(list->items[i]);
	}

	free(list->items);
	list->items = NULL;
	list->len = 0;
	list->cap = 0;

	ReleaseSRWLockExclusive(&list->lock);
}

bool siglist_push(secscan_signature_list_t *list, const secscan_signature_t *sig)
{
	if (!list || !sig)
		return false;

	AcquireSRWLockExclusive(&list->lock);

	if (list->len == list->cap)
	{
		size_t new_cap = list->cap ? list->cap * 2 : 8;
		secscan_signature_t *new_items = realloc(list->items, new_cap * sizeof(secscan_signature_t));
		if (!new_items)
		{
			ReleaseSRWLockExclusive(&list->lock);
			return false;
		}

		list->items = new_items;
		list->cap = new_cap;
	}

	list->items[list->len++] = *sig;
	ReleaseSRWLockExclusive(&list->lock);
	return true;
}

bool siglist_pop(secscan_signature_list_t *list, secscan_signature_t *out)
{
	if (!list)
		return false;

	AcquireSRWLockExclusive(&list->lock);

	if (list->len == 0)
	{
		ReleaseSRWLockExclusive(&list->lock);
		return false;
	}

	list->len--;
	if (out)
		*out = list->items[list->len];
	else
		sig_free_fields(&list->items[list->len]);

	ReleaseSRWLockExclusive(&list->lock);
	return true;
}

bool siglist_last(secscan_signature_list_t *list, secscan_signature_t *out)
{
	if (!list || !out)
		return false;

	AcquireSRWLockShared(&list->lock);

	if (list->len == 0)
	{
		ReleaseSRWLockShared(&list->lock);
		return false;
	}

	*out = list->items[list->len - 1];
	ReleaseSRWLockShared(&list->lock);
	return true;
}

void siglist_clear(secscan_signature_list_t *list)
{
	if (!list)
		return;

	AcquireSRWLockExclusive(&list->lock);

	for (size_t i = 0; i < list->len; i++)
		sig_free_fields(&list->items[i]);

	free(list->items);
	list->items = NULL;
	list->len = 0;
	list->cap = 0;

	ReleaseSRWLockExclusive(&list->lock);
}
