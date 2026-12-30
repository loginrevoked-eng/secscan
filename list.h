#ifndef LIST_H
#define LIST_H

#include "secscan.h"

bool strlist_push(strlist_t *list, char *str);
char *strlist_pop(strlist_t *list);
char *strlist_last(strlist_t *list);
void strlist_clear(strlist_t *list);

bool handle_list_push(handle_list_t *list, HANDLE h);
HANDLE handle_list_pop(handle_list_t *list);
HANDLE handle_list_last(handle_list_t *list);
void handle_list_clear(handle_list_t *list);

bool siglist_push(secscan_signature_list_t *list, const secscan_signature_t *sig);
bool siglist_pop(secscan_signature_list_t *list, secscan_signature_t *out);
bool siglist_last(secscan_signature_list_t *list, secscan_signature_t *out);
void siglist_clear(secscan_signature_list_t *list);

#endif /* LIST_H */
