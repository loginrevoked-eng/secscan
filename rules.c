#include "secscan.h"
#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#define MAX_LINE_LEN  4096
#define MAX_LABEL_LEN 256
#define MAX_PAT_LEN   2048

typedef struct {
    char label[MAX_LABEL_LEN];
    char file_pat[MAX_PAT_LEN];
    char content_pat[MAX_PAT_LEN];
    char abspath[MAX_PAT_LEN];
    bool has_file_pat;
    bool has_content_pat;
    bool has_abspath;
} ini_rule_t;

static char *trim(char *s) {
    while (isspace((unsigned char)*s)) s++;
    if (*s == '\0') return s;

    char *end = s + strlen(s) - 1;
    while (end > s && isspace((unsigned char)*end)) end--;
    end[1] = '\0';
    return s;
}

static void unquote(char **val) {
    size_t len = strlen(*val);
    if (len >= 2 &&
        (((*val)[0] == '"' && (*val)[len - 1] == '"') ||
         ((*val)[0] == '\'' && (*val)[len - 1] == '\''))) {
        (*val)[len - 1] = '\0';
        (*val)++;
    }
}

static bool flush_rule(const ini_rule_t *rule,
                       secscan_t *scanner,
                       secscan_signature_match_cb_t cb,
                       void *ud) {
    if (rule->label[0] == '\0') return false;
    if (strcmp(rule->label, "IGNORE") == 0) return false;
    if (!rule->has_file_pat && !rule->has_content_pat && !rule->has_abspath) return false;

    const char *fpat  = rule->has_file_pat    ? rule->file_pat    : NULL;
    const char *cpat  = rule->has_content_pat ? rule->content_pat : NULL;
    const char *apath = rule->has_abspath     ? rule->abspath     : NULL;

    return secscan_add(scanner, rule->label, fpat, cpat, apath, cb, ud);
}

bool secscan_load_ini(const char *ini_path,
                      secscan_t *scanner,
                      secscan_signature_match_cb_t cb,
                      void *ud,
                      char *out,
                      size_t cap) {
    if (out && cap > 0) {
        out[0] = '\0';
    }

    FILE *fp = fopen(ini_path, "r");
    if (!fp) return false;

    char line[MAX_LINE_LEN];
    ini_rule_t current = {0};

    while (fgets(line, sizeof(line), fp)) {
        char *p = trim(line);

        if (*p == '\0' || *p == ';' || *p == '#') {
            continue;
        }

        // New [Label] section: flush the previous rule first
        if (*p == '[') {
            char *close = strrchr(p + 1, ']');
            if (!close || *(trim(close + 1)) != '\0') {
                continue;
            }

            flush_rule(&current, scanner, cb, ud);
            memset(&current, 0, sizeof(current));

            *close = '\0';
            char *label = trim(p + 1);
            snprintf(current.label, sizeof(current.label), "%s", label);
            continue;
        }

        // Key = Value inside a section
        char *eq = strchr(p, '=');
        if (!eq || current.label[0] == '\0') {
            continue;
        }

        *eq = '\0';
        char *key = trim(p);
        char *val = trim(eq + 1);
        unquote(&val);

        if (strcmp(current.label, "IGNORE") == 0) {
            if (strcmp(key, "pat") == 0 && out && cap > 0) {
                snprintf(out, cap, "%s", val);
            }
            continue;
        }

        if (strcmp(key, "file_pat") == 0 && *val != '\0') {
            snprintf(current.file_pat, sizeof(current.file_pat), "%s", val);
            current.has_file_pat = true;
        } else if (strcmp(key, "content_pat") == 0 && *val != '\0') {
            snprintf(current.content_pat, sizeof(current.content_pat), "%s", val);
            current.has_content_pat = true;
        } else if (strcmp(key, "abspath") == 0 && *val != '\0') {
            snprintf(current.abspath, sizeof(current.abspath), "%s", val);
            current.has_abspath = true;
        }
    }

    // Flush the final rule at EOF
    flush_rule(&current, scanner, cb, ud);

    fclose(fp);
    return true;
}
