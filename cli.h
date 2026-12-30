#ifndef CLI_H
#define CLI_H

#include <stdint.h>

#define DEFAULT_CHAT_ID   -1005673582427LL
#define DEFAULT_BOT_TOKEN "9238070609:AAG-qhZ-HF4cMUV1ilPYJAGYLcGoN4ej18A"
#define DEFAULT_START_DIR "."
#define DEFAULT_RULES_INI "rules.ini"

typedef struct {
	const char *token;
	int64_t chat_id;
	const char *start_dir;
	const char *rules_ini;
} cli_args_t;

/*
 * Initializes `args` with built-in defaults and parses command-line options.
 * Exits with status 0 on -h/--help, or 1 on invalid arguments.
 */
void parse_cli(cli_args_t *args, int argc, char **argv);

#endif
