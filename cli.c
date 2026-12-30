#include "cli.h"
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options] [start_dir]\n\n"
		"Options:\n"
		"  -t, --token <token>     Telegram bot token (default: built-in)\n"
		"  -c, --chat-id <id>      Telegram chat ID (default: %lld)\n"
		"  -d, --dir <path>        Start directory to scan (default: \"%s\")\n"
		"  -r, --rules <file>      Rules INI file path (default: \"%s\")\n"
		"  -h, --help              Show this help message\n",
		prog, (long long)DEFAULT_CHAT_ID, DEFAULT_START_DIR, DEFAULT_RULES_INI);
}

static bool parse_i64(const char *str, int64_t *out)
{
	if (!str || *str == '\0')
		return false;

	errno = 0;
	char *end = NULL;
	long long val = strtoll(str, &end, 10);
	if (errno != 0 || end == str || *end != '\0')
		return false;

	*out = (int64_t)val;
	return true;
}

static bool match_opt(const char *arg, const char *short_opt, const char *long_opt,
                      int *idx, int argc, char **argv, const char **out_val)
{
	if ((short_opt && strcmp(arg, short_opt) == 0) ||
	    (long_opt && strcmp(arg, long_opt) == 0))
	{
		if (*idx + 1 >= argc)
		{
			fprintf(stderr, "Error: option %s requires a value\n", arg);
			exit(1);
		}
		*out_val = argv[++(*idx)];
		return true;
	}

	if (long_opt)
	{
		size_t len = strlen(long_opt);
		if (strncmp(arg, long_opt, len) == 0 && arg[len] == '=')
		{
			*out_val = arg + len + 1;
			return true;
		}
	}

	return false;
}

void parse_cli(cli_args_t *args, int argc, char **argv)
{
	args->token     = DEFAULT_BOT_TOKEN;
	args->chat_id   = DEFAULT_CHAT_ID;
	args->start_dir = DEFAULT_START_DIR;
	args->rules_ini = DEFAULT_RULES_INI;

	for (int i = 1; i < argc; i++)
	{
		const char *arg = argv[i];
		const char *val = NULL;

		if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0)
		{
			print_usage(argv[0]);
			exit(0);
		}
		else if (match_opt(arg, "-t", "--token", &i, argc, argv, &val))
		{
			args->token = val;
		}
		else if (match_opt(arg, "-c", "--chat-id", &i, argc, argv, &val))
		{
			if (!parse_i64(val, &args->chat_id))
			{
				fprintf(stderr, "Error: invalid --chat-id value '%s'\n", val);
				exit(1);
			}
		}
		else if (match_opt(arg, "-d", "--dir", &i, argc, argv, &val))
		{
			args->start_dir = val;
		}
		else if (match_opt(arg, "-r", "--rules", &i, argc, argv, &val))
		{
			args->rules_ini = val;
		}
		else if (arg[0] != '-')
		{
			args->start_dir = arg;
		}
		else
		{
			fprintf(stderr, "Error: unknown option '%s'\n", arg);
			print_usage(argv[0]);
			exit(1);
		}
	}
}
