#include <choma/FileStream.h>
#include <choma/CSBlob.h>
#include <choma/CodeDirectory.h>
#include <choma/MachOLoadCommand.h>
#include <choma/Host.h>
#include <mach-o/nlist.h>
#include <getopt.h>
#include <unistd.h>

struct choma_arg {
    struct option option;
    const char *description;
};

// static struct choma_arg info_args[] = {
//     { .option={ .name="input",        .has_arg=required_argument, .flag=0, .val='i' }, .description="Input file"},
//     { .option={ .name=NULL,           .has_arg=0,                 .flag=0, .val=0   }, .description=NULL},
// };

int main_info(int argc, char *argv[])
{
    return 0;
}

static struct choma_arg sign_args[] = {
    { .option={ .name="input",        .has_arg=required_argument, .flag=0, .val='i' }, .description="Input file"},
    { .option={ .name="output",       .has_arg=required_argument, .flag=0, .val='o' }, .description="Output file"},
    { .option={ .name="replace",      .has_arg=no_argument,       .flag=0, .val='r' }, .description="Replace output file if it already exists"},
    { .option={ .name="verbose",      .has_arg=no_argument,       .flag=0, .val='v' }, .description="Print verbose logs"},
    { .option={ .name="identifier",   .has_arg=optional_argument, .flag=0, .val='I' }, .description="Codesign identifier to sign the file with"},
    { .option={ .name="teamid",       .has_arg=optional_argument, .flag=0, .val='t' }, .description="Team ID to sign the file with"},
    { .option={ .name="entitlements", .has_arg=optional_argument, .flag=0, .val='e' }, .description="Entitlements to sign the file with"},
    { .option={ .name="private-key",  .has_arg=optional_argument, .flag=0, .val='k' }, .description="Private key to sign the binary with"},
    { .option={ .name=NULL,           .has_arg=0,                 .flag=0, .val=0   }, .description=NULL},
};

int print_usage(struct choma_arg *arg) {
    int idx = 0;

    while (arg[idx].option.name) {
        struct option *opt = &arg[idx].option;
        if (opt->has_arg == no_argument) {
            if (opt->val) {
                printf("--%s (-%c): %s\n", opt->name, opt->val, arg[idx].description);
            }
            else {
                printf("--%s: %s\n", opt->name, arg[idx].description);
            }
        }
        else {
            if (opt->val) {
                printf("--%s (-%c) <%s>: %s\n", opt->name, opt->val, opt->name, arg[idx].description);
            }
            else {
                printf("--%s <%s>: %s\n", opt->name, opt->name, arg[idx].description);
            }
        }

        idx++;
    }
    exit(1);
}

int main_sign(int argc, char *argv[])
{
    int argcount = sizeof(sign_args) / sizeof(*sign_args);
    int argstringidx = 0;

    char argstring[(argcount*2)+1];
    memset(argstring, '\0', sizeof(argstring));
    
    struct option options[argcount];
    for (int i = 0; i < argcount; i++) {
        options[i] = sign_args[i].option;
        if (options[i].val) {
            argstring[argstringidx++] = options[i].val;
            if (options[i].has_arg != no_argument) {
                argstring[argstringidx++] = ':';
            }
        }
    }

    int longidx = 0;

    char *input = NULL, *output = NULL, *teamid = NULL, *cs_identifier = NULL, *private_key = NULL;
    bool replace = NULL;

    while (true) {
        char c = getopt_long(argc, argv, argstring, options, &longidx);
        if (c == -1) {
            break;
        }
        switch (c) {
            case 'i': {
                input = strdup(optarg);
            } break;
            case 'o': {
                output = strdup(optarg);
            } break;
            case 'r': {
                replace = true;
            } break;
            case 't': {
                teamid = strdup(optarg);
            } break;
            case 'I': {
                cs_identifier = strdup(optarg);
            } break;
            case 'k': {
                private_key = strdup(optarg);
            }
        }
    }

    if (!input || !output) print_usage(sign_args);

    printf("%s %s %d %s %s %s\n", input, output, replace, teamid, cs_identifier, private_key);

    return 0;
}

int main(int argc, char *argv[])
{
    if (argc >= 2) {
        if (!strcmp(argv[1], "info")) {

        }
        else if (!strcmp(argv[1], "sign")) {
            main_sign(argc-1, &argv[1]);
        }
    }
    return 0;
}
