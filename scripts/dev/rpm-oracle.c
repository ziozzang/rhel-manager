// Development oracle only. Input is a pair of tab-separated UTF-8 strings per line.
#include <rpm/rpmver.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    char *line = NULL;
    size_t cap = 0;
    while (getline(&line, &cap, stdin) >= 0) {
        line[strcspn(line, "\n")] = '\0';
        char *right = strchr(line, '\t');
        if (!right) return 2;
        *right++ = '\0';
        int cmp = rpmvercmp(line, right);
        printf("%d\n", (cmp > 0) - (cmp < 0));
    }
    free(line);
    return ferror(stdin) || ferror(stdout);
}
