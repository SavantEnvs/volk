// Fuzzes VOLK's profile config reader: volk_load_preferences() parses
// $VOLK_CONFIGPATH/volk/volk_config (written by volk_profile, read by every program on first
// kernel dispatch through volk_rank_archs). The input is the whole config file.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <volk/volk_prefs.h>

static char cfg_path[1024];

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;
    const char* tmp = getenv("TMPDIR");
    if (!tmp || !*tmp)
        tmp = "/tmp";
    char dir[512];
    snprintf(dir, sizeof dir, "%s/volk-fuzz-prefs-XXXXXX", tmp);
    if (!mkdtemp(dir))
        abort();
    char sub[600];
    snprintf(sub, sizeof sub, "%s/volk", dir);
    if (mkdir(sub, 0700) != 0)
        abort();
    snprintf(cfg_path, sizeof cfg_path, "%s/volk_config", sub);
    setenv("VOLK_CONFIGPATH", dir, 1);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FILE* f = fopen(cfg_path, "wb");
    if (!f)
        abort();
    if (size && fwrite(data, 1, size, f) != size)
        abort();
    fclose(f);

    volk_arch_pref_t* prefs = NULL;
    size_t n = volk_load_preferences(&prefs);
    // Touch every accepted record so the parsed contents are used.
    volatile size_t total = 0;
    for (size_t i = 0; i < n; i++)
        total += strlen(prefs[i].name) + strlen(prefs[i].impl_a) + strlen(prefs[i].impl_u);
    free(prefs);
    return 0;
}
