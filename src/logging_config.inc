/* logging_config.inc - part of the PacketGuard IDS 2 single translation unit (included by packetguard.c). Not compiled on its own. */
/* ---------- logging ---------- */
static void logw(const char *line) {
    if (!logfp)
        return;
    fprintf(logfp, "%s\n", line);
    fflush(logfp);
    if (ftell(logfp) > LOG_MAX) {
        char old[340];
        fclose(logfp);
        snprintf(old, sizeof old, "%s.1", logpath);
        rename(logpath, old);
        logfp = fopen(logpath, "a");
    }
}

/* ---------- config / lists ---------- */
static int add_bl(const char *s) {
    return arids_bl_add(s);
}
static void load_lists(void) {
    char path[320], line[256];
    arids_bl_reset();
    snprintf(path, sizeof path, "%s/config/blacklist.txt", G.dir);
    FILE *f = fopen(path, "r");
    if (f) {
        while (fgets(line, sizeof line, f)) {
            char *s = trim(line);
            if (*s && *s != '#')
                add_bl(s);
        }
        fclose(f);
    }
    pat_n = 0;
    snprintf(path, sizeof path, "%s/config/patterns.txt", G.dir);
    f = fopen(path, "r");
    if (f) {
        while (fgets(line, sizeof line, f) && pat_n < MAX_PAT) {
            char *s = trim(line);
            if (!*s || *s == '#')
                continue;
            snprintf(pats[pat_n], PAT_LEN, "%s", s);
            for (char *c = pats[pat_n]; *c; c++)
                *c = (char)tolower((unsigned char)*c);
            pat_n++;
        }
        fclose(f);
    }
    if (!pat_n) {
        static const char *d[] = {"cmd.exe", "/etc/passwd",     "/etc/shadow", "union select", "<script",
                                  "../../",  "powershell -enc", "/bin/sh",     "xp_cmdshell",  "sqlmap"};
        for (size_t i = 0; i < sizeof d / sizeof *d; i++)
            snprintf(pats[pat_n++], PAT_LEN, "%s", d[i]);
    }
    const char *acp[MAX_PAT];
    for (int i = 0; i < pat_n; i++)
        acp[i] = pats[i];
    if (arids_ac_build(acp, (size_t)pat_n) != 0) {
        fprintf(stderr, "PacketGuard IDS 2: signature automaton capacity exceeded\n");
        exit(2);
    }
}
static void load_config(void) {
    char path[320], line[256], kk[64];
    for (int i = 0; i < R_COUNT; i++) {
        rules[i].en = 1;
        rules[i].th = rules[i].def;
    }
    snprintf(path, sizeof path, "%s/config/packetguard.conf", G.dir);
    FILE *f = fopen(path, "r");
    if (f) {
        while (fgets(line, sizeof line, f)) {
            char *s = trim(line), *eq = strchr(s, '=');
            if (!*s || *s == '#' || !eq)
                continue;
            *eq = 0;
            char *k = trim(s), *v = trim(eq + 1);
            long n = atol(v);
            if (!strcmp(k, "window")) {
                if (n >= 1 && n <= 300)
                    G.window = (unsigned)n;
                continue;
            }
            if (!strcmp(k, "cooldown")) {
                if (n >= 0 && n <= 3600)
                    G.cooldown = (unsigned)n;
                continue;
            }
            for (int i = 0; i < R_COUNT; i++) {
                snprintf(kk, sizeof kk, "%s.enabled", rules[i].key);
                if (!strcmp(k, rules[i].key) && n > 0)
                    rules[i].th = (unsigned)n;
                else if (!strcmp(k, kk))
                    rules[i].en = n != 0;
            }
        }
        fclose(f);
    }
    if (rules[R_SCAN].th > SCAN_CAP)
        rules[R_SCAN].th = SCAN_CAP;
    load_lists();
}

static int save_config(void) {
    char path[320], tmp[330];
    snprintf(path, sizeof path, "%s/config", G.dir);
    mkdir(path, 0755);
    snprintf(path, sizeof path, "%s/config/packetguard.conf", G.dir);
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f)
        return 0;
    fprintf(f, "# saved by the dashboard\nwindow=%u\ncooldown=%u\n", G.window, G.cooldown);
    for (int i = 0; i < R_COUNT; i++)
        fprintf(f, "%s=%u\n%s.enabled=%d\n", rules[i].key, rules[i].th, rules[i].key, rules[i].en);
    int bad = ferror(f);
    if (fclose(f) || bad)
        return 0;
    return rename(tmp, path) == 0;
}
