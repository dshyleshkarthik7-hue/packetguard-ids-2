/* http.inc - part of the PacketGuard IDS 2 single translation unit (included by packetguard.c). Not compiled on its own. */
/* ---------- HTTP server ---------- */
static int web_fd = -1;
static void send_all(int fd, const char *p, size_t n) {
    while (n) {
        ssize_t r = send(fd, p, n, MSG_NOSIGNAL);
        if (r <= 0)
            return;
        p += r;
        n -= (size_t)r;
    }
}
static void respond(int fd, int code, const char *ctype, const char *body, size_t n) {
    char h[640];
    int l = snprintf(
        h, sizeof h,
        "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nCache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n"
        "Cross-Origin-Resource-Policy: same-origin\r\nPermissions-Policy: camera=(), microphone=(), geolocation=()\r\n"
        "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
        "form-action 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'\r\n"
        "Connection: close\r\n\r\n",
        code,
        code == 200   ? "OK"
        : code == 401 ? "Unauthorized"
        : code == 404 ? "Not Found"
        : code == 403 ? "Forbidden"
                      : "Bad Request",
        ctype, n);
    send_all(fd, h, (size_t)l);
    send_all(fd, body, n);
}
static void err(int fd, int code, const char *m) {
    char j[128];
    int l = snprintf(j, sizeof j, "{\"error\":\"%s\"}", m);
    respond(fd, code, "application/json", j, (size_t)l);
}
static int parse_long_strict(const char *s, long min, long max, long *out) {
    if (!s || !*s)
        return 0;
    errno = 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (errno || !end || *end || v < min || v > max)
        return 0;
    *out = v;
    return 1;
}
static int qget(const char *q, const char *key, char *out, size_t n) {
    size_t kl = strlen(key);
    for (const char *p = q; p && *p;) {
        if (!strncmp(p, key, kl) && p[kl] == '=') {
            p += kl + 1;
            size_t i = 0;
            while (*p && *p != '&' && i + 1 < n) {
                if (*p == '%' && p[1] && p[2] && isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2])) {
                    char h[3] = {p[1], p[2], 0};
                    out[i++] = (char)strtol(h, NULL, 16);
                    p += 3;
                } else {
                    out[i++] = *p == '+' ? ' ' : *p;
                    p++;
                }
            }
            out[i] = 0;
            return 1;
        }
        p = strchr(p, '&');
        if (p)
            p++;
    }
    return 0;
}
static int hdr(const char *req, const char *name, char *out, size_t n) {
    char key[48];
    snprintf(key, sizeof key, "\r\n%s:", name);
    const char *p = strcasestr(req, key);
    if (!p)
        return 0;
    p += strlen(key);
    while (*p == ' ')
        p++;
    size_t i = 0;
    while (*p && *p != '\r' && i + 1 < n)
        out[i++] = *p++;
    out[i] = 0;
    return 1;
}
static int ct_eq(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    unsigned d = (unsigned)(la ^ lb);
    for (size_t i = 0; i < lb; i++)
        d |= (unsigned)((unsigned char)a[i % (la ? la : 1)] ^ (unsigned char)b[i]);
    return d == 0;
}

static void handle(int fd, int loopback) {
    char req[8192];
    size_t n = 0;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    while (n < sizeof req - 1) {
        clock_gettime(CLOCK_MONOTONIC, &t1);
        if (t1.tv_sec - t0.tv_sec >= 3)
            return;
        ssize_t r = recv(fd, req + n, sizeof req - 1 - n, 0);
        if (r <= 0)
            break;
        n += (size_t)r;
        req[n] = 0;
        if (strstr(req, "\r\n\r\n"))
            break;
    }
    if (!n)
        return;
    req[n] = 0;
    if (!strstr(req, "\r\n\r\n")) {
        err(fd, 400, "incomplete headers");
        return;
    }
    char method[8], target[1024];
    if (sscanf(req, "%7s %1023s", method, target) != 2) {
        err(fd, 400, "bad request");
        return;
    }
    for (const unsigned char *z = (const unsigned char *)target; *z; z++)
        if (*z <= 32 || *z == 127 || *z == '\\') {
            err(fd, 400, "invalid target");
            return;
        }
    char *q = strchr(target, '?');
    if (q)
        *q++ = 0;
    else
        q = "";
    int post = !strcmp(method, "POST");
    if (!post && strcmp(method, "GET")) {
        err(fd, 400, "method");
        return;
    }
    if (!G.token[0]) { /* anti DNS-rebinding: without a token only local Host names are served */
        char host[128] = "";
        hdr(req, "Host", host, sizeof host);
        char *colon = strrchr(host, ':');
        if (colon)
            *colon = 0;
        if (strcasecmp(host, "localhost") && strcmp(host, "127.0.0.1") && strcmp(host, G.bind)) {
            err(fd, 403, "host not allowed");
            return;
        }
    }
    if (!strncmp(target, "/api/", 5)) {
        if (G.token[0]) {
            char a[160] = "";
            int ok = 0;
            if (hdr(req, "Authorization", a, sizeof a) && !strncasecmp(a, "Bearer ", 7))
                ok = ct_eq(a + 7, G.token);
            if (!ok) {
                err(fd, 401, "bearer token required");
                return;
            }
        }
        char xr[32];
        if (post && (!hdr(req, "X-Requested-With", xr, sizeof xr) || (!G.token[0] && !loopback))) {
            err(fd, 403, "forbidden");
            return;
        }
        const char *ep = target + 5;
        Buf b = {0};
        const char *ct = "application/json";
        char v[256];
        pthread_mutex_lock(&mu);
        if (!post && !strcmp(ep, "summary"))
            api_summary(&b);
        else if (!post && !strcmp(ep, "series"))
            api_series(&b, qget(q, "n", v, sizeof v) ? atoi(v) : 60);
        else if (!post && !strcmp(ep, "alerts")) {
            int sev = 0, lim = 50;
            char s[16], qq[64] = "";
            if (qget(q, "sev", s, sizeof s))
                for (int i = 0; i < 4; i++)
                    if (!strcasecmp(s, SEVN[i]))
                        sev = i;
            if (qget(q, "limit", v, sizeof v))
                lim = atoi(v);
            if (lim < 1 || lim > ALERT_RING)
                lim = 50;
            qget(q, "q", qq, sizeof qq);
            api_alerts(&b, lim, sev, qq, 0);
        } else if (!post && !strcmp(ep, "export.csv")) {
            api_alerts(&b, ALERT_RING, 0, "", 1);
            ct = "text/csv";
        } else if (!post && !strcmp(ep, "hosts"))
            api_hosts(&b);
        else if (!post && !strcmp(ep, "ports"))
            api_ports(&b);
        else if (!post && !strcmp(ep, "flows"))
            api_flows(&b);
        else if (!post && !strcmp(ep, "rules"))
            api_rules(&b);
        else if (!post && !strcmp(ep, "logs"))
            api_logs(&b, qget(q, "n", v, sizeof v) ? atoi(v) : 100);
        else if (!post && !strcmp(ep, "report")) {
            api_report(&b);
            ct = "text/plain; charset=utf-8";
        } else if (post && !strcmp(ep, "rule")) {
            long idv, enabledv = -1, thresholdv = -1;
            int valid = qget(q, "id", v, sizeof v) && parse_long_strict(v, 0, R_COUNT - 1, &idv);
            if (valid && qget(q, "enabled", v, sizeof v))
                valid = parse_long_strict(v, 0, 1, &enabledv);
            if (valid && qget(q, "threshold", v, sizeof v))
                valid = parse_long_strict(v, 1, 999999, &thresholdv);
            if (!valid) {
                pthread_mutex_unlock(&mu);
                free(b.p);
                err(fd, 400, "invalid rule parameters");
                return;
            }
            int id = (int)idv;
            if (enabledv >= 0)
                rules[id].en = (int)enabledv;
            if (thresholdv >= 0) {
                rules[id].th = (unsigned)thresholdv;
                if (id == R_SCAN && rules[id].th > SCAN_CAP)
                    rules[id].th = SCAN_CAP;
            }
            bp(&b, save_config() ? "{\"ok\":true}" : "{\"error\":\"applied but not saved\"}");
        } else if (post && !strcmp(ep, "blacklist")) {
            char s[64];
            if (!qget(q, "ip", s, sizeof s) || !add_bl(s)) {
                bp(&b, "{\"error\":\"invalid or full blacklist\"}");
            } else {
                char path[320];
                snprintf(path, sizeof path, "%s/config/blacklist.txt", G.dir);
                FILE *f = fopen(path, "a");
                int saved = 0;
                if (f) {
                    int wr = fprintf(f, "%s\n", s);
                    int cl = fclose(f);
                    saved = wr >= 0 && cl == 0;
                }
                if (!saved)
                    bp(&b, "{\"error\":\"blacklist persistence failed; restart may lose this entry\"}");
                else
                    bp(&b, "{\"ok\":true}");
            }
        } else {
            pthread_mutex_unlock(&mu);
            err(fd, 404, "not found");
            return;
        }
        pthread_mutex_unlock(&mu);
        respond(fd, 200, ct, b.p ? b.p : "", b.n);
        free(b.p);
        return;
    }
    if (!strcmp(target, "/healthz")) {
        respond(fd, 200, "text/plain", "ok\n", 3);
        return;
    }
    if (!strcmp(target, "/"))
        snprintf(target, sizeof target, "/index.html");
    for (size_t i = 0; i < N_ASSETS; i++)
        if (!strcmp(target, ASSETS[i].path)) {
            respond(fd, 200, ASSETS[i].mime, (const char *)ASSETS[i].d, ASSETS[i].n);
            return;
        }
    err(fd, 404, "not found");
}
static int clients;
typedef struct {
    int fd, loopback;
} Conn;
static void *client_thread(void *arg) {
    Conn c = *(Conn *)arg;
    free(arg);
    handle(c.fd, c.loopback);
    close(c.fd);
    __atomic_sub_fetch(&clients, 1, __ATOMIC_SEQ_CST);
    return NULL;
}
static void *web_thread(void *arg) {
    (void)arg;
    while (running) {
        struct pollfd pf = {web_fd, POLLIN, 0};
        if (poll(&pf, 1, 500) <= 0)
            continue;
        struct sockaddr_in pa;
        socklen_t pl = sizeof pa;
        int c = accept(web_fd, (struct sockaddr *)&pa, &pl);
        if (c < 0)
            continue;
        struct timeval tv = {2, 0};
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        Conn *cn = malloc(sizeof *cn);
        pthread_t t;
        pthread_attr_t attr;
        if (!cn || __atomic_load_n(&clients, __ATOMIC_SEQ_CST) >= 32) {
            free(cn);
            close(c);
            continue;
        }
        cn->fd = c;
        cn->loopback = (ntohl(pa.sin_addr.s_addr) >> 24) == 127;
        __atomic_add_fetch(&clients, 1, __ATOMIC_SEQ_CST);
        pthread_attr_init(&attr);
        /* Bound per-connection stack use; requests are deliberately small. */
        pthread_attr_setstacksize(&attr, 256 * 1024);
        int pe = pthread_create(&t, &attr, client_thread, cn);
        pthread_attr_destroy(&attr);
        if (pe) {
            __atomic_sub_fetch(&clients, 1, __ATOMIC_SEQ_CST);
            free(cn);
            close(c);
        } else
            pthread_detach(t);
    }
    return NULL;
}
static int web_start(void) {
    web_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (web_fd < 0) {
        fprintf(stderr, "[ERROR] dashboard socket: %s\n", strerror(errno));
        return -1;
    }
    int one = 1;
    setsockopt(web_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)G.port);
    if (inet_pton(AF_INET, G.bind, &a.sin_addr) != 1) {
        fprintf(stderr, "[ERROR] bad bind address %s\n", G.bind);
        return -1;
    }
    if (bind(web_fd, (struct sockaddr *)&a, sizeof a) < 0 || listen(web_fd, 16) < 0) {
        fprintf(stderr, "[ERROR] dashboard %s:%d: %s\n", G.bind, G.port, strerror(errno));
        return -1;
    }
    return 0;
}
