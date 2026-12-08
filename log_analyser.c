/*
 * SERVER LOG ANALYSER  -  PPS Hackathon, A.Y. 2026-27
 * ---------------------------------------------------
 * Reads a web-server access log (Apache "common log" style):
 *
 *   192.168.1.10 - - [12/Mar/2026:10:15:32 +0530] "GET /index.html HTTP/1.1" 200 1234
 *
 * Features
 *   1) Read a log file (IP, time, request, status)
 *   2) Count requests by status code
 *   3) Top 10 IP addresses and top 10 pages
 *   4) Filter by date or by status
 *   5) Busiest hour
 *   6) Write a report to a text file
 *   +  Level up: IPs causing many 404 / 500 errors are highlighted in red
 *
 * Concepts used: file handling, string functions, dynamic array of structures,
 *                qsort, menu-driven interface, ANSI coloured tables.
 *
 * Compile :  gcc log_analyser.c -o log_analyser
 * Run     :  ./log_analyser server.log        (Windows: .\log_analyser.exe server.log)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#endif

/* ---------- ANSI colours ---------- */
#define RESET   "\033[0m"
#define BOLD    "\033[1m"
#define RED     "\033[1;31m"
#define GREEN   "\033[1;32m"
#define YELLOW  "\033[1;33m"
#define BLUE    "\033[1;34m"
#define MAGENTA "\033[1;35m"
#define CYAN    "\033[1;36m"
#define GREY    "\033[0;90m"

/* colours are used only on the screen, never inside the report file */
#define COL(fp, c) ((fp) == stdout ? (c) : "")

/* ---------- data structures ---------- */
typedef struct {
    char ip[46];
    char date[12];      /* DD/Mon/YYYY */
    char time[10];      /* HH:MM:SS    */
    int  hour;          /* 0-23        */
    char method[10];
    char page[256];
    int  status;
} LogEntry;

typedef struct {
    char key[256];
    int  count;
} Counter;

typedef struct {
    char ip[46];
    int  e404, e500, total;
} IpErr;

enum { BY_IP = 1, BY_PAGE = 2, BY_DATEHOUR = 3 };
enum { FILTER_DATE = 1, FILTER_STATUS = 2 };

/* ---------- globals ---------- */
static LogEntry *logs = NULL;       /* dynamic array of structures */
static int  logCount = 0;
static int  badLines = 0;
static char loadedFile[260] = "";
static int  threshold = 5;          /* 404 + 500 errors needed to flag an IP */

/* =====================================================================
 *  Small helpers
 * ===================================================================== */
static void enable_colors(void)
{
#ifdef _WIN32
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (GetConsoleMode(h, &mode))
        SetConsoleMode(h, mode | 0x0004);   /* ENABLE_VIRTUAL_TERMINAL_PROCESSING */
#endif
}

static void read_line(char *buf, int size)
{
    if (!fgets(buf, size, stdin)) { buf[0] = '\0'; return; }
    buf[strcspn(buf, "\r\n")] = '\0';
}

static void trim(char *s)
{
    int len = (int)strlen(s), start = 0;
    while (len > 0 && (isspace((unsigned char)s[len - 1]) || s[len - 1] == '"' || s[len - 1] == '\''))
        s[--len] = '\0';
    while (s[start] && (isspace((unsigned char)s[start]) || s[start] == '"' || s[start] == '\''))
        start++;
    if (start > 0) memmove(s, s + start, strlen(s + start) + 1);
}

static int ask_int(const char *prompt)
{
    char buf[64];
    int v;
    printf("%s", prompt);
    read_line(buf, sizeof buf);
    if (sscanf(buf, "%d", &v) != 1) return -1;
    return v;
}

static void pause_screen(void)
{
    printf("\n%sPress Enter to continue...%s", GREY, RESET);
    char buf[16];
    read_line(buf, sizeof buf);
}

static int icmp(const char *a, const char *b)   /* case-insensitive compare */
{
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 1;
        a++; b++;
    }
    return *a != *b;
}

static int need_data(void)
{
    if (logCount == 0) {
        printf("%sNo log loaded yet. Choose option 1 first.%s\n", YELLOW, RESET);
        return 0;
    }
    return 1;
}

static const char *status_text(int s)
{
    switch (s) {
        case 200: return "OK";
        case 201: return "Created";
        case 204: return "No Content";
        case 301: return "Moved Permanently";
        case 302: return "Found (Redirect)";
        case 304: return "Not Modified";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 408: return "Request Timeout";
        case 429: return "Too Many Requests";
        case 500: return "Internal Server Error";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        case 504: return "Gateway Timeout";
        default:
            if (s < 300) return "Success";
            if (s < 400) return "Redirection";
            if (s < 500) return "Client Error";
            return "Server Error";
    }
}

static const char *status_color(int s)
{
    if (s < 300) return GREEN;
    if (s < 400) return CYAN;
    if (s < 500) return YELLOW;
    return RED;
}

static void make_bar(char *buf, int width, int value, int max)
{
    int n = (max > 0) ? (int)((double)value / max * width + 0.5) : 0;
    if (value > 0 && n == 0) n = 1;
    int i;
    for (i = 0; i < width; i++) buf[i] = (i < n) ? '#' : ' ';
    buf[width] = '\0';
}

/* prints  +------+-----+----+  for the given column widths */
static void sep(FILE *fp, const int *w, int n)
{
    int i, j;
    fprintf(fp, "%s+", COL(fp, BLUE));
    for (i = 0; i < n; i++) {
        for (j = 0; j < w[i] + 2; j++) fputc('-', fp);
        fputc('+', fp);
    }
    fprintf(fp, "%s\n", COL(fp, RESET));
}

static void title(FILE *fp, const char *text)
{
    fprintf(fp, "\n%s=== %s ===%s\n", COL(fp, CYAN), text, COL(fp, RESET));
}

/* =====================================================================
 *  1) Reading the log file
 * ===================================================================== */
static int parse_line(const char *line, LogEntry *e)
{
    int i = 0, h, m, s;
    const char *p = line;

    /* IP: first token */
    while (*p && !isspace((unsigned char)*p) && i < (int)sizeof(e->ip) - 1)
        e->ip[i++] = *p++;
    e->ip[i] = '\0';
    if (i == 0) return 0;

    /* time: [DD/Mon/YYYY:HH:MM:SS +zzzz] */
    const char *lb = strchr(line, '[');
    const char *rb = lb ? strchr(lb, ']') : NULL;
    if (!rb || rb - lb < 21 || lb[12] != ':') return 0;
    strncpy(e->date, lb + 1, 11);
    e->date[11] = '\0';
    if (sscanf(lb + 13, "%2d:%2d:%2d", &h, &m, &s) != 3) return 0;
    if (h < 0 || h > 23) return 0;
    e->hour = h;
    snprintf(e->time, sizeof e->time, "%02d:%02d:%02d", h, m, s);

    /* request: "METHOD /page HTTP/1.1" */
    const char *q1 = strchr(rb, '"');
    const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
    if (!q2) return 0;
    char req[400];
    int len = (int)(q2 - q1 - 1);
    if (len <= 0 || len >= (int)sizeof req) return 0;
    strncpy(req, q1 + 1, len);
    req[len] = '\0';
    if (sscanf(req, "%9s %255s", e->method, e->page) != 2) return 0;
    char *qm = strchr(e->page, '?');           /* drop ?query=string */
    if (qm) *qm = '\0';

    /* status code */
    if (sscanf(q2 + 1, "%d", &e->status) != 1) return 0;
    if (e->status < 100 || e->status > 599) return 0;
    return 1;
}

static void load_file(const char *path)
{
    FILE *fp = fopen(path, "r");
    if (!fp) {
        printf("%sCannot open '%s'. Check the file name / folder.%s\n", RED, path, RESET);
        return;
    }
    free(logs);
    logs = NULL;
    logCount = 0;
    badLines = 0;

    int cap = 0;
    char line[2048];
    while (fgets(line, sizeof line, fp)) {
        if (line[strspn(line, " \t\r\n")] == '\0') continue;   /* blank line */
        LogEntry e;
        memset(&e, 0, sizeof e);
        if (!parse_line(line, &e)) { badLines++; continue; }
        if (logCount == cap) {                                 /* grow array */
            cap = cap ? cap * 2 : 256;
            LogEntry *tmp = realloc(logs, cap * sizeof(LogEntry));
            if (!tmp) { printf("%sOut of memory!%s\n", RED, RESET); break; }
            logs = tmp;
        }
        logs[logCount++] = e;
    }
    fclose(fp);

    strncpy(loadedFile, path, sizeof loadedFile - 1);
    loadedFile[sizeof loadedFile - 1] = '\0';
    printf("%sLoaded %d requests from '%s'%s", GREEN, logCount, path, RESET);
    if (badLines) printf("%s  (%d malformed lines skipped)%s", YELLOW, badLines, RESET);
    printf("\n");
}

/* =====================================================================
 *  Counting helpers
 * ===================================================================== */
static int cmp_counter(const void *a, const void *b)
{
    const Counter *x = a, *y = b;
    if (y->count != x->count) return y->count - x->count;
    return strcmp(x->key, y->key);
}

static Counter *build_counts(int mode, int *outN)
{
    Counter *arr = calloc(logCount, sizeof(Counter));
    int n = 0, i, j;
    if (!arr) { *outN = 0; return NULL; }

    for (i = 0; i < logCount; i++) {
        char key[256];
        if (mode == BY_IP)        snprintf(key, sizeof key, "%s", logs[i].ip);
        else if (mode == BY_PAGE) snprintf(key, sizeof key, "%s", logs[i].page);
        else                      snprintf(key, sizeof key, "%s %02d:00-%02d:59",
                                           logs[i].date, logs[i].hour, logs[i].hour);
        for (j = 0; j < n; j++)
            if (strcmp(arr[j].key, key) == 0) break;
        if (j == n) { strcpy(arr[n].key, key); n++; }
        arr[j].count++;
    }
    qsort(arr, n, sizeof(Counter), cmp_counter);
    *outN = n;
    return arr;
}

static void ip_error_count(const char *ip, int *e404, int *e500)
{
    int i;
    *e404 = *e500 = 0;
    for (i = 0; i < logCount; i++) {
        if (strcmp(logs[i].ip, ip) != 0) continue;
        if (logs[i].status == 404) (*e404)++;
        else if (logs[i].status == 500) (*e500)++;
    }
}

/* =====================================================================
 *  Report sections (work for both screen and file)
 * ===================================================================== */
static void print_summary(FILE *fp)
{
    int nIp, nPage, i, errors = 0;
    Counter *ips = build_counts(BY_IP, &nIp);
    Counter *pages = build_counts(BY_PAGE, &nPage);
    for (i = 0; i < logCount; i++)
        if (logs[i].status >= 400) errors++;

    title(fp, "SUMMARY");
    fprintf(fp, "  Log file        : %s\n", loadedFile);
    fprintf(fp, "  Total requests  : %d\n", logCount);
    fprintf(fp, "  Unique IPs      : %d\n", nIp);
    fprintf(fp, "  Unique pages    : %d\n", nPage);
    fprintf(fp, "  Period          : %s %s  ->  %s %s\n",
            logs[0].date, logs[0].time, logs[logCount - 1].date, logs[logCount - 1].time);
    fprintf(fp, "  Error requests  : %d (%.1f%%)  [status 400 and above]\n",
            errors, 100.0 * errors / logCount);
    if (badLines) fprintf(fp, "  Malformed lines : %d (skipped)\n", badLines);
    free(ips);
    free(pages);
}

static void print_status(FILE *fp)
{
    static int sc[600];
    int i, code, cls[6] = {0};
    int w[4] = {6, 22, 8, 22};
    memset(sc, 0, sizeof sc);
    for (i = 0; i < logCount; i++) {
        sc[logs[i].status]++;
        cls[logs[i].status / 100]++;
    }
    int max = 0;
    for (code = 100; code < 600; code++) if (sc[code] > max) max = sc[code];

    title(fp, "REQUESTS BY STATUS CODE");
    sep(fp, w, 4);
    fprintf(fp, "%s| %-6s | %-22s | %-8s | %-22s |%s\n", COL(fp, BOLD),
            "Status", "Meaning", "Count", "Share", COL(fp, RESET));
    sep(fp, w, 4);
    for (code = 100; code < 600; code++) {
        if (!sc[code]) continue;
        char bar[23];
        make_bar(bar, 22, sc[code], max);
        fprintf(fp, "%s| %-6d | %-22s | %-8d | %s |%s\n", COL(fp, status_color(code)),
                code, status_text(code), sc[code], bar, COL(fp, RESET));
    }
    sep(fp, w, 4);
    fprintf(fp, "  2xx Success: %d   3xx Redirect: %d   4xx Client error: %d   5xx Server error: %d\n",
            cls[2], cls[3], cls[4], cls[5]);
}

static void print_top(FILE *fp, int mode, int topN)
{
    int n, i;
    Counter *c = build_counts(mode, &n);
    if (!c) return;
    int show = n < topN ? n : topN;
    int max = n ? c[0].count : 0;

    if (mode == BY_IP) {
        int w[5] = {4, 17, 9, 13, 20};
        title(fp, "TOP 10 IP ADDRESSES");
        sep(fp, w, 5);
        fprintf(fp, "%s| %-4s | %-17s | %-9s | %-13s | %-20s |%s\n", COL(fp, BOLD),
                "Rank", "IP address", "Requests", "404/500 errs", "Share", COL(fp, RESET));
        sep(fp, w, 5);
        for (i = 0; i < show; i++) {
            int e404, e500;
            char bar[21];
            ip_error_count(c[i].key, &e404, &e500);
            make_bar(bar, 20, c[i].count, max);
            int flagged = (e404 + e500) >= threshold;
            fprintf(fp, "%s| %-4d | %-17s | %-9d | %-13d | %-20s |%s%s\n",
                    COL(fp, flagged ? RED : RESET), i + 1, c[i].key, c[i].count,
                    e404 + e500, bar, COL(fp, RESET), flagged ? "  <-- SUSPICIOUS" : "");
        }
        sep(fp, w, 5);
    } else {
        int w[5] = {4, 40, 9, 20};
        title(fp, "TOP 10 PAGES");
        sep(fp, w, 4);
        fprintf(fp, "%s| %-4s | %-40s | %-9s | %-20s |%s\n", COL(fp, BOLD),
                "Rank", "Page", "Requests", "Share", COL(fp, RESET));
        sep(fp, w, 4);
        for (i = 0; i < show; i++) {
            char bar[21];
            make_bar(bar, 20, c[i].count, max);
            fprintf(fp, "%s| %-4d | %-40.40s | %-9d | %-20s |%s\n", COL(fp, GREEN),
                    i + 1, c[i].key, c[i].count, bar, COL(fp, RESET));
        }
        sep(fp, w, 4);
    }
    free(c);
}

static void print_busiest(FILE *fp)
{
    int hourly[24] = {0}, i, best = 0, n;
    int w[3] = {13, 8, 30};
    for (i = 0; i < logCount; i++) hourly[logs[i].hour]++;
    for (i = 1; i < 24; i++) if (hourly[i] > hourly[best]) best = i;

    title(fp, "REQUESTS PER HOUR OF THE DAY");
    sep(fp, w, 3);
    fprintf(fp, "%s| %-13s | %-8s | %-30s |%s\n", COL(fp, BOLD), "Hour", "Requests", "Traffic", COL(fp, RESET));
    sep(fp, w, 3);
    for (i = 0; i < 24; i++) {
        char bar[31];
        make_bar(bar, 30, hourly[i], hourly[best]);
        fprintf(fp, "%s| %02d:00 - %02d:59 | %-8d | %-30s |%s\n",
                COL(fp, i == best ? RED : (hourly[i] ? RESET : GREY)),
                i, i, hourly[i], bar, COL(fp, RESET));
    }
    sep(fp, w, 3);
    fprintf(fp, "  %sBusiest hour of the day : %02d:00 - %02d:59  (%d requests)%s\n",
            COL(fp, RED), best, best, hourly[best], COL(fp, RESET));

    Counter *dh = build_counts(BY_DATEHOUR, &n);
    if (dh && n > 0)
        fprintf(fp, "  %sBusiest single hour     : %s  (%d requests)%s\n",
                COL(fp, RED), dh[0].key, dh[0].count, COL(fp, RESET));
    free(dh);
}

static int cmp_iperr(const void *a, const void *b)
{
    const IpErr *x = a, *y = b;
    int sx = x->e404 + x->e500, sy = y->e404 + y->e500;
    if (sy != sx) return sy - sx;
    return strcmp(x->ip, y->ip);
}

static void print_suspicious(FILE *fp)
{
    IpErr *arr = calloc(logCount, sizeof(IpErr));
    int n = 0, i, j, shown = 0;
    if (!arr) return;

    for (i = 0; i < logCount; i++) {
        for (j = 0; j < n; j++)
            if (strcmp(arr[j].ip, logs[i].ip) == 0) break;
        if (j == n) { strcpy(arr[n].ip, logs[i].ip); n++; }
        arr[j].total++;
        if (logs[i].status == 404) arr[j].e404++;
        else if (logs[i].status == 500) arr[j].e500++;
    }
    qsort(arr, n, sizeof(IpErr), cmp_iperr);

    int w[5] = {17, 8, 8, 8, 9};
    char head[80];
    snprintf(head, sizeof head, "SUSPICIOUS IPs (%d or more 404/500 errors)", threshold);
    title(fp, head);
    sep(fp, w, 5);
    fprintf(fp, "%s| %-17s | %-8s | %-8s | %-8s | %-9s |%s\n", COL(fp, BOLD),
            "IP address", "404s", "500s", "Errors", "Requests", COL(fp, RESET));
    sep(fp, w, 5);
    for (i = 0; i < n && shown < 15; i++) {
        int errs = arr[i].e404 + arr[i].e500;
        if (errs < threshold) break;
        fprintf(fp, "%s| %-17s | %-8d | %-8d | %-8d | %-9d |%s\n", COL(fp, RED),
                arr[i].ip, arr[i].e404, arr[i].e500, errs, arr[i].total, COL(fp, RESET));
        shown++;
    }
    sep(fp, w, 5);
    if (shown == 0)
        fprintf(fp, "  %sNo IP reached the threshold. Looks clean.%s\n", COL(fp, GREEN), COL(fp, RESET));
    else
        fprintf(fp, "  %s%d IP(s) flagged. Possible scanners / broken clients / attackers.%s\n",
                COL(fp, RED), shown, COL(fp, RESET));
    free(arr);
}

/* =====================================================================
 *  4) Filtering
 * ===================================================================== */
static int print_filtered(FILE *fp, int mode, const char *date, int status, int limit)
{
    int w[7] = {5, 15, 11, 8, 7, 34, 6};
    int i, total = 0, shown = 0;

    for (i = 0; i < logCount; i++)
        if ((mode == FILTER_DATE && icmp(logs[i].date, date) == 0) ||
            (mode == FILTER_STATUS && logs[i].status == status))
            total++;

    sep(fp, w, 7);
    fprintf(fp, "%s| %-5s | %-15s | %-11s | %-8s | %-7s | %-34s | %-6s |%s\n", COL(fp, BOLD),
            "No", "IP address", "Date", "Time", "Method", "Page", "Status", COL(fp, RESET));
    sep(fp, w, 7);
    for (i = 0; i < logCount; i++) {
        int match = (mode == FILTER_DATE && icmp(logs[i].date, date) == 0) ||
                    (mode == FILTER_STATUS && logs[i].status == status);
        if (!match) continue;
        if (limit > 0 && shown >= limit) break;
        shown++;
        fprintf(fp, "%s| %-5d | %-15s | %-11s | %-8s | %-7s | %-34.34s | %-6d |%s\n",
                COL(fp, status_color(logs[i].status)), shown, logs[i].ip, logs[i].date,
                logs[i].time, logs[i].method, logs[i].page, logs[i].status, COL(fp, RESET));
    }
    sep(fp, w, 7);
    fprintf(fp, "  %d matching request(s)", total);
    if (shown < total) fprintf(fp, " - showing first %d", shown);
    fprintf(fp, "\n");
    return total;
}

static void filter_menu(void)
{
    if (!need_data()) return;
    int mode = ask_int("\n  Filter by  1) Date   2) Status code  : ");
    char date[64] = "";
    int status = 0, total;

    if (mode == FILTER_DATE) {
        printf("  Enter date as DD/Mon/YYYY (e.g. %s): ", logs[0].date);
        read_line(date, sizeof date);
        trim(date);
        if (date[0] == '\0') { printf("%sNo date entered.%s\n", YELLOW, RESET); return; }
    } else if (mode == FILTER_STATUS) {
        status = ask_int("  Enter status code (e.g. 404): ");
        if (status < 100 || status > 599) { printf("%sInvalid status code.%s\n", YELLOW, RESET); return; }
    } else {
        printf("%sInvalid choice.%s\n", YELLOW, RESET);
        return;
    }

    title(stdout, mode == FILTER_DATE ? "FILTER BY DATE" : "FILTER BY STATUS");
    total = print_filtered(stdout, mode, date, status, 50);

    if (total > 0) {
        char ans[16];
        printf("\n  Save all %d matches to filtered_output.txt? (y/n): ", total);
        read_line(ans, sizeof ans);
        if (tolower((unsigned char)ans[0]) == 'y') {
            FILE *out = fopen("filtered_output.txt", "w");
            if (!out) { printf("%sCould not create file.%s\n", RED, RESET); return; }
            print_filtered(out, mode, date, status, 0);
            fclose(out);
            printf("%sSaved to filtered_output.txt%s\n", GREEN, RESET);
        }
    }
}

/* =====================================================================
 *  6) Report to text file
 * ===================================================================== */
static void write_report(void)
{
    if (!need_data()) return;
    char name[260];
    printf("\n  Report file name (Enter = report.txt): ");
    read_line(name, sizeof name);
    trim(name);
    if (name[0] == '\0') strcpy(name, "report.txt");

    FILE *fp = fopen(name, "w");
    if (!fp) { printf("%sCould not create '%s'.%s\n", RED, name, RESET); return; }

    time_t now = time(NULL);
    char stamp[64];
    strftime(stamp, sizeof stamp, "%d-%b-%Y %H:%M:%S", localtime(&now));

    fprintf(fp, "SERVER LOG ANALYSIS REPORT\n");
    fprintf(fp, "Generated on: %s\n", stamp);

    print_summary(fp);
    print_status(fp);
    print_top(fp, BY_IP, 10);
    print_top(fp, BY_PAGE, 10);
    print_busiest(fp);
    print_suspicious(fp);

    fprintf(fp, "\n--- End of report ---\n");
    fclose(fp);
    printf("%sReport written to '%s'%s\n", GREEN, name, RESET);
}

/* =====================================================================
 *  Menu
 * ===================================================================== */
static void banner(void)
{
    printf("\n%s", CYAN);
    printf("  +----------------------------------------------+\n");
    printf("  |            SERVER LOG ANALYSER               |\n");
    printf("  |       PPS Hackathon  -  A.Y. 2026-27         |\n");
    printf("  +----------------------------------------------+%s\n", RESET);
    if (logCount)
        printf("  %sLoaded: %s (%d requests)%s\n", GREEN, loadedFile, logCount, RESET);
    else
        printf("  %sNo log file loaded%s\n", YELLOW, RESET);
}

static void menu(void)
{
    banner();
    printf("\n");
    printf("   %s1%s  Load a log file\n", YELLOW, RESET);
    printf("   %s2%s  Summary + requests by status code\n", YELLOW, RESET);
    printf("   %s3%s  Top 10 IP addresses\n", YELLOW, RESET);
    printf("   %s4%s  Top 10 pages\n", YELLOW, RESET);
    printf("   %s5%s  Filter by date or status\n", YELLOW, RESET);
    printf("   %s6%s  Busiest hour\n", YELLOW, RESET);
    printf("   %s7%s  Suspicious IPs (many 404 / 500 errors)\n", YELLOW, RESET);
    printf("   %s8%s  Write report to a text file\n", YELLOW, RESET);
    printf("   %s9%s  Change suspicious-IP threshold (now %d)\n", YELLOW, RESET, threshold);
    printf("   %s0%s  Exit\n", YELLOW, RESET);
}

int main(int argc, char *argv[])
{
    enable_colors();
    if (argc > 1) load_file(argv[1]);

    int choice;
    do {
        menu();
        choice = ask_int("\n  Enter your choice: ");
        switch (choice) {
            case 1: {
                char path[260];
                printf("\n  Log file path (Enter = server.log): ");
                read_line(path, sizeof path);
                trim(path);
                if (path[0] == '\0') strcpy(path, "server.log");
                load_file(path);
                pause_screen();
                break;
            }
            case 2:
                if (need_data()) { print_summary(stdout); print_status(stdout); }
                pause_screen();
                break;
            case 3:
                if (need_data()) print_top(stdout, BY_IP, 10);
                pause_screen();
                break;
            case 4:
                if (need_data()) print_top(stdout, BY_PAGE, 10);
                pause_screen();
                break;
            case 5:
                filter_menu();
                pause_screen();
                break;
            case 6:
                if (need_data()) print_busiest(stdout);
                pause_screen();
                break;
            case 7:
                if (need_data()) print_suspicious(stdout);
                pause_screen();
                break;
            case 8:
                write_report();
                pause_screen();
                break;
            case 9: {
                int t = ask_int("\n  New threshold (number of 404/500 errors): ");
                if (t > 0) { threshold = t; printf("%sThreshold set to %d%s\n", GREEN, t, RESET); }
                else printf("%sInvalid number.%s\n", YELLOW, RESET);
                pause_screen();
                break;
            }
            case 0:
                printf("\n%sGoodbye!%s\n", GREEN, RESET);
                break;
            default:
                printf("%sInvalid choice, try again.%s\n", RED, RESET);
        }
    } while (choice != 0);

    free(logs);
    return 0;
}
