/*
 * lynx-srt-hub: one SRT port, many streams, many viewers, packets untouched.
 *
 * Part of Lynx-Edge (G8YTZ). Lynx-Edge starts it, writes its config file,
 * reads its log and statistics from stderr, and sends it commands on stdin.
 *
 *   viewers:     srt://HOST:PORT?streamid=read:gb3jt
 *   publishers:  srt://HOST:PORT?streamid=publish:gb3oo   (from allowed networks only)
 *   local feed:  a path with "udp PORT" takes Lynx-Edge's own stream as UDP
 *                datagrams on 127.0.0.1:PORT, with no SRT hop.
 *
 * Unlike a media server it never takes the transport stream apart: every
 * programme, the PSI/SI, the programme guide and the time go to every viewer
 * exactly as received.
 *
 * Config file, one setting per line:
 *   port 8890
 *   latency 500             milliseconds
 *   max_viewers 20          all streams together, 0 = no limit
 *   default gb3jt           the stream for a viewer who sends no stream ID (VLC)
 *   allow 127.0.0.1/32      networks that may publish (repeat the line)
 *   path gb3jt udp 10100 max 20
 *   path gb3oo max 10       a repeater's limit covers its programme streams
 *                           too (gb3oo-1, gb3oo-2): they count together
 *   rxport 9901             the receivers' port: every remote receiver calls it
 *                           as publish:NAME, with its own passphrase
 *   receiver rx-g4xyz passphrase SECRET max 5
 *                           a remote receiver: it calls the receivers' port with
 *                           its own passphrase, from anywhere, and viewers read
 *                           it on the shared port as read:rx-g4xyz. Nothing else
 *                           can publish to that stream. "port 9902" gives it a
 *                           port of its own instead, where any stream ID will do.
 *   place rx-g4xyz town Crystal%20Palace locator JO01AK tuner knucker
 *                           where a remote receiver is, %-encoded, for the
 *                           receivers' list below
 *   control 9930            the receivers' heartbeat and settings (UDP), so a
 *                           Lynx receiver that manages one can reach it
 *                           through the hub: neither end can be called.
 *
 * The receivers' list: a viewer's connection with the stream ID
 * "list:receivers" is sent JSON, one object per message, and no video:
 *   {"v":1,"n":2}         how many receivers follow
 *   {"name":"rx-g4xyz","town":"Crystal%20Palace","locator":"JO01AK",
 *    "live":true,"rx":"438.013 G4XYZ","tuner":"knucker"}
 * "tuner": minitiouner or picotuner (DVB-S/S2) or knucker (DVB-T/T2), empty if
 * it has never said. "live": sending now, and not known to be without a signal; "rx": frequency
 * and state from its last heartbeat, empty if that is old. The whole list is
 * sent again every second, as nothing makes good a last packet lost, until
 * the caller has them all and closes; the hub does after LIST_TTL seconds. Never an address
 * or anything about its Wi-Fi: anyone who can watch can ask. It is SRT, whose
 * handshake proves the caller's address, so it can't be bounced at others.
 *
 * Control port, plain UDP, one message per datagram. The first line says
 * what it is; the rest is passed on untouched:
 *   LXH1 status NAME | LXH1 quality NAME   a receiver's heartbeat. Taken only
 *        from the address that receiver's SRT (with its passphrase) comes
 *        from, and passed to every subscriber with this line kept.
 *   LXH1 sub NAME     a managing Lynx subscribing (again every few seconds:
 *        a subscription lapses after 30 s). Answered "LXH1 ok NAME", or
 *        "LXH1 no NAME" for a name the hub doesn't have.
 *   LXH1 cfg NAME     from a subscriber: the rest goes to the receiver, from
 *        this port, to the address its heartbeat came from. The receiver
 *        checks the signature itself: the hub never holds that key.
 *
 * stdin:  reload | kick ID | block ID (an hour) | unblock (all) | quit
 * stderr: log lines, and once a second one line "@stats {json}"
 *
 * Build: cc -O2 -o lynx-srt-hub lynx_srt_hub.c $(pkg-config --cflags --libs srt) -lpthread
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <srt/srt.h>
#include <srt/access_control.h>

#define MAX_PATHS 32
#define MAX_CONNS 512
#define MAX_ALLOW 32
#define MAX_RX    32                   /* remote receivers, each on its own port */
#define PASS_LEN  80                   /* SRT passphrase: 10 to 79 characters */
#define MAX_SUBS  4                    /* managing Lynx receivers per remote receiver */
#define SUB_TTL   30                   /* seconds a subscription lasts unless renewed */
#define LINE_LEN  96
#define WIFI_LEN  1024
#define UPD_LEN   320
#define FLT_LEN   400                  /* "FLT why": its tuner isn't working, %-encoded */
#define PAYLOAD   1316                 /* 7 TS packets, the SRT live default */
#define NAME_LEN  33
#define TOWN_LEN  128                  /* %-encoded */
#define LIST_TTL  5                    /* seconds a caller has to read the receivers' list */
#define MAX_LISTS 16                   /* callers reading it at once, and from one address */
#define LISTS_PER_IP 3
#define LIST_ID   "list:receivers"

enum { ROLE_READ = 1, ROLE_PUBLISH = 2, ROLE_LIST = 3 };

typedef struct {
    int used;
    char name[NAME_LEN];
    int max;                           /* viewers on this stream, 0 = no limit */
    int udp_port;                      /* 0: fed by an SRT publisher */
    int udp_fd;
    int publisher;                     /* conn index, or -1 */
    int rx;                            /* a remote receiver's stream: published only on its own port */
    char town[TOWN_LEN], locator[8], tuner[16];   /* a remote receiver's, for the receivers' list */
    time_t last_data;
    uint64_t bytes_in;
} Path;

typedef struct {
    int used;
    int id;
    SRTSOCKET s;
    int role;
    int path;
    char addr[64];
    uint32_t ip;
    char tok[33];                      /* a receiver's session token, from publish:NAME:TOKEN */
    time_t since;
    uint64_t dropped;                  /* packets skipped: the viewer's send buffer was full */
    uint64_t bytes;                    /* payload actually relayed to (or from) this connection */
} Conn;

typedef struct { uint32_t net, mask; } Allow;

/* A remote receiver's own listener. The passphrase is set on the listener,
 * so every connection to it inherits it and SRT refuses any caller without it. */
typedef struct { struct sockaddr_in addr; time_t seen; int sock; } Sub;
typedef struct {
    int used;
    char name[NAME_LEN];
    int port;
    char pass[PASS_LEN];
    SRTSOCKET ls;
    struct sockaddr_in ctl;            /* where its heartbeat comes from (through its NAT) */
    int ctl_sock, ctl_port;            /* the control socket it came in on, and that socket's port */
    time_t ctl_seen;
    /* A heartbeat with its name from somewhere its SRT isn't (carrier NAT,
     * and a receiver too old to carry its token): not believed for the page,
     * but a signed Update can still go there, so an old receiver behind such
     * a NAT is not stranded on old software (22 Dec 2026). */
    struct sockaddr_in stray;
    int stray_sock;
    time_t stray_seen;
    char stray_ver[LINE_LEN];
    char rx_line[LINE_LEN];            /* its last "RX1 ..." and "SITE ..." lines, for the web page */
    char site_line[LINE_LEN];
    char cfg_line[LINE_LEN], ver_line[LINE_LEN], tun_line[LINE_LEN], net_line[LINE_LEN];
    char upd_line[UPD_LEN];            /* "UPD at result msg": how its last Update went */
    char flt_line[FLT_LEN];            /* "FLT why", only while its tuner isn't working */
    char wifi_line[WIFI_LEN];          /* "WIFI v now have,have": its Wi-Fi networks, names %-encoded */
    char quality[LINE_LEN * 2];        /* its quality lines, joined with spaces */
    Sub subs[MAX_SUBS];
    uint64_t ctl_in, ctl_out;          /* control datagrams in from it, and passed back to it */
} Rx;
/* The control port, and the one it moved from: kept open until every
 * receiver has moved, so changing it on the web page strands nobody. A
 * reply goes out of the socket its request came in on (a NAT expects that). */
static int ctl_fd = -1, cfg_control = 0, ctl_fd_old = -1, cfg_control_old = 0;
static int cur_sock = -1, cur_port = 0;     /* the socket being read now */
static SRTSOCKET rx_listener = SRT_INVALID_SOCK;   /* the receivers' shared port */
static int cfg_rxport = 0;
static Rx rxs[MAX_RX];

static Path paths[MAX_PATHS];
static Conn conns[MAX_CONNS];
static Allow allow[MAX_ALLOW];

/* Blocked viewers (an address and until when), and recent refusals, so a
 * player that retries every second doesn't fill the log. */
#define MAX_BLOCK 64
#define MAX_QUIET 64
/* A receiver asking to join: "LXH1 join ID" from anyone, its body passed
 * up to Lynx-Edge as "@join {json}", and Lynx-Edge's answers sent back to
 * the address it came from. The hub keeps no secrets here: the receiver
 * and Lynx-Edge agree a key between them, and nothing joins until someone
 * approves it on the web page. */
#define MAX_JOIN     32
#define JOIN_PER_IP  4
#define JOIN_TTL     300
typedef struct { char id[17]; struct sockaddr_in addr; time_t seen, fwd; int sock; } Join;
static Join joins[MAX_JOIN];
typedef struct { uint32_t ip; time_t until; } Block;
typedef struct { uint32_t ip; int why; time_t at; } Quiet;
static Block blocks[MAX_BLOCK];
static Quiet quiet[MAX_QUIET];
static int n_allow;
static int cfg_port = 8890, cfg_latency = 500, cfg_max_viewers = 0;
static char cfg_default[NAME_LEN];
static const char *cfg_file;
static int next_id = 1;
static int eid = -1;
static SRTSOCKET listener = SRT_INVALID_SOCK;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static volatile sig_atomic_t stopping;

static void logf_(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

/* ------------------------------------------------------------ config */

static int valid_name(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n >= NAME_LEN)
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '-' || s[i] == '_'))
            return 0;
    return 1;
}

static int find_path(const char *name)
{
    for (int i = 0; i < MAX_PATHS; i++)
        if (paths[i].used && strcmp(paths[i].name, name) == 0)
            return i;
    return -1;
}

static int open_udp(int port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    int big = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) {
        logf_("cannot listen for the local feed on 127.0.0.1:%d: %s", port, strerror(errno));
        close(fd);
        return -1;
    }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    int ev = SRT_EPOLL_IN;
    srt_epoll_add_ssock(eid, fd, &ev);
    return fd;
}

static void close_conn(int c, const char *why)
{
    Conn *k = &conns[c];
    if (!k->used)
        return;
    if (k->role == ROLE_PUBLISH && k->path >= 0 && paths[k->path].publisher == c)
        paths[k->path].publisher = -1;
    srt_epoll_remove_usock(eid, k->s);
    srt_close(k->s);
    k->used = 0;
    if (k->role == ROLE_LIST)
        return;                        /* every Lynx asks every half hour: not worth a line */
    logf_("%s %s %s (%s)", k->addr, k->role == ROLE_PUBLISH ? "stopped publishing" : "left",
          k->path >= 0 ? paths[k->path].name : "?", why);
}

static void drop_path(int p)
{
    for (int c = 0; c < MAX_CONNS; c++)
        if (conns[c].used && conns[c].path == p)
            close_conn(c, "stream removed");
    if (paths[p].udp_fd >= 0) {
        srt_epoll_remove_ssock(eid, paths[p].udp_fd);
        close(paths[p].udp_fd);
    }
    paths[p].used = 0;
}

typedef struct { char name[NAME_LEN]; int port; char pass[PASS_LEN]; } RxWant;
static void sync_receivers(const RxWant *want, int n, int shared_port);
static void open_control(int port, int *fdp, int *cfgp);
static void open_rxport(int port, int shared_port);
static int find_rx(const char *name);

/* Printable, %-encoded text only: it goes into JSON as it is. */
static int plain_text(const char *s)
{
    for (; *s; s++)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9') || strchr("%-_.~", *s)))
            return 0;
    return 1;
}

/* Read the config file. On a reload, streams that remain keep their viewers. */
static int load_config(int first)
{
    FILE *f = fopen(cfg_file, "r");
    if (!f) {
        logf_("cannot read %s: %s", cfg_file, strerror(errno));
        return -1;
    }
    struct { char name[NAME_LEN]; int max, udp, rx; } want[MAX_PATHS];
    struct { char name[NAME_LEN], town[TOWN_LEN], locator[8], tuner[16]; } place[MAX_RX];
    int n_place = 0;
    RxWant want_rx[MAX_RX];
    int n_want = 0, n_want_rx = 0;
    int port = 8890, latency = 500, maxv = 0, control = 0, rxport = 0, control_old = 0;
    char def[NAME_LEN] = "";
    Allow al[MAX_ALLOW];
    int n_al = 0;
    char line[256];
    while (fgets(line, sizeof line, f)) {
        char *tok[16];
        int nt = 0;
        for (char *t = strtok(line, " \t\r\n"); t && nt < 16; t = strtok(NULL, " \t\r\n"))
            tok[nt++] = t;
        if (nt == 0 || tok[0][0] == '#')
            continue;
        if (!strcmp(tok[0], "port") && nt > 1)
            port = atoi(tok[1]);
        else if (!strcmp(tok[0], "latency") && nt > 1)
            latency = atoi(tok[1]);
        else if (!strcmp(tok[0], "max_viewers") && nt > 1)
            maxv = atoi(tok[1]);
        else if (!strcmp(tok[0], "control") && nt > 1)
            control = atoi(tok[1]);
        else if (!strcmp(tok[0], "control_old") && nt > 1)
            control_old = atoi(tok[1]);
        else if (!strcmp(tok[0], "rxport") && nt > 1)
            rxport = atoi(tok[1]);
        else if (!strcmp(tok[0], "default") && nt > 1 && valid_name(tok[1]))
            snprintf(def, sizeof def, "%s", tok[1]);
        else if (!strcmp(tok[0], "allow") && nt > 1 && n_al < MAX_ALLOW) {
            char buf[64];
            snprintf(buf, sizeof buf, "%s", tok[1]);
            int bits = 32;
            char *slash = strchr(buf, '/');
            if (slash) {
                *slash = 0;
                bits = atoi(slash + 1);
            }
            struct in_addr ia;
            if (inet_pton(AF_INET, buf, &ia) == 1 && bits >= 0 && bits <= 32) {
                uint32_t mask = bits ? htonl(0xFFFFFFFFu << (32 - bits)) : 0;
                al[n_al].net = ia.s_addr & mask;
                al[n_al].mask = mask;
                n_al++;
            } else
                logf_("config: ignoring allow %s", tok[1]);
        } else if (!strcmp(tok[0], "path") && nt > 1 && n_want < MAX_PATHS) {
            if (!valid_name(tok[1])) {
                logf_("config: ignoring stream name '%s'", tok[1]);
                continue;
            }
            memcpy(want[n_want].name, tok[1], strlen(tok[1]) + 1);
            want[n_want].max = 0;
            want[n_want].udp = 0;
            want[n_want].rx = 0;
            for (int i = 2; i + 1 < nt; i += 2) {
                if (!strcmp(tok[i], "max"))
                    want[n_want].max = atoi(tok[i + 1]);
                else if (!strcmp(tok[i], "udp"))
                    want[n_want].udp = atoi(tok[i + 1]);
            }
            n_want++;
        } else if (!strcmp(tok[0], "receiver") && nt > 1 && n_want < MAX_PATHS && n_want_rx < MAX_RX) {
            int rport = 0, rmax = 0;
            const char *pass = "";
            for (int i = 2; i + 1 < nt; i += 2) {
                if (!strcmp(tok[i], "port"))
                    rport = atoi(tok[i + 1]);
                else if (!strcmp(tok[i], "passphrase"))
                    pass = tok[i + 1];
                else if (!strcmp(tok[i], "max"))
                    rmax = atoi(tok[i + 1]);
            }
            if (!valid_name(tok[1]) || rport < 0 || rport > 65535 || strlen(pass) < 10 || strlen(pass) >= PASS_LEN) {
                logf_("config: ignoring receiver '%s' (it needs a name and a passphrase of 10 to 79 characters)", tok[1]);
                continue;
            }
            memcpy(want[n_want].name, tok[1], strlen(tok[1]) + 1);
            want[n_want].max = rmax;
            want[n_want].udp = 0;
            want[n_want].rx = 1;
            n_want++;
            memcpy(want_rx[n_want_rx].name, tok[1], strlen(tok[1]) + 1);
            want_rx[n_want_rx].port = rport;
            memcpy(want_rx[n_want_rx].pass, pass, strlen(pass) + 1);
            n_want_rx++;
        } else if (!strcmp(tok[0], "place") && nt > 1 && n_place < MAX_RX && valid_name(tok[1])) {
            memset(&place[n_place], 0, sizeof place[n_place]);
            memcpy(place[n_place].name, tok[1], strlen(tok[1]) + 1);
            for (int i = 2; i + 1 < nt; i += 2) {
                if (!plain_text(tok[i + 1]))
                    continue;
                if (!strcmp(tok[i], "town") && strlen(tok[i + 1]) < TOWN_LEN)
                    memcpy(place[n_place].town, tok[i + 1], strlen(tok[i + 1]) + 1);
                else if (!strcmp(tok[i], "locator") && strlen(tok[i + 1]) < sizeof place[0].locator)
                    memcpy(place[n_place].locator, tok[i + 1], strlen(tok[i + 1]) + 1);
                else if (!strcmp(tok[i], "tuner") && strlen(tok[i + 1]) < sizeof place[0].tuner)
                    memcpy(place[n_place].tuner, tok[i + 1], strlen(tok[i + 1]) + 1);
            }
            n_place++;
        }
    }
    fclose(f);

    if (!first && (port != cfg_port || latency != cfg_latency))
        logf_("port or latency changed: takes effect when the hub restarts");
    if (first) {
        cfg_port = port;
        cfg_latency = latency;
    }
    cfg_max_viewers = maxv;
    snprintf(cfg_default, sizeof cfg_default, "%s", def);
    memcpy(allow, al, sizeof al);
    n_allow = n_al;

    for (int p = 0; p < MAX_PATHS; p++) {
        if (!paths[p].used)
            continue;
        int keep = 0;
        for (int w = 0; w < n_want; w++)
            if (!strcmp(want[w].name, paths[p].name))
                keep = 1;
        if (!keep)
            drop_path(p);
    }
    for (int w = 0; w < n_want; w++) {
        int p = find_path(want[w].name);
        if (p < 0) {
            for (p = 0; p < MAX_PATHS && paths[p].used; p++)
                ;
            if (p == MAX_PATHS)
                break;
            memset(&paths[p], 0, sizeof paths[p]);
            paths[p].used = 1;
            paths[p].udp_fd = -1;
            paths[p].publisher = -1;
            memcpy(paths[p].name, want[w].name, NAME_LEN);
        }
        paths[p].max = want[w].max;
        if (want[w].rx && !paths[p].rx && paths[p].publisher >= 0)
            close_conn(paths[p].publisher, "stream now taken from a receiver's own port");
        paths[p].rx = want[w].rx;
        paths[p].town[0] = paths[p].locator[0] = paths[p].tuner[0] = 0;
        for (int i = 0; i < n_place; i++)
            if (!strcmp(place[i].name, paths[p].name)) {
                memcpy(paths[p].town, place[i].town, TOWN_LEN);
                memcpy(paths[p].locator, place[i].locator, sizeof paths[p].locator);
                memcpy(paths[p].tuner, place[i].tuner, sizeof paths[p].tuner);
            }
        if (paths[p].udp_port != want[w].udp) {
            if (paths[p].udp_fd >= 0) {
                srt_epoll_remove_ssock(eid, paths[p].udp_fd);
                close(paths[p].udp_fd);
                paths[p].udp_fd = -1;
            }
            if (paths[p].publisher >= 0)
                close_conn(paths[p].publisher, "stream now fed locally");
            paths[p].udp_port = want[w].udp;
            if (want[w].udp > 0)
                paths[p].udp_fd = open_udp(want[w].udp);
        }
    }
    sync_receivers(want_rx, n_want_rx, port);
    open_control(control, &ctl_fd, &cfg_control);
    open_control(control_old != control ? control_old : 0, &ctl_fd_old, &cfg_control_old);
    open_rxport(rxport, port);
    return 0;
}

/* ------------------------------------------------------------ admission */

static int viewers_on(int p)
{
    int n = 0;
    for (int c = 0; c < MAX_CONNS; c++)
        if (conns[c].used && conns[c].role == ROLE_READ && (p < 0 || conns[c].path == p))
            n++;
    return n;
}

/* A repeater's streams: gb3oo, and one per programme, gb3oo-1, gb3oo-2. Its
 * limit ("path gb3oo max 20") counts them together (Justin, 7 Dec 2026: 30
 * in all, 20 on each repeater), so a viewer of one programme counts too. */
static size_t family_len(const char *name)
{
    size_t n = strlen(name), i = n;
    while (i > 0 && name[i - 1] >= '0' && name[i - 1] <= '9')
        i--;
    return (i < n && i > 1 && name[i - 1] == '-') ? i - 1 : n;
}

static int same_family(int a, int b)
{
    size_t la = family_len(paths[a].name), lb = family_len(paths[b].name);
    return la == lb && !strncmp(paths[a].name, paths[b].name, la);
}

static int family_root(int p)
{
    for (int q = 0; q < MAX_PATHS; q++)
        if (paths[q].name[0] && same_family(p, q) && strlen(paths[q].name) == family_len(paths[q].name))
            return q;
    return -1;
}

static int viewers_in_family(int p)
{
    int n = 0;
    for (int c = 0; c < MAX_CONNS; c++)
        if (conns[c].used && conns[c].role == ROLE_READ && conns[c].path >= 0 && same_family(conns[c].path, p))
            n++;
    return n;
}

/* Full for one more viewer: the repeater's limit over all its streams, or
 * else this stream's own. */
static int stream_full(int p)
{
    int r = family_root(p);
    if (r >= 0 && paths[r].max)
        return viewers_in_family(p) >= paths[r].max;
    return paths[p].max && viewers_on(p) >= paths[p].max;
}

static int set_name(char *name, const char *src)
{
    if (strlen(src) >= NAME_LEN)
        return -1;                     /* too long: never truncate into another stream's name */
    memcpy(name, src, strlen(src) + 1);
    return 0;
}

/* "read:gb3jt", "publish:gb3oo", "read:gb3jt:user:pass", "#!::r=gb3jt,m=publish",
 * "gb3jt", or nothing (the default stream). Returns 0, or an SRT_REJX code. */
static int parse_streamid(const char *sid, int *role, char *name)
{
    *role = ROLE_READ;
    name[0] = 0;
    if (!sid || !*sid) {
        if (!cfg_default[0])
            return SRT_REJX_BAD_REQUEST;
        snprintf(name, NAME_LEN, "%s", cfg_default);
        return 0;
    }
    char buf[512];
    snprintf(buf, sizeof buf, "%s", sid);
    if (!strncmp(buf, "#!::", 4)) {
        for (char *kv = strtok(buf + 4, ","); kv; kv = strtok(NULL, ",")) {
            char *eq = strchr(kv, '=');
            if (!eq)
                continue;
            *eq = 0;
            if (!strcmp(kv, "r") && set_name(name, eq + 1))
                return SRT_REJX_BAD_REQUEST;
            else if (!strcmp(kv, "m")) {
                if (!strcmp(eq + 1, "publish"))
                    *role = ROLE_PUBLISH;
                else if (strcmp(eq + 1, "request"))
                    return SRT_REJX_BAD_MODE;
            }
        }
    } else {
        char *colon = strchr(buf, ':');
        if (colon) {
            *colon = 0;
            if (!strcmp(buf, "publish"))
                *role = ROLE_PUBLISH;
            else if (strcmp(buf, "read"))
                return SRT_REJX_BAD_MODE;
            char *rest = colon + 1, *end = strchr(rest, ':');
            if (end)
                *end = 0;
            if (set_name(name, rest))
                return SRT_REJX_BAD_REQUEST;
        } else if (set_name(name, buf))
            return SRT_REJX_BAD_REQUEST;
    }
    return valid_name(name) ? 0 : SRT_REJX_BAD_REQUEST;
}

static int allowed_to_publish(const struct sockaddr *sa)
{
    if (sa->sa_family != AF_INET)
        return 0;
    uint32_t ip = ((const struct sockaddr_in *)sa)->sin_addr.s_addr;
    for (int i = 0; i < n_allow; i++)
        if ((ip & allow[i].mask) == allow[i].net)
            return 1;
    return 0;
}

static uint32_t ip_of(const struct sockaddr *sa)
{
    return sa->sa_family == AF_INET ? ((const struct sockaddr_in *)sa)->sin_addr.s_addr : 0;
}

static int blocked(uint32_t ip)
{
    time_t now = time(NULL);
    for (int i = 0; i < MAX_BLOCK; i++)
        if (blocks[i].ip == ip && blocks[i].until > now)
            return 1;
    return 0;
}

static void block_ip(uint32_t ip, int seconds)
{
    int slot = 0;
    time_t now = time(NULL);
    for (int i = 0; i < MAX_BLOCK; i++) {
        if (blocks[i].ip == ip || blocks[i].until <= now) {
            slot = i;
            break;
        }
        if (blocks[i].until < blocks[slot].until)
            slot = i;
    }
    blocks[slot].ip = ip;
    blocks[slot].until = now + seconds;
}

/* Log a refusal once a minute per address and reason. */
static int should_log(uint32_t ip, int why)
{
    time_t now = time(NULL);
    int oldest = 0;
    for (int i = 0; i < MAX_QUIET; i++) {
        if (quiet[i].ip == ip && quiet[i].why == why) {
            if (now - quiet[i].at < 60)
                return 0;
            quiet[i].at = now;
            return 1;
        }
        if (quiet[i].at < quiet[oldest].at)
            oldest = i;
    }
    quiet[oldest].ip = ip;
    quiet[oldest].why = why;
    quiet[oldest].at = now;
    return 1;
}

static void addr_str(const struct sockaddr *sa, char *out, size_t n)
{
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)sa;
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &a->sin_addr, ip, sizeof ip);
        snprintf(out, n, "%s:%d", ip, ntohs(a->sin_port));
    } else
        snprintf(out, n, "?");
}

/* ------------------------------------------------------------ the receivers' list */

/* Capped, so asking for the list can't use up the viewers' places. */
static int lists_full(uint32_t ip)
{
    int n = 0, same = 0;
    for (int c = 0; c < MAX_CONNS; c++)
        if (conns[c].used && conns[c].role == ROLE_LIST) {
            n++;
            same += conns[c].ip == ip;
        }
    return n >= MAX_LISTS || same >= LISTS_PER_IP;
}

/* Its last heartbeat, if heard lately, without the "RX1 ": "438.013 G4XYZ",
 * "438.013 LOCKED", "438.013 search". */
static const char *rx_now(const Path *p, time_t now)
{
    int r = find_rx(p->name);
    if (r < 0 || !rxs[r].ctl_seen || now - rxs[r].ctl_seen > 30 || strncmp(rxs[r].rx_line, "RX1 ", 4))
        return "";
    return rxs[r].rx_line + 4;
}

/* Sending, unless its heartbeat says there is no lock behind it, or that
 * its tuner isn't working. */
static int rx_live(const Path *p, const char *rx, time_t now)
{
    int r = find_rx(p->name);
    if (p->publisher < 0 || !p->last_data || now - p->last_data > 3)
        return 0;
    if (*rx && r >= 0 && rxs[r].flt_line[0])
        return 0;
    const char *w = strchr(rx, ' ');
    if (!w)
        return 1;                      /* no heartbeat to say otherwise */
    char word[16] = "";
    sscanf(w, " %15s", word);
    return strcasecmp(word, "search") && strcasecmp(word, "lost") && strcasecmp(word, "header");
}

/* Its tuner: as its heartbeat says ("TUN knucker"), or what Lynx-Edge has
 * noted, as one that is off, or a hub just restarted, hasn't said. */
static void rx_tuner(const Path *p, char out[16])
{
    int r = find_rx(p->name);
    out[0] = 0;
    if (r >= 0)
        sscanf(rxs[r].tun_line, "TUN %15[a-z]", out);
    if (!out[0])
        memcpy(out, p->tuner, sizeof p->tuner);
}

static void send_list(SRTSOCKET s)
{
    char out[PAYLOAD];
    int n = 0;
    time_t now = time(NULL);
    for (int p = 0; p < MAX_PATHS; p++)
        n += paths[p].used && paths[p].rx;
    int len = snprintf(out, sizeof out, "{\"v\":1,\"n\":%d}", n);
    srt_sendmsg2(s, out, len, NULL);
    for (int p = 0; p < MAX_PATHS; p++) {
        if (!paths[p].used || !paths[p].rx)
            continue;
        const char *rx = rx_now(&paths[p], now);
        char tuner[16];
        rx_tuner(&paths[p], tuner);
        len = snprintf(out, sizeof out, "{\"name\":\"%s\",\"town\":\"%s\",\"locator\":\"%s\",\"live\":%s,\"rx\":\"%s\",\"tuner\":\"%s\"}",
                       paths[p].name, paths[p].town, paths[p].locator,
                       rx_live(&paths[p], rx, now) ? "true" : "false", rx, tuner);
        srt_sendmsg2(s, out, len, NULL);
    }
}

/* Runs on SRT's thread, before the handshake completes: refuse early, with a reason. */
static int on_listen(void *opaq, SRTSOCKET ns, int hsv, const struct sockaddr *peer, const char *sid)
{
    (void)opaq;
    (void)hsv;
    int role, rc;
    char name[NAME_LEN], who[64];
    addr_str(peer, who, sizeof who);
    pthread_mutex_lock(&mu);
    if (sid && !strcmp(sid, LIST_ID)) {
        rc = blocked(ip_of(peer)) ? SRT_REJX_FORBIDDEN : lists_full(ip_of(peer)) ? SRT_REJX_OVERLOAD : 0;
        pthread_mutex_unlock(&mu);
        if (rc)
            srt_setrejectreason(ns, rc);
        return rc ? -1 : 0;
    }
    rc = parse_streamid(sid, &role, name);
    int p = rc ? -1 : find_path(name);
    if (!rc && p < 0)
        rc = SRT_REJX_NOTFOUND;
    if (!rc && role == ROLE_PUBLISH) {
        if (!allowed_to_publish(peer))
            rc = SRT_REJX_FORBIDDEN;
        else if (paths[p].rx)
            rc = SRT_REJX_CONFLICT + 1000;   /* a receiver's stream: only on its own port */
        else if (paths[p].udp_port)
            rc = SRT_REJX_CONFLICT;       /* fed locally */
        else if (paths[p].publisher >= 0 && time(NULL) - paths[p].last_data < 3)
            rc = SRT_REJX_CONFLICT;       /* someone is already publishing */
    }
    if (!rc && role == ROLE_READ) {
        if (blocked(ip_of(peer)))
            rc = SRT_REJX_FORBIDDEN + 1000;   /* viewers only: a block never stops a source */
        else if (stream_full(p))
            rc = SRT_REJX_OVERLOAD;
        else if (cfg_max_viewers && viewers_on(-1) >= cfg_max_viewers)
            rc = SRT_REJX_OVERLOAD;
    }
    int say = rc && should_log(ip_of(peer), rc);
    pthread_mutex_unlock(&mu);
    if (rc) {
        const char *why = rc == SRT_REJX_FORBIDDEN + 1000 ? "blocked from the web page"
                        : rc == SRT_REJX_CONFLICT + 1000 ? "a receiver's stream comes in only on its own port"
                        : rc == SRT_REJX_NOTFOUND ? "no such stream"
                        : rc == SRT_REJX_FORBIDDEN ? "not allowed to publish from there"
                        : rc == SRT_REJX_CONFLICT ? "stream already has a source"
                        : rc == SRT_REJX_OVERLOAD ? "viewer limit reached"
                        : "bad stream ID";
        if (say)
            logf_("refused %s, stream ID '%s': %s", who, sid ? sid : "", why);
        srt_setrejectreason(ns, rc > 2000 ? SRT_REJX_FORBIDDEN : rc);
        return -1;
    }
    return 0;
}

/* A connection on the shared port (rx < 0), or on remote receiver rx's own
 * port, where it can only be that receiver publishing. */
static void accept_one(SRTSOCKET from, int rx)
{
    struct sockaddr_storage sa;
    int len = sizeof sa;
    SRTSOCKET s = srt_accept(from, (struct sockaddr *)&sa, &len);
    if (s == SRT_INVALID_SOCK)
        return;
    int role = ROLE_PUBLISH, p;
    char name[NAME_LEN], tok[33] = "";
    if (rx >= 0)
        p = rxs[rx].used ? find_path(rxs[rx].name) : -1;
    else if (from == rx_listener) {
        char sid[513] = "";
        int sl = sizeof sid - 1, rl;
        srt_getsockflag(s, SRTO_STREAMID, sid, &sl);
        sid[sl > 0 ? sl : 0] = 0;
        p = parse_streamid(sid, &rl, name) || find_rx(name) < 0 ? -1 : find_path(name);
        /* "publish:NAME:TOKEN": the token its heartbeat carries, so the
         * heartbeat is taken from wherever it comes: behind a carrier NAT
         * (Starlink) the heartbeat and the SRT can leave from different
         * public addresses (22 Dec 2026). Only from a connection that
         * passed the passphrase, as this one has. */
        const char *t = strchr(sid, ':');
        t = t ? strchr(t + 1, ':') : NULL;
        if (t) {
            size_t n = 0;
            for (t++; n < sizeof tok - 1 && ((t[n] >= '0' && t[n] <= '9') || (t[n] >= 'a' && t[n] <= 'f')); n++)
                tok[n] = t[n];
            if (n < 16 || t[n])
                n = 0;                 /* not a token: 16 to 32 hex digits, nothing after */
            tok[n] = 0;
        }
    } else {
        char sid[513] = "";
        int sl = sizeof sid - 1;
        srt_getsockflag(s, SRTO_STREAMID, sid, &sl);
        sid[sl > 0 ? sl : 0] = 0;
        if (!strcmp(sid, LIST_ID)) {
            role = ROLE_LIST;
            p = -1;
        } else
            p = parse_streamid(sid, &role, name) ? -1 : find_path(name);
    }
    int c;
    for (c = 0; c < MAX_CONNS && conns[c].used; c++)
        ;
    if ((p < 0 && role != ROLE_LIST) || c == MAX_CONNS ||
        (role == ROLE_LIST && lists_full(ip_of((struct sockaddr *)&sa)))) {   /* several at once can pass on_listen */
        srt_close(s);
        return;
    }
    if (role == ROLE_PUBLISH && paths[p].publisher >= 0)
        close_conn(paths[p].publisher, "replaced by a new source");
    int no = 0;
    srt_setsockflag(s, SRTO_SNDSYN, &no, sizeof no);
    srt_setsockflag(s, SRTO_RCVSYN, &no, sizeof no);
    Conn *k = &conns[c];
    memset(k, 0, sizeof *k);
    k->used = 1;
    k->id = next_id++;
    k->s = s;
    k->role = role;
    k->path = p;
    k->since = time(NULL);
    addr_str((struct sockaddr *)&sa, k->addr, sizeof k->addr);
    k->ip = ip_of((struct sockaddr *)&sa);
    memcpy(k->tok, tok, sizeof k->tok);
    int ev = SRT_EPOLL_IN | SRT_EPOLL_ERR;
    srt_epoll_add_usock(eid, s, &ev);
    if (role == ROLE_PUBLISH) {
        paths[p].publisher = c;
        paths[p].last_data = time(NULL);
    }
    if (role == ROLE_LIST)
        return;                        /* the once-a-second round sends it */
    logf_("%s %s %s", k->addr, role == ROLE_PUBLISH ? "publishing to" : "watching", paths[p].name);
}

/* A remote receiver calling its own port: whatever its stream ID, it can only
 * publish its own stream. SRT itself refuses a caller without the passphrase. */
static int on_listen_rx(void *opaq, SRTSOCKET ns, int hsv, const struct sockaddr *peer, const char *sid)
{
    (void)hsv;
    (void)sid;
    int r = (int)(intptr_t)opaq, rc = 0;
    char who[64], name[NAME_LEN] = "?";
    addr_str(peer, who, sizeof who);
    pthread_mutex_lock(&mu);
    int p = (r >= 0 && r < MAX_RX && rxs[r].used) ? find_path(rxs[r].name) : -1;
    if (p < 0)
        rc = SRT_REJX_NOTFOUND;
    else {
        snprintf(name, sizeof name, "%s", paths[p].name);
        if (paths[p].publisher >= 0 && time(NULL) - paths[p].last_data < 3)
            rc = SRT_REJX_CONFLICT;
    }
    int say = rc && should_log(ip_of(peer), rc);
    pthread_mutex_unlock(&mu);
    if (rc) {
        if (say)
            logf_("refused %s on receiver %s's port: %s", who, name,
                  rc == SRT_REJX_CONFLICT ? "the receiver is already connected" : "no such receiver");
        srt_setrejectreason(ns, rc);
        return -1;
    }
    return 0;
}

/* The receivers' shared port: the stream ID names the receiver, and that
 * receiver's passphrase is set on this one connection, so SRT checks it
 * before anything is accepted. */
static int on_listen_rxs(void *opaq, SRTSOCKET ns, int hsv, const struct sockaddr *peer, const char *sid)
{
    (void)opaq;
    (void)hsv;
    int role, rc = 0;
    char name[NAME_LEN] = "", who[64];
    addr_str(peer, who, sizeof who);
    pthread_mutex_lock(&mu);
    int r = -1, p = -1;
    if (parse_streamid(sid, &role, name) || role != ROLE_PUBLISH)
        rc = SRT_REJX_BAD_REQUEST;
    else if ((r = find_rx(name)) < 0 || rxs[r].port || (p = find_path(name)) < 0)
        rc = SRT_REJX_NOTFOUND;            /* not a receiver, or one with a port of its own */
    else if (paths[p].publisher >= 0 && time(NULL) - paths[p].last_data < 3)
        rc = SRT_REJX_CONFLICT;
    else if (srt_setsockflag(ns, SRTO_PASSPHRASE, rxs[r].pass, (int)strlen(rxs[r].pass)) == SRT_ERROR)
        rc = SRT_REJX_FALLBACK;
    int say = rc && should_log(ip_of(peer), rc);
    pthread_mutex_unlock(&mu);
    if (rc) {
        if (say)
            logf_("refused %s on the receivers' port, stream ID '%s': %s", who, sid ? sid : "",
                  rc == SRT_REJX_CONFLICT ? "the receiver is already connected"
                  : rc == SRT_REJX_NOTFOUND ? "no such receiver" : "it must be publish:NAME");
        srt_setrejectreason(ns, rc);
        return -1;
    }
    return 0;
}

static SRTSOCKET make_listener(int port, const char *pass, srt_listen_callback_fn *cb, void *opaq)
{
    SRTSOCKET ls = srt_create_socket();
    int yes = 1, no = 0, live = SRTT_LIVE, lat = cfg_latency;
    srt_setsockflag(ls, SRTO_TRANSTYPE, &live, sizeof live);
    srt_setsockflag(ls, SRTO_LATENCY, &lat, sizeof lat);
    srt_setsockflag(ls, SRTO_RCVSYN, &no, sizeof no);
    srt_setsockflag(ls, SRTO_REUSEADDR, &yes, sizeof yes);
    if (pass && *pass && srt_setsockflag(ls, SRTO_PASSPHRASE, pass, (int)strlen(pass)) == SRT_ERROR) {
        logf_("port %d: the passphrase was refused: %s", port, srt_getlasterror_str());
        srt_close(ls);
        return SRT_INVALID_SOCK;
    }
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (srt_bind(ls, (struct sockaddr *)&a, sizeof a) == SRT_ERROR) {
        logf_("cannot use port %d: %s", port, srt_getlasterror_str());
        srt_close(ls);
        return SRT_INVALID_SOCK;
    }
    srt_listen_callback(ls, cb, opaq);
    if (srt_listen(ls, 64) == SRT_ERROR) {
        logf_("cannot listen on port %d: %s", port, srt_getlasterror_str());
        srt_close(ls);
        return SRT_INVALID_SOCK;
    }
    int ev = SRT_EPOLL_IN | SRT_EPOLL_ERR;
    srt_epoll_add_usock(eid, ls, &ev);
    return ls;
}

static void close_rx(int r, const char *why)
{
    int p = find_path(rxs[r].name);
    if (p >= 0 && paths[p].publisher >= 0)
        close_conn(paths[p].publisher, why);
    if (rxs[r].ls != SRT_INVALID_SOCK) {
        srt_epoll_remove_usock(eid, rxs[r].ls);
        srt_close(rxs[r].ls);
    }
    rxs[r].used = 0;
}

/* Open, keep or close each receiver's port to match the config. A receiver
 * whose port and passphrase are unchanged stays connected through a reload. */
static void sync_receivers(const RxWant *want, int n, int shared_port)
{
    for (int r = 0; r < MAX_RX; r++) {
        if (!rxs[r].used)
            continue;
        int keep = 0;
        for (int w = 0; w < n; w++)
            if (!strcmp(want[w].name, rxs[r].name) && want[w].port == rxs[r].port && !strcmp(want[w].pass, rxs[r].pass))
                keep = 1;
        if (!keep)
            close_rx(r, "receiver's port or passphrase changed");
    }
    for (int w = 0; w < n; w++) {
        int r, dup = 0;
        for (r = 0; r < MAX_RX; r++)
            if (rxs[r].used && !strcmp(rxs[r].name, want[w].name))
                break;
        if (r < MAX_RX)
            continue;                  /* already listening */
        for (int q = 0; q < MAX_RX; q++)
            if (rxs[q].used && want[w].port && rxs[q].port == want[w].port)
                dup = 1;
        if (want[w].port && (dup || want[w].port == shared_port)) {
            logf_("receiver %s: port %d is already in use on the hub", want[w].name, want[w].port);
            continue;
        }
        for (r = 0; r < MAX_RX && rxs[r].used; r++)
            ;
        if (r == MAX_RX)
            break;
        SRTSOCKET ls = SRT_INVALID_SOCK;
        if (want[w].port) {
            ls = make_listener(want[w].port, want[w].pass, on_listen_rx, (void *)(intptr_t)r);
            if (ls == SRT_INVALID_SOCK)
                continue;
        }
        memset(&rxs[r], 0, sizeof rxs[r]);
        rxs[r].used = 1;
        rxs[r].ls = ls;
        rxs[r].port = want[w].port;
        memcpy(rxs[r].name, want[w].name, NAME_LEN);
        memcpy(rxs[r].pass, want[w].pass, PASS_LEN);
        if (rxs[r].port)
            logf_("receiver %s: listening on :%d", rxs[r].name, rxs[r].port);
    }
}

/* ------------------------------------------------------------ control */

static void open_rxport(int port, int shared_port)
{
    if (port == cfg_rxport && (port == 0 || rx_listener != SRT_INVALID_SOCK))
        return;
    if (rx_listener != SRT_INVALID_SOCK) {
        srt_epoll_remove_usock(eid, rx_listener);
        srt_close(rx_listener);
        rx_listener = SRT_INVALID_SOCK;
    }
    cfg_rxport = port;
    if (port <= 0)
        return;
    if (port == shared_port) {
        logf_("the receivers' port can't be the viewing port (%d)", port);
        return;
    }
    rx_listener = make_listener(port, NULL, on_listen_rxs, NULL);
    if (rx_listener != SRT_INVALID_SOCK)
        logf_("receivers call :%d (UDP/SRT)", port);
}

static void open_control(int port, int *fdp, int *cfgp)
{
    if (port == *cfgp && (port == 0 || *fdp >= 0))
        return;
    if (*fdp >= 0) {
        srt_epoll_remove_ssock(eid, *fdp);
        close(*fdp);
        *fdp = -1;
    }
    *cfgp = port;
    if (port <= 0)
        return;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof a) < 0) {
        logf_("cannot use control port %d: %s", port, strerror(errno));
        if (fd >= 0)
            close(fd);
        return;
    }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    int ev = SRT_EPOLL_IN;
    srt_epoll_add_ssock(eid, fd, &ev);
    *fdp = fd;
    logf_(fdp == &ctl_fd ? "receivers' control on :%d (UDP)" : "the old control port :%d kept open until every receiver has moved", port);
}

static int find_rx(const char *name)
{
    for (int r = 0; r < MAX_RX; r++)
        if (rxs[r].used && !strcmp(rxs[r].name, name))
            return r;
    return -1;
}

/* Keep a line for the web page: printable, no quotes or backslashes, so it
 * goes into the JSON as it is. */
static void keep_line(char *dst, const char *src, size_t n)
{
    size_t i = 0;
    for (; src[i] && src[i] != '\n' && src[i] != '\r' && i + 1 < n; i++)
        dst[i] = (src[i] >= 32 && src[i] < 127 && src[i] != '"' && src[i] != '\\') ? src[i] : '?';
    dst[i] = 0;
}

static void ctl_send(int sock, const void *buf, size_t len, const struct sockaddr_in *to)
{
    if (sock < 0 || (sock != ctl_fd && sock != ctl_fd_old))
        sock = ctl_fd;             /* that socket has closed since */
    if (sock >= 0)
        sendto(sock, buf, len, 0, (const struct sockaddr *)to, sizeof *to);
}

static int valid_join_id(const char *s)
{
    size_t i = 0;
    for (; s[i]; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')))
            return 0;
    return i == 16;
}

static void read_join(const char *id, const struct sockaddr_in *from, const char *body, size_t bl,
                      time_t now, const char *who)
{
    if (!valid_join_id(id) || bl > 1500)
        return;
    int slot = -1, free_slot = -1, from_ip = 0;
    for (int i = 0; i < MAX_JOIN; i++) {
        Join *j = &joins[i];
        if (j->seen && now - j->seen > JOIN_TTL)
            j->seen = 0;
        if (!j->seen) {
            if (free_slot < 0)
                free_slot = i;
            continue;
        }
        if (!strcmp(j->id, id))
            slot = i;
        else if (j->addr.sin_addr.s_addr == from->sin_addr.s_addr)
            from_ip++;
    }
    if (slot < 0) {
        if (free_slot < 0 || from_ip >= JOIN_PER_IP) {
            if (should_log(from->sin_addr.s_addr, 3003))
                logf_("ignored a request to join from %s: too many waiting", who);
            return;
        }
        slot = free_slot;
        memset(&joins[slot], 0, sizeof joins[slot]);
        memcpy(joins[slot].id, id, 17);
        logf_("a receiver at %s asks to join", who);
    }
    Join *j = &joins[slot];
    j->addr = *from;                /* the last address wins: a NAT can move it */
    j->sock = cur_sock;
    j->seen = now;
    if (j->fwd == now)
        return;                     /* at most once a second each */
    j->fwd = now;
    char hex[3001];
    for (size_t i = 0; i < bl; i++)
        sprintf(hex + 2 * i, "%02x", (unsigned char)body[i]);
    hex[2 * bl] = 0;
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &from->sin_addr, ip, sizeof ip);
    fprintf(stderr, "@join {\"id\":\"%s\",\"ip\":\"%s\",\"body\":\"%s\"}\n", id, ip, hex);
    fflush(stderr);
}

static void read_control(int fd, int port)
{
    cur_sock = fd;
    cur_port = port;
    char buf[4097];
    for (int round = 0; round < 256; round++) {
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        ssize_t n = recvfrom(fd, buf, sizeof buf - 1, 0, (struct sockaddr *)&from, &fl);
        if (n <= 0)
            return;
        buf[n] = 0;
        char *nl = memchr(buf, '\n', (size_t)n);
        size_t hl = nl ? (size_t)(nl - buf) : (size_t)n;
        char head[128], kind[16], name[NAME_LEN + 8];
        if (hl >= sizeof head)
            continue;
        memcpy(head, buf, hl);
        head[hl] = 0;
        char htok[40] = "";
        if (sscanf(head, "LXH1 %15s %40s %39s", kind, name, htok) < 2)
            continue;
        int r = valid_name(name) ? find_rx(name) : -1;
        Rx *x = r >= 0 ? &rxs[r] : NULL;
        time_t now = time(NULL);
        char who[64];
        addr_str((struct sockaddr *)&from, who, sizeof who);

        if (!strcmp(kind, "status") || !strcmp(kind, "quality")) {
            /* Only from where its SRT comes from: that connection proved the passphrase. */
            int p = x ? find_path(x->name) : -1;
            int c = p >= 0 ? paths[p].publisher : -1;
            int by_tok = c >= 0 && conns[c].tok[0] && !strcmp(conns[c].tok, htok);
            if (c < 0 || (!by_tok && conns[c].ip != from.sin_addr.s_addr)) {
                if (should_log(from.sin_addr.s_addr, 3001))
                    logf_("ignored %s's heartbeat from %s: not where that receiver's SRT comes from", name, who);
                if (x && c >= 0 && !strcmp(kind, "status")) {
                    x->stray = from;
                    x->stray_sock = fd;
                    x->stray_seen = now;
                    for (char *l = nl; l && *l; l = strchr(l + 1, '\n'))
                        if (!strncmp(l + 1, "VER ", 4))
                            keep_line(x->stray_ver, l + 1, LINE_LEN);
                }
                continue;
            }
            if (x->ctl.sin_port != from.sin_port || x->ctl.sin_addr.s_addr != from.sin_addr.s_addr) {
                if (!x->ctl_seen || now - x->ctl_seen > 10)
                    logf_("receiver %s: heartbeat from %s", x->name, who);
            }
            x->ctl = from;
            x->ctl_sock = fd;
            x->ctl_port = port;
            x->ctl_seen = now;
            x->ctl_in++;
            if (!strcmp(kind, "status")) {
                x->flt_line[0] = 0;            /* no FLT line: no fault */
                for (char *l = nl; l && *l; l = strchr(l + 1, '\n')) {
                    char *t = l + 1;
                    if (!strncmp(t, "RX1 ", 4))
                        keep_line(x->rx_line, t, LINE_LEN);
                    else if (!strncmp(t, "SITE ", 5))
                        keep_line(x->site_line, t, LINE_LEN);
                    else if (!strncmp(t, "CFG ", 4))
                        keep_line(x->cfg_line, t, LINE_LEN);
                    else if (!strncmp(t, "VER ", 4))
                        keep_line(x->ver_line, t, LINE_LEN);
                    else if (!strncmp(t, "TUN ", 4))
                        keep_line(x->tun_line, t, LINE_LEN);
                    else if (!strncmp(t, "NET ", 4))
                        keep_line(x->net_line, t, LINE_LEN);
                    else if (!strncmp(t, "WIFI ", 5))
                        keep_line(x->wifi_line, t, WIFI_LEN);
                    else if (!strncmp(t, "UPD ", 4))
                        keep_line(x->upd_line, t, UPD_LEN);
                    else if (!strncmp(t, "FLT ", 4))
                        keep_line(x->flt_line, t, FLT_LEN);
                }
            } else if (nl) {
                size_t q = 0;
                for (const char *t = nl + 1; *t && q < sizeof x->quality - 1; t++)
                    x->quality[q++] = (*t >= 32 && *t < 127 && *t != '"' && *t != '\\') ? *t : ' ';
                while (q && x->quality[q - 1] == ' ')
                    q--;
                x->quality[q] = 0;
            }
            /* Passed on to subscribers (a Lynx through lynx_hub_bridge.py;
             * anyone may subscribe) without what is the receiver's own
             * business: its session token (which would let them send
             * heartbeats in its name), its Wi-Fi networks, how it is
             * attached and how its last Update went. A Lynx reads only the
             * RX1 line and the quality block. */
            char fw[sizeof buf];
            int fwl = snprintf(fw, sizeof fw, "LXH1 %s %s", kind, x->name);
            for (char *l = nl; l && *l && fwl < (int)sizeof fw - 1; ) {
                char *t = l + 1, *e = strchr(t, '\n');
                size_t ll = e ? (size_t)(e - t) : strlen(t);
                if (strncmp(t, "WIFI ", 5) && strncmp(t, "NET ", 4) && strncmp(t, "UPD ", 4) &&
                    fwl + 1 + ll < sizeof fw - 1) {
                    fw[fwl++] = '\n';
                    memcpy(fw + fwl, t, ll);
                    fwl += (int)ll;
                }
                l = e;
            }
            fw[fwl] = 0;
            for (int i = 0; i < MAX_SUBS; i++)
                if (x->subs[i].seen && now - x->subs[i].seen <= SUB_TTL)
                    ctl_send(x->subs[i].sock, fw, (size_t)fwl, &x->subs[i].addr);
        } else if (!strcmp(kind, "sub")) {
            char reply[80];
            int len = snprintf(reply, sizeof reply, "LXH1 %s %s\n", x ? "ok" : "no", valid_name(name) ? name : "?");
            if (!x) {
                if (should_log(from.sin_addr.s_addr, 3002))
                    logf_("refused %s subscribing to %s: no such receiver", who, name);
                ctl_send(fd, reply, (size_t)len, &from);
                continue;
            }
            int slot = -1, oldest = 0;
            for (int i = 0; i < MAX_SUBS; i++) {
                Sub *s = &x->subs[i];
                if (s->seen && s->addr.sin_addr.s_addr == from.sin_addr.s_addr && s->addr.sin_port == from.sin_port) {
                    slot = i;
                    break;
                }
                if (slot < 0 && (!s->seen || now - s->seen > SUB_TTL))
                    slot = i;
                if (s->seen < x->subs[oldest].seen)
                    oldest = i;
            }
            if (slot < 0)
                slot = oldest;             /* full: the longest-silent one goes */
            if (!x->subs[slot].seen || now - x->subs[slot].seen > SUB_TTL ||
                x->subs[slot].addr.sin_port != from.sin_port || x->subs[slot].addr.sin_addr.s_addr != from.sin_addr.s_addr)
                logf_("receiver %s: managed from %s", x->name, who);
            x->subs[slot].addr = from;
            x->subs[slot].sock = fd;
            x->subs[slot].seen = now;
            ctl_send(fd, reply, (size_t)len, &from);
        } else if (!strcmp(kind, "join")) {
            read_join(name, &from, nl ? nl + 1 : "", nl ? (size_t)(n - (nl + 1 - buf)) : 0, now, who);
        } else if (!strcmp(kind, "cfg") && x && nl) {
            int ok = 0;
            for (int i = 0; i < MAX_SUBS; i++)
                if (x->subs[i].seen && now - x->subs[i].seen <= SUB_TTL &&
                    x->subs[i].addr.sin_addr.s_addr == from.sin_addr.s_addr && x->subs[i].addr.sin_port == from.sin_port)
                    ok = 1;
            if (!ok || !x->ctl_seen || now - x->ctl_seen > 60)
                continue;                  /* not subscribed, or the receiver isn't there to take it */
            ctl_send(x->ctl_sock, nl + 1, (size_t)(n - (nl + 1 - buf)), &x->ctl);
            x->ctl_out++;
            logf_("receiver %s: settings or a command from %s passed on", x->name, who);
        }
    }
}

/* ------------------------------------------------------------ relay */

static void relay(int p, const char *buf, int len)
{
    paths[p].bytes_in += (uint64_t)len;
    paths[p].last_data = time(NULL);
    for (int off = 0; off < len; off += PAYLOAD) {
        int n = len - off < PAYLOAD ? len - off : PAYLOAD;
        for (int c = 0; c < MAX_CONNS; c++) {
            Conn *k = &conns[c];
            if (!k->used || k->role != ROLE_READ || k->path != p)
                continue;
            if (srt_sendmsg2(k->s, buf + off, n, NULL) != SRT_ERROR)
                k->bytes += (uint64_t)n;
            else {
                if (srt_getlasterror(NULL) == SRT_EASYNCSND)
                    k->dropped++;
                else
                    close_conn(c, "connection lost");
            }
        }
    }
}

static void read_publisher(int c)
{
    char buf[1500];
    for (;;) {
        int n = srt_recvmsg(conns[c].s, buf, sizeof buf);
        if (n > 0) {
            conns[c].bytes += (uint64_t)n;
            relay(conns[c].path, buf, n);
            continue;
        }
        if (n == SRT_ERROR && srt_getlasterror(NULL) != SRT_EASYNCRCV)
            close_conn(c, "connection lost");
        return;
    }
}

static void read_udp(int p)
{
    char buf[65536];
    for (;;) {
        ssize_t n = recv(paths[p].udp_fd, buf, sizeof buf, 0);
        if (n <= 0)
            return;
        relay(p, buf, (int)n);
    }
}

static void check_conn(int c)
{
    SRT_SOCKSTATUS st = srt_getsockstate(conns[c].s);
    if (st == SRTS_BROKEN || st == SRTS_CLOSED || st == SRTS_NONEXIST)
        close_conn(c, "disconnected");
    else if (conns[c].role == ROLE_PUBLISH)
        read_publisher(c);
    else {
        char junk[1500];               /* viewers send nothing: drain anything that comes */
        while (srt_recvmsg(conns[c].s, junk, sizeof junk) > 0)
            ;
    }
}

/* ------------------------------------------------------------ control */

static char cmdbuf[8192];
static size_t cmdlen;

static void command(char *line)
{
    if (!strncmp(line, "reload", 6)) {
        load_config(0);
        logf_("config reloaded");
    } else if (!strncmp(line, "kick ", 5)) {
        int id = atoi(line + 5);
        for (int c = 0; c < MAX_CONNS; c++)
            if (conns[c].used && conns[c].id == id)
                close_conn(c, "disconnected from the web page");
    } else if (!strncmp(line, "block ", 6)) {
        int id = atoi(line + 6);
        for (int c = 0; c < MAX_CONNS; c++)
            if (conns[c].used && conns[c].id == id) {
                block_ip(conns[c].ip, 3600);
                close_conn(c, "blocked for an hour from the web page");
            }
    } else if (!strncmp(line, "unblock", 7)) {
        memset(blocks, 0, sizeof blocks);
        logf_("all blocks lifted");
    } else if (!strncmp(line, "send ", 5)) {
        /* send NAME HEX: Lynx-Edge's own signed settings or Update for a
         * receiver, managed from its web page. From the control port, to
         * where the receiver's heartbeat comes from. */
        char name[NAME_LEN + 8];
        int off = 0;
        if (sscanf(line + 5, "%40s %n", name, &off) != 1 || !off)
            return;
        const char *hex = line + 5 + off;
        int r = find_rx(name);
        size_t hl = strlen(hex);
        time_t now = time(NULL);
        int fresh = r >= 0 && rxs[r].ctl_seen && now - rxs[r].ctl_seen <= 60;
        int stray = r >= 0 && !fresh && rxs[r].stray_seen && now - rxs[r].stray_seen <= 60;
        if (r < 0 || ctl_fd < 0 || !(fresh || stray) || hl % 2 || hl > 8000) {
            logf_("receiver %s: nothing sent (not heard from lately)", name);
            return;
        }
        unsigned char out[4000];
        size_t n = 0;
        for (size_t i = 0; i < hl; i += 2) {
            unsigned v;
            if (sscanf(hex + i, "%2x", &v) != 1)
                return;
            out[n++] = (unsigned char)v;
        }
        /* Signed, so only that receiver can act on it, wherever it goes. */
        if (fresh)
            ctl_send(rxs[r].ctl_sock, out, n, &rxs[r].ctl);
        else
            ctl_send(rxs[r].stray_sock, out, n, &rxs[r].stray);
        rxs[r].ctl_out++;
    } else if (!strncmp(line, "reply ", 6)) {
        /* reply ID HEX: Lynx-Edge's answer to a receiver asking to join. */
        char id[24];
        int off = 0;
        if (sscanf(line + 6, "%20s %n", id, &off) != 1 || !off || ctl_fd < 0)
            return;
        const char *hex = line + 6 + off;
        size_t hl = strlen(hex);
        if (hl % 2 || hl > 3000)
            return;
        time_t now = time(NULL);
        for (int i = 0; i < MAX_JOIN; i++) {
            if (!joins[i].seen || now - joins[i].seen > JOIN_TTL || strcmp(joins[i].id, id))
                continue;
            unsigned char out[1500];
            size_t n = 0;
            for (size_t k = 0; k < hl; k += 2) {
                unsigned v;
                if (sscanf(hex + k, "%2x", &v) != 1)
                    return;
                out[n++] = (unsigned char)v;
            }
            ctl_send(joins[i].sock, out, n, &joins[i].addr);
        }
    } else if (!strncmp(line, "quit", 4))
        stopping = 1;
}

static void read_stdin(void)
{
    for (int round = 0; round < 64; round++) {    /* bounded: never starve the streams */
        ssize_t n = read(0, cmdbuf + cmdlen, sizeof cmdbuf - 1 - cmdlen);
        if (n == 0) {
            stopping = 1;              /* Lynx-Edge has gone: so do we */
            return;
        }
        if (n < 0)
            return;
        cmdlen += (size_t)n;
        cmdbuf[cmdlen] = 0;
        char *nl;
        while ((nl = strchr(cmdbuf, '\n'))) {
            *nl = 0;
            command(cmdbuf);
            memmove(cmdbuf, nl + 1, cmdlen - (size_t)(nl + 1 - cmdbuf) + 1);
            cmdlen -= (size_t)(nl + 1 - cmdbuf);
        }
        if (cmdlen >= sizeof cmdbuf - 1)
            cmdlen = 0;
    }
}

static void stats(void)
{
    static char out[262144];          /* 30 receivers with full Wi-Fi lines and viewers */
    size_t o = 0;
    time_t now = time(NULL);
#define PUT(...) do { if (o < sizeof out) o += (size_t)snprintf(out + o, sizeof out - o, __VA_ARGS__); } while (0)
    int nb = 0;
    for (int i = 0; i < MAX_BLOCK; i++)
        if (blocks[i].until > now)
            nb++;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    PUT("@stats {\"t_ms\":%lld,\"port\":%d,\"max_viewers\":%d,\"blocked\":%d,\"paths\":[",
        (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000, cfg_port, cfg_max_viewers, nb);
    int first = 1;
    for (int p = 0; p < MAX_PATHS; p++) {
        if (!paths[p].used)
            continue;
        int r = find_rx(paths[p].name), nsub = 0;
        Rx *x = r >= 0 ? &rxs[r] : NULL;
        if (x)
            for (int i = 0; i < MAX_SUBS; i++)
                if (x->subs[i].seen && now - x->subs[i].seen <= SUB_TTL)
                    nsub++;
        PUT("%s{\"name\":\"%s\",\"max\":%d,\"local\":%s,\"rx_port\":%d,"
            "\"rx_heard_s\":%ld,\"rx_status\":\"%s\",\"rx_site\":\"%s\",\"rx_managers\":%d,"
            "\"rx_cfg\":\"%s\",\"rx_ver\":\"%s\",\"rx_tun\":\"%s\",\"rx_net\":\"%s\",\"rx_wifi\":\"%s\",\"rx_ctl_port\":%d,\"rx_quality\":\"%s\","
            "\"rx_upd\":\"%s\",\"rx_flt\":\"%s\",\"rx_stray_s\":%ld,\"rx_stray_ver\":\"%s\",\"bytes_in\":%llu,\"idle_s\":%ld,\"conns\":[",
            first ? "" : ",", paths[p].name, paths[p].max, paths[p].udp_port ? "true" : "false", x ? x->port : 0,
            x && x->ctl_seen ? (long)(now - x->ctl_seen) : -1L, x ? x->rx_line : "", x ? x->site_line : "", nsub,
            x ? x->cfg_line : "", x ? x->ver_line : "", x ? x->tun_line : "", x ? x->net_line : "", x ? x->wifi_line : "", x ? x->ctl_port : 0, x ? x->quality : "",
            x ? x->upd_line : "", x ? x->flt_line : "", x && x->stray_seen ? (long)(now - x->stray_seen) : -1L, x ? x->stray_ver : "",
            (unsigned long long)paths[p].bytes_in,
            paths[p].last_data ? (long)(now - paths[p].last_data) : -1L);
        first = 0;
        int cf = 1;
        for (int c = 0; c < MAX_CONNS; c++) {
            Conn *k = &conns[c];
            if (!k->used || k->path != p)
                continue;
            SRT_TRACEBSTATS b;
            memset(&b, 0, sizeof b);
            srt_bstats(k->s, &b, 1);
            PUT("%s{\"id\":%d,\"role\":\"%s\",\"addr\":\"%s\",\"since\":%ld,\"mbps\":%.3f,"
                "\"rtt_ms\":%.1f,\"lost\":%d,\"retrans\":%d,\"dropped\":%llu,\"bytes\":%llu}",
                cf ? "" : ",", k->id, k->role == ROLE_PUBLISH ? "publish" : "read", k->addr,
                (long)(now - k->since),
                k->role == ROLE_PUBLISH ? b.mbpsRecvRate : b.mbpsSendRate, b.msRTT,
                k->role == ROLE_PUBLISH ? b.pktRcvLossTotal : b.pktSndLossTotal,
                b.pktRetransTotal,
                (unsigned long long)(k->dropped + (uint64_t)(k->role == ROLE_PUBLISH ? b.pktRcvDropTotal : b.pktSndDropTotal)),
                (unsigned long long)k->bytes);
            cf = 0;
        }
        PUT("]}");
    }
    PUT("]}");
#undef PUT
    if (o < sizeof out)
        logf_("%s", out);
}

static void on_signal(int sig)
{
    (void)sig;
    stopping = 1;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s CONFIG\n", argv[0]);
        return 2;
    }
    cfg_file = argv[1];
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);
    srt_startup();
    srt_setloglevel(2);                /* critical only: libsrt is chatty at error level */
    eid = srt_epoll_create();
    if (load_config(1) < 0)
        return 1;

    listener = make_listener(cfg_port, NULL, on_listen, NULL);
    if (listener == SRT_INVALID_SOCK)
        return 1;
    fcntl(0, F_SETFL, fcntl(0, F_GETFL) | O_NONBLOCK);
    int ev = SRT_EPOLL_IN;
    srt_epoll_add_ssock(eid, 0, &ev);
    logf_("listening on :%d (UDP/SRT), latency %d ms", cfg_port, cfg_latency);

    time_t last_stats = 0;
    while (!stopping) {
        SRTSOCKET rd[MAX_CONNS + MAX_RX + 1], wr[MAX_CONNS + MAX_RX + 1];
        SYSSOCKET lrd[MAX_PATHS + 3];        /* local feeds, stdin, the control ports */
        int nrd = MAX_CONNS + MAX_RX + 1, nwr = MAX_CONNS + MAX_RX + 1, nlrd = MAX_PATHS + 3;
        int r = srt_epoll_wait(eid, rd, &nrd, wr, &nwr, 200, lrd, &nlrd, NULL, NULL);
        pthread_mutex_lock(&mu);
        if (r > 0) {
            for (int i = 0; i < nrd; i++) {
                if (rd[i] == listener || (rx_listener != SRT_INVALID_SOCK && rd[i] == rx_listener)) {
                    accept_one(rd[i], -1);
                    continue;
                }
                int r;
                for (r = 0; r < MAX_RX; r++)
                    if (rxs[r].used && rxs[r].ls == rd[i])
                        break;
                if (r < MAX_RX) {
                    accept_one(rd[i], r);
                    continue;
                }
                for (int c = 0; c < MAX_CONNS; c++)
                    if (conns[c].used && conns[c].s == rd[i]) {
                        check_conn(c);
                        break;
                    }
            }
            for (int i = 0; i < nlrd; i++) {
                if (lrd[i] == 0) {
                    read_stdin();
                    continue;
                }
                if (ctl_fd >= 0 && lrd[i] == ctl_fd) {
                    read_control(ctl_fd, cfg_control);
                    continue;
                }
                if (ctl_fd_old >= 0 && lrd[i] == ctl_fd_old) {
                    read_control(ctl_fd_old, cfg_control_old);
                    continue;
                }
                for (int p = 0; p < MAX_PATHS; p++)
                    if (paths[p].used && paths[p].udp_fd == lrd[i])
                        read_udp(p);
            }
        }
        time_t now = time(NULL);
        if (now != last_stats) {
            last_stats = now;
            for (int c = 0; c < MAX_CONNS; c++)     /* catch any close epoll didn't report */
                if (conns[c].used) {
                    SRT_SOCKSTATUS st = srt_getsockstate(conns[c].s);
                    if (st == SRTS_BROKEN || st == SRTS_CLOSED || st == SRTS_NONEXIST)
                        close_conn(c, "disconnected");
                    else if (conns[c].role == ROLE_LIST) {
                        if (now - conns[c].since > LIST_TTL)
                            close_conn(c, "list sent");
                        else
                            send_list(conns[c].s);
                    }
                }
            stats();
        }
        pthread_mutex_unlock(&mu);
    }
    logf_("stopping");
    for (int c = 0; c < MAX_CONNS; c++)
        if (conns[c].used)
            srt_close(conns[c].s);
    for (int r = 0; r < MAX_RX; r++)
        if (rxs[r].used && rxs[r].ls != SRT_INVALID_SOCK)
            srt_close(rxs[r].ls);
    if (rx_listener != SRT_INVALID_SOCK)
        srt_close(rx_listener);
    srt_close(listener);
    srt_cleanup();
    return 0;
}
