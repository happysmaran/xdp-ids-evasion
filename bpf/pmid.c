/* Control tool for the XDP detector.
 *
 * Maps are pinned under PIN_DIR so each step of an experiment (attach, upload
 * tree, flip enforcement, read stats) can be a separate command in a script.
 * Interfaces inside a named netns are reached with setns() on the network
 * namespace only: `ip netns exec` would also swap the mount namespace and hide
 * the bpffs pins. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <linux/if_link.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "common.h"

#define PIN_DIR "/sys/fs/bpf/pmid"

static const char *map_names[] = {"flows", "tree", "cfg", "stats", "tap"};
static volatile sig_atomic_t stop;

static void on_signal(int sig) { (void)sig; stop = 1; }

static int die(const char *what)
{
    fprintf(stderr, "pmid: %s: %s\n", what, strerror(errno));
    return 1;
}

static int pinned(const char *name)
{
    char path[256];
    snprintf(path, sizeof(path), PIN_DIR "/%s", name);
    int fd = bpf_obj_get(path);
    if (fd < 0)
        fprintf(stderr, "pmid: %s not pinned; run attach first\n", path);
    return fd;
}

static int enter_netns(const char *ns)
{
    if (!ns)
        return 0;
    char path[256];
    snprintf(path, sizeof(path), "/var/run/netns/%s", ns);
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return die(path);
    int rc = setns(fd, CLONE_NEWNET);
    close(fd);
    return rc ? die("setns") : 0;
}

static int cfg_get(struct config *c)
{
    int fd = pinned("cfg");
    __u32 k = 0;
    if (fd < 0 || bpf_map_lookup_elem(fd, &k, c))
        return -1;
    close(fd);
    return 0;
}

static int cfg_put(const struct config *c)
{
    int fd = pinned("cfg");
    __u32 k = 0;
    if (fd < 0 || bpf_map_update_elem(fd, &k, c, BPF_ANY))
        return -1;
    close(fd);
    return 0;
}

static int cmd_attach(const char *ifname, const char *obj_path, const char *ns)
{
    struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
    if (!obj || libbpf_get_error(obj))
        return die("open object");
    if (bpf_object__load(obj))
        return die("load object (verifier log above)");

    if (mkdir(PIN_DIR, 0700) && errno != EEXIST) {
        fprintf(stderr, "pmid: cannot create %s (%s); is bpffs mounted? "
                        "try: mount -t bpf bpf /sys/fs/bpf\n", PIN_DIR, strerror(errno));
        return 1;
    }
    for (size_t i = 0; i < sizeof(map_names) / sizeof(*map_names); i++) {
        char path[256];
        snprintf(path, sizeof(path), PIN_DIR "/%s", map_names[i]);
        unlink(path);
        struct bpf_map *m = bpf_object__find_map_by_name(obj, map_names[i]);
        if (!m || bpf_map__pin(m, path))
            return die(path);
    }

    struct config c = {0};
    if (cfg_put(&c))
        return die("init config");

    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "detect");
    if (!prog)
        return die("find program");

    if (enter_netns(ns))
        return 1;
    int ifindex = if_nametoindex(ifname);
    if (!ifindex)
        return die(ifname);
    /* Generic mode: the evasion study needs correctness, not line rate, and
     * generic mode runs on any interface including veth under WSL2. */
    if (bpf_xdp_attach(ifindex, bpf_program__fd(prog), XDP_FLAGS_SKB_MODE, NULL))
        return die("xdp attach");

    struct bpf_program *eg = bpf_object__find_program_by_name(obj, "observe_egress");
    if (!eg)
        return die("find egress program");
    LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = ifindex, .attach_point = BPF_TC_EGRESS);
    LIBBPF_OPTS(bpf_tc_opts, opts, .prog_fd = bpf_program__fd(eg));
    int rc = bpf_tc_hook_create(&hook);
    if (rc && rc != -EEXIST) {
        errno = -rc;
        return die("tc hook");
    }
    rc = bpf_tc_attach(&hook, &opts);
    if (rc) {
        errno = -rc;
        return die("tc attach");
    }
    printf("attached to %s (ifindex %d): XDP ingress + TC egress, shadow mode, no tree loaded\n", ifname, ifindex);
    return 0;
}

static int cmd_detach(const char *ifname, const char *ns)
{
    if (enter_netns(ns))
        return 1;
    int ifindex = if_nametoindex(ifname);
    if (!ifindex)
        return die(ifname);
    if (bpf_xdp_detach(ifindex, XDP_FLAGS_SKB_MODE, NULL))
        return die("xdp detach");
    LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = ifindex, .attach_point = BPF_TC_EGRESS | BPF_TC_INGRESS);
    bpf_tc_hook_destroy(&hook);
    for (size_t i = 0; i < sizeof(map_names) / sizeof(*map_names); i++) {
        char path[256];
        snprintf(path, sizeof(path), PIN_DIR "/%s", map_names[i]);
        unlink(path);
    }
    rmdir(PIN_DIR);
    printf("detached from %s\n", ifname);
    return 0;
}

/* Rejects trees the kernel could not walk to a leaf, because classify() treats
 * those as "no verdict" and the run would silently measure nothing. */
static int validate_tree(const struct tree_node *nodes, int n)
{
    int depth[MAX_NODES];
    for (int i = 0; i < n; i++)
        depth[i] = -1;
    depth[0] = 0;
    for (int i = 0; i < n; i++) {
        if (depth[i] < 0) {
            fprintf(stderr, "pmid: node %d unreachable or listed before its parent\n", i);
            return -1;
        }
        if (nodes[i].left == TREE_LEAF)
            continue;
        if (nodes[i].feature < 0 || nodes[i].feature >= NUM_FEATURES) {
            fprintf(stderr, "pmid: node %d uses feature %d\n", i, nodes[i].feature);
            return -1;
        }
        int kids[2] = {nodes[i].left, nodes[i].right};
        for (int k = 0; k < 2; k++) {
            if (kids[k] <= i || kids[k] >= n) {
                fprintf(stderr, "pmid: node %d has bad child %d\n", i, kids[k]);
                return -1;
            }
            depth[kids[k]] = depth[i] + 1;
            if (depth[kids[k]] >= MAX_DEPTH) {
                fprintf(stderr, "pmid: tree deeper than MAX_DEPTH (%d)\n", MAX_DEPTH);
                return -1;
            }
        }
    }
    return 0;
}

static int cmd_load_tree(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return die(path);
    static struct tree_node nodes[MAX_NODES];
    int n = 0;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (line[0] == '#' || line[0] == '\n')
            continue;
        if (n >= MAX_NODES) {
            fprintf(stderr, "pmid: more than %d nodes\n", MAX_NODES);
            return 1;
        }
        struct tree_node *t = &nodes[n];
        long long thr;
        if (sscanf(line, "%d %d %d %lld %d", &t->left, &t->right, &t->feature, &thr, &t->value) != 5) {
            fprintf(stderr, "pmid: bad line %d: %s", n, line);
            return 1;
        }
        t->threshold = thr;
        n++;
    }
    fclose(f);
    if (n == 0 || validate_tree(nodes, n))
        return 1;

    struct config c;
    if (cfg_get(&c))
        return die("read config");
    __u32 slot = (c.active_slot & 1) ^ 1;

    int fd = pinned("tree");
    if (fd < 0)
        return 1;
    for (int i = 0; i < n; i++) {
        __u32 k = slot * MAX_NODES + i;
        if (bpf_map_update_elem(fd, &k, &nodes[i], BPF_ANY))
            return die("write node");
    }
    close(fd);

    c.active_slot = slot;
    if (cfg_put(&c))
        return die("swap slot");
    printf("loaded %d nodes into slot %u and made it active\n", n, slot);
    return 0;
}

static int cmd_set(const char *what, const char *val)
{
    struct config c;
    if (cfg_get(&c))
        return die("read config");
    __u32 v = (__u32)atoi(val);
    if (!strcmp(what, "enforce"))
        c.enforce = v;
    else if (!strcmp(what, "tap"))
        c.tap = v;
    else if (!strcmp(what, "hysteresis"))
        c.hysteresis = v;
    else {
        fprintf(stderr, "pmid: unknown setting %s\n", what);
        return 1;
    }
    return cfg_put(&c) ? die("write config") : 0;
}

static int cmd_stats(void)
{
    static const char *names[S_COUNT] = {"packets", "classified", "malicious", "dropped", "new_flows", "tap_lost"};
    int fd = pinned("stats");
    if (fd < 0)
        return 1;
    int ncpu = libbpf_num_possible_cpus();
    __u64 *vals = calloc(ncpu, sizeof(__u64));
    for (__u32 k = 0; k < S_COUNT; k++) {
        if (bpf_map_lookup_elem(fd, &k, vals))
            return die("read stats");
        __u64 sum = 0;
        for (int i = 0; i < ncpu; i++)
            sum += vals[i];
        printf("%s %llu\n", names[k], (unsigned long long)sum);
    }
    free(vals);
    return 0;
}

/* Clearing between runs keeps one experiment's flow history from leaking into
 * the next run's features. Stats are zeroed for the same reason. */
static int cmd_reset(void)
{
    int fd = pinned("flows");
    if (fd < 0)
        return 1;
    struct flow_key k, next;
    while (bpf_map_get_next_key(fd, NULL, &next) == 0) {
        k = next;
        bpf_map_delete_elem(fd, &k);
    }
    close(fd);

    fd = pinned("stats");
    if (fd < 0)
        return 1;
    int ncpu = libbpf_num_possible_cpus();
    __u64 *zeros = calloc(ncpu, sizeof(__u64));
    for (__u32 i = 0; i < S_COUNT; i++)
        bpf_map_update_elem(fd, &i, zeros, BPF_ANY);
    free(zeros);
    close(fd);
    printf("flows and stats cleared\n");
    return 0;
}

static int on_tap(void *ctx, void *data, size_t len)
{
    FILE *out = ctx;
    const struct tap_record *r = data;
    if (len < sizeof(*r))
        return 0;
    struct in_addr lo = {htonl(r->key.ip_lo)}, hi = {htonl(r->key.ip_hi)};
    char a[INET_ADDRSTRLEN], b[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &lo, a, sizeof(a));
    inet_ntop(AF_INET, &hi, b, sizeof(b));
    fprintf(out, "%llu,%s,%s,%u,%u,%u", (unsigned long long)r->ts, a, b,
            r->key.port_lo, r->key.port_hi, r->key.proto);
    for (int i = 0; i < NUM_FEATURES; i++)
        fprintf(out, ",%lld", (long long)r->features[i]);
    fprintf(out, ",%d,%u\n", r->verdict, r->ingress);
    return 0;
}

static int cmd_tap(const char *out_path, int seconds)
{
    FILE *out = fopen(out_path, "w");
    if (!out)
        return die(out_path);
    fprintf(out, "ts,ip_lo,ip_hi,port_lo,port_hi,proto,"
                 "sport,dport,proto_f,len,iat,dir,mean_len,mean_iat,mean_dir,mad_len,mad_iat,mad_dir,verdict,ingress\n");
    int fd = pinned("tap");
    if (fd < 0)
        return 1;
    struct ring_buffer *rb = ring_buffer__new(fd, on_tap, out, NULL);
    if (!rb)
        return die("ring buffer");
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    time_t end = seconds > 0 ? time(NULL) + seconds : 0;
    while (!stop && (!end || time(NULL) < end))
        ring_buffer__poll(rb, 200);
    ring_buffer__consume(rb);
    ring_buffer__free(rb);
    fclose(out);
    return 0;
}

static void usage(void)
{
    fprintf(stderr,
        "usage:\n"
        "  pmid attach IFNAME OBJ [NETNS]\n"
        "  pmid detach IFNAME [NETNS]\n"
        "  pmid load-tree FILE\n"
        "  pmid set enforce|tap 0|1\n"
        "  pmid set hysteresis N   (consecutive malicious verdicts required to drop; 0 or 1 = today's per-packet behavior)\n"
        "  pmid stats\n"
        "  pmid reset\n"
        "  pmid tap OUT.csv [SECONDS]\n");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage();
        return 1;
    }
    const char *cmd = argv[1];
    if (!strcmp(cmd, "attach") && argc >= 4)
        return cmd_attach(argv[2], argv[3], argc > 4 ? argv[4] : NULL);
    if (!strcmp(cmd, "detach") && argc >= 3)
        return cmd_detach(argv[2], argc > 3 ? argv[3] : NULL);
    if (!strcmp(cmd, "load-tree") && argc == 3)
        return cmd_load_tree(argv[2]);
    if (!strcmp(cmd, "set") && argc == 4)
        return cmd_set(argv[2], argv[3]);
    if (!strcmp(cmd, "stats"))
        return cmd_stats();
    if (!strcmp(cmd, "reset"))
        return cmd_reset();
    if (!strcmp(cmd, "tap") && argc >= 3)
        return cmd_tap(argv[2], argc > 3 ? atoi(argv[3]) : 0);
    usage();
    return 1;
}
