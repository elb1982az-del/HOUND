/* HOUND eBPF program: kprobe connect/execve events -> perf ring buffer.
 * No BTF, no CO-RE, no ringbuf; compatible with Linux 4.14+ and arm64/x86_64.
 */
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define SEC(NAME) __attribute__((section(NAME), used))
#define BPF_ANY 0
#define BPF_F_CURRENT_CPU 0xffffffffULL

#define BPF_MAP_TYPE_PERF_EVENT_ARRAY 4
#define BPF_MAP_TYPE_HASH 1

#define BPF_FUNC_map_lookup_elem 1
#define BPF_FUNC_map_update_elem 2
#define BPF_FUNC_probe_read 4
#define BPF_FUNC_ktime_get_ns 5
#define BPF_FUNC_get_current_pid_tgid 14
#define BPF_FUNC_get_current_comm 16
#define BPF_FUNC_perf_event_output 25

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *) BPF_FUNC_map_lookup_elem;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *) BPF_FUNC_map_update_elem;
static long (*bpf_probe_read)(void *dst, __u32 size, const void *unsafe_ptr) = (void *) BPF_FUNC_probe_read;
static __u64 (*bpf_ktime_get_ns)(void) = (void *) BPF_FUNC_ktime_get_ns;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *) BPF_FUNC_get_current_pid_tgid;
static long (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *) BPF_FUNC_get_current_comm;
static long (*bpf_perf_event_output)(void *ctx, void *map, __u64 flags, void *data, __u64 size) = (void *) BPF_FUNC_perf_event_output;

struct bpf_map_def {
    __u32 type;
    __u32 key_size;
    __u32 value_size;
    __u32 max_entries;
    __u32 map_flags;
};

struct bpf_map_def SEC("maps") hound_events = {
    .type = BPF_MAP_TYPE_PERF_EVENT_ARRAY,
    .key_size = sizeof(__u32),
    .value_size = sizeof(__u32),
    .max_entries = 64,
    .map_flags = 0,
};

struct pid_counters {
    __u64 connects;
    __u64 execs;
    __u64 last_connect_ns;
    __u64 last_exec_ns;
};

struct bpf_map_def SEC("maps") hound_counters = {
    .type = BPF_MAP_TYPE_HASH,
    .key_size = sizeof(__u32),
    .value_size = sizeof(struct pid_counters),
    .max_entries = 4096,
    .map_flags = 0,
};

/* Event layout shared with ebpf/hound.c */
struct hound_event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 event_type; /* 1=tcp_v4_connect, 2=tcp_v6_connect, 3=execve */
    __u32 family;     /* 2=AF_INET, 10=AF_INET6, 0=exec */
    __u32 port;       /* host byte order */
    __u8 ip[16];      /* network byte order; v4 in first 4 bytes */
    char comm[16];
};

/* pt_regs argument access: arm64 (regs[0] at offset 0), x86_64 (di offset 112). */
#ifdef HOUND_ARCH_X86_64
struct pt_regs_hound {
    __u64 r15, r14, r13, r12, bp, bx, r11, r10, r9, r8;
    __u64 ax, cx, dx, si, di, orig_ax, ip, cs, flags, sp, ss;
};
#define HOUND_PARM1(x) (((struct pt_regs_hound *)(x))->di)
#define HOUND_PARM2(x) (((struct pt_regs_hound *)(x))->si)
#else
struct pt_regs_hound {
    __u64 regs[31];
    __u64 sp;
    __u64 pc;
    __u64 pstate;
};
#define HOUND_PARM1(x) (((struct pt_regs_hound *)(x))->regs[0])
#define HOUND_PARM2(x) (((struct pt_regs_hound *)(x))->regs[1])
#endif

static __attribute__((always_inline)) inline void bump_counters(__u32 pid, int is_exec)
{
    struct pid_counters *c = bpf_map_lookup_elem(&hound_counters, &pid);
    __u64 now = bpf_ktime_get_ns();
    if (c) {
        if (is_exec) {
            c->execs += 1;
            c->last_exec_ns = now;
        } else {
            c->connects += 1;
            c->last_connect_ns = now;
        }
    } else {
        struct pid_counters init;
        init.connects = 0;
        init.execs = 0;
        init.last_connect_ns = 0;
        init.last_exec_ns = 0;
        if (is_exec) {
            init.execs = 1;
            init.last_exec_ns = now;
        } else {
            init.connects = 1;
            init.last_connect_ns = now;
        }
        bpf_map_update_elem(&hound_counters, &pid, &init, BPF_ANY);
    }
}

static __attribute__((always_inline)) inline int emit_connect(void *ctx, void *uaddr, __u32 event_type, __u32 family)
{
    struct hound_event ev;
    __u8 port_bytes[2];
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    int i;

    ev.timestamp_ns = bpf_ktime_get_ns();
    ev.pid = tgid;
    ev.event_type = event_type;
    ev.family = family;
    ev.port = 0;
    port_bytes[0] = 0;
    port_bytes[1] = 0;
    for (i = 0; i < 16; i++)
        ev.ip[i] = 0;
    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));

    bpf_probe_read(port_bytes, 2, (void *)((char *)uaddr + 2));
    ev.port = ((__u32)port_bytes[0] << 8) | (__u32)port_bytes[1];
    if (family == 2)
        bpf_probe_read(&ev.ip[0], 4, (void *)((char *)uaddr + 4));
    else
        bpf_probe_read(&ev.ip[0], 16, (void *)((char *)uaddr + 8));

    bump_counters(tgid, 0);
    bpf_perf_event_output(ctx, &hound_events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/tcp_v4_connect")
int hound_tcp_v4_connect(struct pt_regs_hound *ctx)
{
    void *uaddr = (void *)HOUND_PARM2(ctx);
    if (!uaddr)
        return 0;
    return emit_connect(ctx, uaddr, 1, 2);
}

SEC("kprobe/tcp_v6_connect")
int hound_tcp_v6_connect(struct pt_regs_hound *ctx)
{
    void *uaddr = (void *)HOUND_PARM2(ctx);
    if (!uaddr)
        return 0;
    return emit_connect(ctx, uaddr, 2, 10);
}

SEC("kprobe/execve")
int hound_execve(struct pt_regs_hound *ctx)
{
    struct hound_event ev;
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    int i;
    ev.timestamp_ns = bpf_ktime_get_ns();
    ev.pid = tgid;
    ev.event_type = 3;
    ev.family = 0;
    ev.port = 0;
    for (i = 0; i < 16; i++)
        ev.ip[i] = 0;
    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
    bump_counters(tgid, 1);
    bpf_perf_event_output(ctx, &hound_events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

/* Tracepoint fallback: raw_syscalls:sys_enter captures connect/execve
 * directly from syscall arguments. This complements the kprobe programs and
 * keeps detection working on kernels where networking functions cannot be
 * probed. Duplicate kprobe/tracepoint events are deduplicated in userspace.
 */
struct raw_sys_enter_ctx {
    __u64 pad;
    long id;
    __u64 args[6];
};

#ifdef HOUND_ARCH_X86_64
#define HOUND_NR_CONNECT 42
#define HOUND_NR_EXECVE 59
#else
#define HOUND_NR_CONNECT 203
#define HOUND_NR_EXECVE 221
#endif

SEC("tracepoint/raw_syscalls/sys_enter")
int hound_sys_enter(struct raw_sys_enter_ctx *ctx)
{
    long id = 0;
    __u64 arg1 = 0;
    __u64 hdr = 0;
    __u64 fam = 0;
    struct hound_event ev;
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u8 ip6[16];
    int is_exec = 0;
    int emit = 0;
    int i;
    bpf_probe_read(&id, sizeof(id), &ctx->id);
    bpf_probe_read(&arg1, sizeof(arg1), &ctx->args[1]);
    bpf_probe_read(&hdr, sizeof(hdr), (void *)arg1);
    fam = hdr & 0xffffULL;
    ev.timestamp_ns = bpf_ktime_get_ns();
    ev.pid = tgid;
    ev.event_type = 0;
    ev.family = (__u32)fam;
    ev.port = (__u32)(((hdr >> 16) & 0xffULL) << 8) | (__u32)((hdr >> 24) & 0xffULL);
    for (i = 0; i < 16; i++) {
        ev.ip[i] = 0;
        ip6[i] = 0;
    }
    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
    bpf_probe_read(&ev.ip[0], 4, (void *)(arg1 + 4));
    bpf_probe_read(ip6, 16, (void *)(arg1 + 8));
    if (fam == 10) {
        for (i = 0; i < 16; i++)
            ev.ip[i] = ip6[i];
    }
    if (id == HOUND_NR_CONNECT) {
        ev.event_type = (fam == 2) ? 1 : 2;
        emit = 1;
    }
    if (id == HOUND_NR_EXECVE) {
        ev.event_type = 3;
        ev.family = 0;
        ev.port = 0;
        is_exec = 1;
        emit = 1;
    }
    if (emit) {
        bump_counters(tgid, is_exec);
        bpf_perf_event_output(ctx, &hound_events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    }
    return 0;
}

char _license[] SEC("license") = "GPL";
