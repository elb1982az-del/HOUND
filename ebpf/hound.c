/* HOUND eBPF userspace loader + scorer + alert/evidence writer.
 * Raw bpf() syscall loader (no libbpf, no BTF/CO-RE), portable arm64/x86_64.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/perf_event.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef __NR_bpf
#if defined(__aarch64__)
#define __NR_bpf 280
#else
#define __NR_bpf 321
#endif
#endif

#ifndef __NR_perf_event_open
#if defined(__aarch64__)
#define __NR_perf_event_open 241
#else
#define __NR_perf_event_open 298
#endif
#endif

#define TRACEFS "/sys/kernel/tracing"
#define MAX_ACTORS 512
#define MAX_EVENTS 512
#define MAX_SIGNALS 3

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;
typedef int16_t s16;

struct bpf_insn_h {
    u8 code;
    u8 regs; /* low nibble dst, high nibble src */
    s16 off;
    s32 imm;
};

struct bpf_map_def_h {
    u32 type;
    u32 key_size;
    u32 value_size;
    u32 max_entries;
    u32 map_flags;
};

struct bpf_event_h {
    u64 timestamp_ns;
    u32 pid;
    u32 event_type;
    u32 family;
    u32 port;
    u8 ip[16];
    char comm[16];
};

/* Minimal raw bpf syscall attribute structures (4.14 compatible layout). */
struct attr_map_create {
    u32 map_type;
    u32 key_size;
    u32 value_size;
    u32 max_entries;
    u32 map_flags;
};
struct attr_prog_load {
    u32 prog_type;
    u32 insn_cnt;
    u64 insns;
    u64 license;
    u32 log_level;
    u32 log_size;
    u64 log_buf;
    u32 kern_version;
    u32 prog_flags;
    char prog_name[16];
    u32 prog_ifindex;
    u32 expected_attach_type;
};

static int bpf_sys(int cmd, void *attr, unsigned int size)
{
    return (int)syscall(__NR_bpf, cmd, attr, size);
}

struct attr_map_elem {
    u32 map_fd;
    u32 pad;
    u64 key;
    u64 value;
    u64 flags;
};

enum {
    BPF_MAP_CREATE_CMD = 0,
    BPF_MAP_LOOKUP_ELEM_CMD = 1,
    BPF_MAP_UPDATE_ELEM_CMD = 2,
    BPF_PROG_LOAD_CMD = 5,
};

/* ---------------- global config / state ---------------- */

static volatile sig_atomic_t stop_flag = 0;
static int opt_stdout = 0;
static int opt_dry_run = 0;
static int opt_duration = 0;
static int threshold = 70;
static double window_seconds = 10.0;
static char alert_file[PATH_MAX] = "";
static char respond_socket[PATH_MAX] = "";
static char evidence_dir[PATH_MAX] = "./evidence";
static char bpf_obj_path[PATH_MAX] = "";

static void on_signal(int sig)
{
    (void)sig;
    stop_flag = 1;
}

static void logmsg(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "hound-ebpf: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    fflush(stderr);
    va_end(ap);
}

/* ---------------- SHA-256 ---------------- */

typedef struct {
    u32 state[8];
    u64 bitlen;
    u8 data[64];
    size_t datalen;
} sha256_ctx;

static const u32 sha_k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
static u32 rotr(u32 x, u32 n) { return (x >> n) | (x << (32 - n)); }
static void sha_transform(sha256_ctx *ctx, const u8 d[64])
{
    u32 m[64], a,b,c,dd,e,f,g,h,t1,t2;
    int i;
    for (i = 0; i < 16; i++)
        m[i] = ((u32)d[i*4]<<24)|((u32)d[i*4+1]<<16)|((u32)d[i*4+2]<<8)|((u32)d[i*4+3]);
    for (i = 16; i < 64; i++) {
        u32 s0 = rotr(m[i-15],7)^rotr(m[i-15],18)^(m[i-15]>>3);
        u32 s1 = rotr(m[i-2],17)^rotr(m[i-2],19)^(m[i-2]>>10);
        m[i] = m[i-16] + s0 + m[i-7] + s1;
    }
    a=ctx->state[0]; b=ctx->state[1]; c=ctx->state[2]; dd=ctx->state[3];
    e=ctx->state[4]; f=ctx->state[5]; g=ctx->state[6]; h=ctx->state[7];
    for (i = 0; i < 64; i++) {
        u32 S1 = rotr(e,6)^rotr(e,11)^rotr(e,25);
        u32 ch = (e & f) ^ ((~e) & g);
        t1 = h + S1 + ch + sha_k[i] + m[i];
        u32 S0 = rotr(a,2)^rotr(a,13)^rotr(a,22);
        u32 maj = (a & b) ^ (a & c) ^ (b & c);
        t2 = S0 + maj;
        h=g; g=f; f=e; e=dd+t1; dd=c; c=b; b=a; a=t1+t2;
    }
    ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=dd;
    ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
}
static void sha_init(sha256_ctx *ctx)
{
    ctx->datalen=0; ctx->bitlen=0;
    ctx->state[0]=0x6a09e667; ctx->state[1]=0xbb67ae85; ctx->state[2]=0x3c6ef372; ctx->state[3]=0xa54ff53a;
    ctx->state[4]=0x510e527f; ctx->state[5]=0x9b05688c; ctx->state[6]=0x1f83d9ab; ctx->state[7]=0x5be0cd19;
}
static void sha_update(sha256_ctx *ctx, const u8 *data, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}
static void sha_final(sha256_ctx *ctx, u8 hash[32])
{
    size_t i = ctx->datalen;
    ctx->bitlen += (u64)ctx->datalen * 8;
    ctx->data[i++] = 0x80;
    if (i > 56) {
        while (i < 64) ctx->data[i++] = 0;
        sha_transform(ctx, ctx->data);
        i = 0;
    }
    while (i < 56) ctx->data[i++] = 0;
    for (int j = 0; j < 8; j++)
        ctx->data[56 + j] = (u8)(ctx->bitlen >> (56 - j*8));
    sha_transform(ctx, ctx->data);
    for (int j = 0; j < 4; j++) {
        for (int k = 0; k < 8; k++)
            hash[k*4 + j] = (u8)(ctx->state[k] >> (24 - j*8));
    }
}
static void sha256_buf(const u8 *data, size_t len, char hexout[65])
{
    sha256_ctx ctx; u8 h[32];
    sha_init(&ctx); sha_update(&ctx, data, len); sha_final(&ctx, h);
    for (int i = 0; i < 32; i++) sprintf(hexout + i*2, "%02x", h[i]);
    hexout[64] = 0;
}

/* ---------------- JSON helpers ---------------- */

static void json_escape(FILE *f, const char *s)
{
    if (!s) s = "";
    fputc('"', f);
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        switch (c) {
        case '"': fputs("\\\"", f); break;
        case '\\': fputs("\\\\", f); break;
        case '\n': fputs("\\n", f); break;
        case '\r': fputs("\\r", f); break;
        case '\t': fputs("\\t", f); break;
        default:
            if (c < 0x20) fprintf(f, "\\u%04x", c);
            else fputc(c, f);
        }
    }
    fputc('"', f);
}

static void json_esc_str(char *out, size_t outsz, const char *s)
{
    FILE *f = fmemopen(out, outsz, "w");
    if (!f) { snprintf(out, outsz, "\"\""); return; }
    json_escape(f, s);
    fclose(f);
}

static void json_esc_file(FILE *f, const char *s) { json_escape(f, s); }

/* ---------------- config ---------------- */

static char *read_file_all(const char *path, size_t *outlen)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long n = ftell(f);
    if (n < 0) { fclose(f); return NULL; }
    rewind(f);
    char *b = malloc((size_t)n + 1);
    if (!b) { fclose(f); return NULL; }
    size_t r = fread(b, 1, (size_t)n, f);
    b[r] = 0;
    fclose(f);
    if (outlen) *outlen = r;
    return b;
}

static const char *find_key(const char *json, const char *key)
{
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = json;
    while ((p = strstr(p, pat)) != NULL) {
        const char *q = p + strlen(pat);
        while (*q && isspace((unsigned char)*q)) q++;
        if (*q == ':') {
            q++;
            while (*q && isspace((unsigned char)*q)) q++;
            return q;
        }
        p += strlen(pat);
    }
    return NULL;
}

static int config_int(const char *json, const char *key, int def)
{
    const char *p = find_key(json, key);
    if (!p) return def;
    if (*p == '"') p++;
    char *end = NULL;
    long v = strtol(p, &end, 10);
    if (end == p) return def;
    return (int)v;
}

static double config_double(const char *json, const char *key, double def)
{
    const char *p = find_key(json, key);
    if (!p) return def;
    if (*p == '"') p++;
    char *end = NULL;
    double v = strtod(p, &end);
    if (end == p) return def;
    return v;
}

static int config_string(const char *json, const char *key, char *out, size_t outsz)
{
    const char *p = find_key(json, key);
    if (!p || *p != '"') return 0;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < outsz) {
        if (*p == '\\' && p[1]) p++;
        out[i++] = *p++;
    }
    out[i] = 0;
    return 1;
}

/* ---------------- ELF / loader ---------------- */

static int read_sec_name_buf(const char *base, Elf64_Shdr *shstr, size_t shnum,
                             Elf64_Shdr *sh, const char **out)
{
    (void)shnum;
    if (sh->sh_name >= shstr->sh_size) { *out = ""; return -1; }
    *out = base + shstr->sh_offset + sh->sh_name;
    return 0;
}

struct loaded_prog {
    int fd;
    int prog_type;
    int is_tracepoint;
    char secname[64];
    char event[64];
    char func[128];
    char label[64];
    int attached;
};

struct perf_ctx {
    int fd;
    int prog_idx;
    void *map;
    size_t map_len;
    u32 data_pages;
    int cpu;
};

static int perf_page_size = 4096;
static struct loaded_prog progs[8];
static int nprogs = 0;
static int map_fds[16];
static int nmaps = 0;
static struct perf_ctx pctx[128];
static int npctx = 0;
static int attach_fds[16];
static int nattach = 0;
static int online_cpus = 1;

static int func_in_kallsyms(const char *name)
{
    FILE *f = fopen("/proc/kallsyms", "r");
    if (!f) return 0;
    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        char addr[32], type[8], sym[256];
        if (sscanf(line, "%31s %7s %255s", addr, type, sym) == 3) {
            if (strcmp(sym, name) == 0) { found = 1; break; }
        }
    }
    fclose(f);
    return found;
}

static const char *detect_execve_sym(void)
{
    static const char *cands[] = {"__arm64_sys_execve", "__x64_sys_execve", "sys_execve", "SyS_execve"};
    for (size_t i = 0; i < sizeof(cands)/sizeof(cands[0]); i++) {
        if (func_in_kallsyms(cands[i])) return cands[i];
    }
    return NULL;
}

static int apply_relocs(const u8 *file, size_t filesz, Elf64_Shdr *secs, int shnum,
                        int target_idx, struct bpf_insn_h *insns, size_t ninsns)
{
    for (int i = 0; i < shnum; i++) {
        Elf64_Shdr *r = &secs[i];
        if (r->sh_type != SHT_REL || (int)r->sh_info != target_idx) continue;
        size_t nrel = r->sh_size / sizeof(Elf64_Rel);
        for (size_t j = 0; j < nrel; j++) {
            if (r->sh_offset + (j+1)*sizeof(Elf64_Rel) > filesz) return -1;
            Elf64_Rel rel;
            memcpy(&rel, file + r->sh_offset + j*sizeof(Elf64_Rel), sizeof(rel));
            unsigned type = ELF64_R_TYPE(rel.r_info);
            unsigned symidx = ELF64_R_SYM(rel.r_info);
            size_t off = rel.r_offset;
            if (off % 8 != 0) continue;
            size_t ix = off / 8;
            if (ix >= ninsns) continue;
            if (type != 1 /* R_BPF_64_64 */) continue;
            // Find symbol table section.
            Elf64_Shdr *symtab = NULL, *strtab = NULL;
            for (int k = 0; k < shnum; k++) {
                if (secs[k].sh_type == SHT_SYMTAB) { symtab = &secs[k]; break; }
            }
            if (!symtab) return -1;
            if (symtab->sh_link < (unsigned)shnum) strtab = &secs[symtab->sh_link];
            if (symidx * sizeof(Elf64_Sym) + sizeof(Elf64_Sym) > symtab->sh_size) return -1;
            Elf64_Sym sym;
            memcpy(&sym, file + symtab->sh_offset + symidx*sizeof(Elf64_Sym), sizeof(sym));
            // Map symbol by offset in maps section; map index = value / 20.
            int map_idx = (int)(sym.st_value / sizeof(struct bpf_map_def_h));
            if (map_idx < 0 || map_idx >= nmaps) {
                const char *sname = "";
                if (strtab && sym.st_name < strtab->sh_size)
                    sname = file + strtab->sh_offset + sym.st_name;
                logmsg("unknown relocation symbol %s value=%llu", sname, (unsigned long long)sym.st_value);
                return -1;
            }
            if (ix + 1 >= ninsns) return -1;
            insns[ix].regs = (u8)((insns[ix].regs & 0x0f) | (1 << 4)); /* src_reg = BPF_PSEUDO_MAP_FD */
            insns[ix].imm = map_fds[map_idx];
            insns[ix+1].imm = 0;
            insns[ix+1].off = 0;
        }
    }
    return 0;
}

static int load_bpf_object(const char *path)
{
    size_t filesz = 0;
    char *file = read_file_all(path, &filesz);
    if (!file) {
        logmsg("cannot read bpf object %s: %s", path, strerror(errno));
        return -1;
    }
    Elf64_Ehdr eh;
    if (filesz < sizeof(eh)) { logmsg("bpf object too small"); free(file); return -1; }
    memcpy(&eh, file, sizeof(eh));
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_ident[EI_CLASS] != ELFCLASS64) {
        logmsg("invalid ELF bpf object");
        free(file); return -1;
    }
    if (eh.e_shoff + (size_t)eh.e_shnum * eh.e_shentsize > filesz) {
        logmsg("invalid ELF section table");
        free(file); return -1;
    }
    Elf64_Shdr *secs = calloc(eh.e_shnum, sizeof(Elf64_Shdr));
    for (int i = 0; i < eh.e_shnum; i++)
        memcpy(&secs[i], file + eh.e_shoff + (size_t)i*eh.e_shentsize, sizeof(Elf64_Shdr));
    Elf64_Shdr *shstr = &secs[eh.e_shstrndx];

    // Create maps from "maps" section.
    int maps_sec_idx = -1;
    for (int i = 0; i < eh.e_shnum; i++) {
        const char *nm;
        read_sec_name_buf(file, shstr, eh.e_shnum, &secs[i], &nm);
        if (strcmp(nm, "maps") == 0) { maps_sec_idx = i; break; }
    }
    if (maps_sec_idx >= 0) {
        Elf64_Shdr *ms = &secs[maps_sec_idx];
        size_t n = ms->sh_size / sizeof(struct bpf_map_def_h);
        for (size_t i = 0; i < n && nmaps < 16; i++) {
            struct bpf_map_def_h md;
            memcpy(&md, file + ms->sh_offset + i*sizeof(md), sizeof(md));
            struct attr_map_create a;
            memset(&a, 0, sizeof(a));
            a.map_type = md.type;
            a.key_size = md.key_size;
            a.value_size = md.value_size;
            a.max_entries = md.max_entries;
            a.map_flags = md.map_flags;
            int fd = bpf_sys(BPF_MAP_CREATE_CMD, &a, sizeof(a));
            if (fd < 0) {
                logmsg("BPF_MAP_CREATE %zu failed: %s", i, strerror(errno));
                free(secs); free(file); return -1;
            }
            map_fds[nmaps++] = fd;
        }
    }
    // Find license section contents.
    const char *license = "GPL";
    for (int i = 0; i < eh.e_shnum; i++) {
        const char *nm;
        read_sec_name_buf(file, shstr, eh.e_shnum, &secs[i], &nm);
        if (strcmp(nm, "license") == 0 && secs[i].sh_size > 0) {
            license = file + secs[i].sh_offset;
            break;
        }
    }
    // Load each kprobe program section.
    static char bpf_log[65536];
    for (int i = 0; i < eh.e_shnum && nprogs < 8; i++) {
        Elf64_Shdr *s = &secs[i];
        const char *nm;
        read_sec_name_buf(file, shstr, eh.e_shnum, s, &nm);
        int is_kprobe = strncmp(nm, "kprobe/", 7) == 0;
        int is_tp = strncmp(nm, "tracepoint/", 11) == 0;
        if (!is_kprobe && !is_tp) continue;
        if (s->sh_size == 0 || s->sh_size % 8 != 0) continue;
        size_t ninsns = s->sh_size / 8;
        struct bpf_insn_h *insns = calloc(ninsns, sizeof(struct bpf_insn_h));
        memcpy(insns, file + s->sh_offset, s->sh_size);
        if (apply_relocs(file, filesz, secs, eh.e_shnum, i, insns, ninsns) != 0) {
            logmsg("relocation failed for %s", nm);
            free(insns);
            continue;
        }
        const char *want = is_kprobe ? nm + 7 : nm + 11;
        char target_func[128] = "";
        char event[64] = "";
        char label[64] = "";
        int prog_type = is_kprobe ? 2 : 5; /* KPROBE or TRACEPOINT */
        if (is_tp) {
            snprintf(target_func, sizeof(target_func), "%s", want);
            snprintf(event, sizeof(event), "hound_sys");
            snprintf(label, sizeof(label), "raw_syscalls:sys_enter");
        } else if (strcmp(want, "tcp_v4_connect") == 0) {
            snprintf(target_func, sizeof(target_func), "tcp_v4_connect");
            snprintf(event, sizeof(event), "hound_tcp4");
            snprintf(label, sizeof(label), "tcp_v4_connect");
        } else if (strcmp(want, "tcp_v6_connect") == 0) {
            snprintf(target_func, sizeof(target_func), "tcp_v6_connect");
            snprintf(event, sizeof(event), "hound_tcp6");
            snprintf(label, sizeof(label), "tcp_v6_connect");
        } else if (strcmp(want, "execve") == 0) {
            const char *sym = detect_execve_sym();
            if (!sym) { logmsg("execve kprobe skipped: no execve symbol in kallsyms"); free(insns); continue; }
            snprintf(target_func, sizeof(target_func), "%s", sym);
            snprintf(event, sizeof(event), "hound_exec");
            snprintf(label, sizeof(label), "execve");
        } else {
            snprintf(target_func, sizeof(target_func), "%s", want);
            snprintf(event, sizeof(event), "hound_%s", want);
            snprintf(label, sizeof(label), "%s", want);
        }
        if (is_kprobe && !func_in_kallsyms(target_func)) {
            logmsg("kprobe target %s not present in kallsyms; skipping %s", target_func, label);
            free(insns);
            continue;
        }
        struct attr_prog_load a;
        memset(&a, 0, sizeof(a));
        memset(bpf_log, 0, sizeof(bpf_log));
        a.prog_type = prog_type;
        a.insn_cnt = (u32)ninsns;
        a.insns = (u64)(uintptr_t)insns;
        a.license = (u64)(uintptr_t)license;
        a.log_level = 1;
        a.log_size = sizeof(bpf_log);
        a.log_buf = (u64)(uintptr_t)bpf_log;
        int fd = bpf_sys(BPF_PROG_LOAD_CMD, &a, sizeof(a));
        if (fd < 0) {
            logmsg("BPF_PROG_LOAD %s failed: %s", label, strerror(errno));
            logmsg("verifier: %s", bpf_log);
            free(insns);
            free(secs); free(file);
            return -1;
        }
        free(insns);
        struct loaded_prog *p = &progs[nprogs++];
        memset(p, 0, sizeof(*p));
        p->fd = fd;
        p->prog_type = prog_type;
        p->is_tracepoint = is_tp;
        snprintf(p->secname, sizeof(p->secname), "%s", nm);
        snprintf(p->event, sizeof(p->event), "%s", event);
        snprintf(p->func, sizeof(p->func), "%s", target_func);
        snprintf(p->label, sizeof(p->label), "%s", label);
    }
    free(secs);
    free(file);
    if (nprogs == 0) { logmsg("no kprobe programs loaded"); return -1; }
    return 0;
}

static int read_int_file(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int v = -1;
    if (fscanf(f, "%d", &v) != 1) v = -1;
    fclose(f);
    return v;
}

static int write_tracefs(const char *path, const char *text, int append)
{
    int flags = O_WRONLY;
    if (append) flags |= O_APPEND;
    int fd = open(path, flags);
    if (fd < 0) return -1;
    ssize_t n = write(fd, text, strlen(text));
    int e = errno;
    close(fd);
    if (n != (ssize_t)strlen(text)) { errno = e; return -1; }
    return 0;
}

static int attach_all(void)
{
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) page = 4096;
    perf_page_size = (int)page;
    long ncpu = sysconf(_SC_NPROCESSORS_CONF);
    if (ncpu <= 0) ncpu = 1;
    if (ncpu > 64) ncpu = 64;
    online_cpus = (int)ncpu;
    if (nmaps < 1) { logmsg("BPF perf event array map missing"); return -1; }
    int perf_map_fd = map_fds[0];

    // 1. Create per-CPU BPF_OUTPUT perf events and register in perf_event_array.
    for (int cpu = 0; cpu < online_cpus && npctx < 128; cpu++) {
        struct perf_event_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.type = PERF_TYPE_SOFTWARE;
        attr.size = sizeof(attr);
        attr.config = PERF_COUNT_SW_BPF_OUTPUT;
        attr.sample_period = 1;
        attr.sample_type = PERF_SAMPLE_RAW;
        attr.wakeup_events = 1;
        attr.disabled = 0;
        int fd = (int)syscall(__NR_perf_event_open, &attr, -1, cpu, -1, 8 /* CLOEXEC */);
        if (fd < 0) {
            logmsg("perf output event cpu=%d failed: %s", cpu, strerror(errno));
            continue;
        }
        size_t data_pages = 8;
        size_t map_len = (data_pages + 1) * (size_t)perf_page_size;
        void *m = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (m == MAP_FAILED) {
            logmsg("perf output mmap cpu=%d failed: %s", cpu, strerror(errno));
            close(fd);
            continue;
        }
        struct attr_map_elem me;
        memset(&me, 0, sizeof(me));
        me.map_fd = (u32)perf_map_fd;
        u32 key = (u32)cpu;
        u32 val = (u32)fd;
        me.key = (u64)(uintptr_t)&key;
        me.value = (u64)(uintptr_t)&val;
        me.flags = 0;
        if (bpf_sys(BPF_MAP_UPDATE_ELEM_CMD, &me, sizeof(me)) != 0) {
            logmsg("perf map update cpu=%d failed: %s", cpu, strerror(errno));
            munmap(m, map_len);
            close(fd);
            continue;
        }
        struct perf_ctx *pc = &pctx[npctx++];
        pc->fd = fd; pc->prog_idx = -1; pc->map = m; pc->map_len = map_len;
        pc->data_pages = (u32)data_pages; pc->cpu = cpu;
    }
    if (npctx == 0) { logmsg("no perf output rings available"); return -1; }

    // 2. Attach each kprobe BPF program to its tracepoint. Linux 4.14 allows a
    // single BPF program per tracepoint, and the tracepoint program is global;
    // one perf event attachment (cpu 0) is sufficient.
    int any_attached = 0;
    for (int pi = 0; pi < nprogs; pi++) {
        struct loaded_prog *p = &progs[pi];
        char evdef[256];
        char deldef[128];
        char enpath[256];
        char idpath[256];
        int tid = -1;
        if (p->is_tracepoint) {
            snprintf(idpath, sizeof(idpath), TRACEFS "/events/raw_syscalls/sys_enter/id");
            tid = read_int_file(idpath);
            snprintf(enpath, sizeof(enpath), TRACEFS "/events/raw_syscalls/sys_enter/enable");
            if (tid < 0) {
                logmsg("failed to read raw_syscalls sys_enter tracepoint id");
                continue;
            }
        } else {
            snprintf(evdef, sizeof(evdef), "p:hound/%s %s\n", p->event, p->func);
            snprintf(deldef, sizeof(deldef), "-:hound/%s\n", p->event);
            write_tracefs(TRACEFS "/kprobe_events", deldef, 1);
            if (write_tracefs(TRACEFS "/kprobe_events", evdef, 1) != 0) {
                logmsg("failed to create kprobe event %s for %s: %s", p->event, p->func, strerror(errno));
                continue;
            }
            snprintf(idpath, sizeof(idpath), TRACEFS "/events/hound/%s/id", p->event);
            tid = read_int_file(idpath);
            if (tid < 0) {
                logmsg("failed to read tracepoint id for %s", p->event);
                write_tracefs(TRACEFS "/kprobe_events", deldef, 1);
                continue;
            }
            snprintf(enpath, sizeof(enpath), TRACEFS "/events/hound/%s/enable", p->event);
            write_tracefs(enpath, "1\n", 0);
        }
        struct perf_event_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.type = PERF_TYPE_TRACEPOINT;
        attr.size = sizeof(attr);
        attr.config = (u64)tid;
        attr.sample_period = 1;
        attr.sample_type = PERF_SAMPLE_RAW;
        attr.wakeup_events = 1;
        attr.disabled = 1;
        int afd = (int)syscall(__NR_perf_event_open, &attr, -1, 0, -1, 8);
        if (afd < 0) {
            logmsg("perf_event_open tracepoint %s failed: %s", p->label, strerror(errno));
            if (!p->is_tracepoint) write_tracefs(TRACEFS "/kprobe_events", deldef, 1);
            continue;
        }
        if (ioctl(afd, PERF_EVENT_IOC_SET_BPF, p->fd) != 0) {
            logmsg("PERF_EVENT_IOC_SET_BPF %s failed: %s", p->label, strerror(errno));
            close(afd);
            if (!p->is_tracepoint) write_tracefs(TRACEFS "/kprobe_events", deldef, 1);
            continue;
        }
        if (ioctl(afd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
            logmsg("PERF_EVENT_IOC_ENABLE %s failed: %s", p->label, strerror(errno));
            close(afd);
            if (!p->is_tracepoint) write_tracefs(TRACEFS "/kprobe_events", deldef, 1);
            continue;
        }
        if (nattach < 16) attach_fds[nattach++] = afd;
        p->attached = 1;
        any_attached = 1;
        logmsg("attached kprobe %s -> %s (%s) perf_output_cpus=%d", p->label, p->func, p->event, npctx);
    }
    return any_attached ? 0 : -1;
}

static void detach_all(void)
{
    for (int i = 0; i < nattach; i++) {
        if (attach_fds[i] >= 0) {
            ioctl(attach_fds[i], PERF_EVENT_IOC_DISABLE, 0);
            close(attach_fds[i]);
            attach_fds[i] = -1;
        }
    }
    nattach = 0;
    for (int i = 0; i < npctx; i++) {
        if (pctx[i].fd >= 0) {
            if (pctx[i].map && pctx[i].map != MAP_FAILED) munmap(pctx[i].map, pctx[i].map_len);
            close(pctx[i].fd);
            pctx[i].fd = -1;
        }
    }
    npctx = 0;
    for (int i = 0; i < nprogs; i++) {
        if (progs[i].is_tracepoint) continue;
        char enpath[256];
        snprintf(enpath, sizeof(enpath), TRACEFS "/events/hound/%s/enable", progs[i].event);
        write_tracefs(enpath, "0\n", 0);
        char deldef[128];
        snprintf(deldef, sizeof(deldef), "-:hound/%s\n", progs[i].event);
        write_tracefs(TRACEFS "/kprobe_events", deldef, 1);
    }
    for (int i = 0; i < nprogs; i++) {
        if (progs[i].fd >= 0) close(progs[i].fd);
        progs[i].fd = -1;
    }
    for (int i = 0; i < nmaps; i++) {
        if (map_fds[i] >= 0) close(map_fds[i]);
        map_fds[i] = -1;
    }
}

/* ---------------- actor state / scoring ---------------- */

struct kvevent {
    u64 wall_ns;
    u64 mono_ns;
    u32 pid;
    u32 event_type; /* 1 v4, 2 v6, 3 execve */
    u32 family;
    u32 port;
    u8 ip[16];
    char comm[16];
};

struct actor {
    int used;
    u32 pid;
    char comm[16];
    struct kvevent events[MAX_EVENTS];
    int nev;
    u64 last_alert_ns;
    u64 total_seen;
};

static struct actor actors[MAX_ACTORS];
static int nactors = 0;
static u64 mono_to_wall_offset_ns = 0;
static long alert_counter = 0;

static u64 now_mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u64)ts.tv_sec * 1000000000ULL + (u64)ts.tv_nsec;
}
static u64 now_wall_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (u64)ts.tv_sec * 1000000000ULL + (u64)ts.tv_nsec;
}
static void fmt_rfc3339(u64 wall_ns, char *out, size_t outsz)
{
    time_t sec = (time_t)(wall_ns / 1000000000ULL);
    long nsec = (long)(wall_ns % 1000000000ULL);
    struct tm tm;
    gmtime_r(&sec, &tm);
    char base[32];
    strftime(base, sizeof(base), "%Y-%m-%dT%H:%M:%S", &tm);
    if (nsec == 0) snprintf(out, outsz, "%sZ", base);
    else snprintf(out, outsz, "%s.%09ldZ", base, nsec);
}

static void ip_to_str(const u8 *ip, u32 family, char *out, size_t outsz)
{
    if (family == 10) inet_ntop(AF_INET6, ip, out, (socklen_t)outsz);
    else inet_ntop(AF_INET, ip, out, (socklen_t)outsz);
}

static struct actor *find_actor(u32 pid)
{
    for (int i = 0; i < nactors; i++)
        if (actors[i].used && actors[i].pid == pid) return &actors[i];
    for (int i = 0; i < nactors; i++) {
        if (!actors[i].used) {
            memset(&actors[i], 0, sizeof(actors[i]));
            actors[i].used = 1; actors[i].pid = pid;
            return &actors[i];
        }
    }
    if (nactors < MAX_ACTORS) {
        memset(&actors[nactors], 0, sizeof(actors[nactors]));
        actors[nactors].used = 1; actors[nactors].pid = pid;
        return &actors[nactors++];
    }
    // Recycle slot 0.
    int old = 0;
    memset(&actors[0], 0, sizeof(actors[0]));
    actors[0].used = 1; actors[0].pid = pid;
    (void)old;
    return &actors[0];
}

static u64 proc_starttime(int pid)
{
    char path[64], buf[4096];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    size_t n = fread(buf, 1, sizeof(buf)-1, f);
    fclose(f);
    buf[n] = 0;
    char *rp = strrchr(buf, ')');
    if (!rp) return 0;
    char *p = rp + 1;
    // fields: state(3)=idx0, ppid(4)=1 ... starttime(22)=19
    for (int field = 3; field <= 22; field++) {
        while (*p == ' ') p++;
        char *start = p;
        while (*p && *p != ' ' && *p != '\n') p++;
        if (field == 22) {
            return strtoull(start, NULL, 10);
        }
        if (!*p) break;
    }
    return 0;
}

struct score_signal {
    const char *name;
    int score;
    char details[1024];
};

static int clamp100(int x) { return x < 0 ? 0 : (x > 100 ? 100 : x); }

static void mkdir_p(const char *dir)
{
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", dir);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = 0;
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    mkdir(tmp, 0755);
}

static void append_incident(const char *alert_id, const char *timestamp,
                            const char *evpath, const char *sha)
{
    mkdir_p(evidence_dir);
    char incpath[PATH_MAX];
    snprintf(incpath, sizeof(incpath), "%s/incidents.jsonl", evidence_dir);
    char prev[65] = "";
    FILE *f = fopen(incpath, "r");
    if (f) {
        char line[4096];
        while (fgets(line, sizeof(line), f)) {
            char *p = strstr(line, "\"sha256\":\"");
            if (p) {
                p += strlen("\"sha256\":\"");
                int i = 0;
                while (i < 64 && p[i] && p[i] != '"') { prev[i] = p[i]; i++; }
                prev[i] = 0;
            }
        }
        fclose(f);
    }
    f = fopen(incpath, "a");
    if (!f) return;
    chmod(incpath, 0640);
    fprintf(f, "{\"timestamp\":");
    json_escape(f, timestamp);
    fprintf(f, ",\"alert_id\":");
    json_escape(f, alert_id);
    fprintf(f, ",\"evidence_file\":");
    json_escape(f, evpath);
    fprintf(f, ",\"sha256\":");
    json_escape(f, sha);
    fprintf(f, ",\"prev_hash\":");
    json_escape(f, prev);
    fprintf(f, "}\n");
    fclose(f);
}

static void send_unix_socket(const char *payload)
{
    if (!respond_socket[0]) return;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", respond_socket);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
        size_t len = strlen(payload);
        ssize_t w = write(fd, payload, len);
        (void)w;
        // Optionally consume ack briefly (non-blocking-ish).
        struct timeval tv = {2, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        char ack[256];
        ssize_t r = read(fd, ack, sizeof(ack));
        (void)r;
    } else {
        logmsg("respond socket %s connect failed: %s", respond_socket, strerror(errno));
    }
    close(fd);
}

static void emit_alert(struct actor *a, struct score_signal *sigs, int nsigs, int total,
                       u64 earliest, u64 latest)
{
    char id[32];
    alert_counter++;
    u64 r = now_wall_ns();
    snprintf(id, sizeof(id), "ebpf-%lx-%ld", (unsigned long)((r ^ (u64)getpid()) & 0xffffffffffffULL), alert_counter);
    char ts[64], wstart[64], wend[64];
    fmt_rfc3339(latest, ts, sizeof(ts));
    fmt_rfc3339(earliest, wstart, sizeof(wstart));
    fmt_rfc3339(latest, wend, sizeof(wend));
    double wsecs = (latest > earliest) ? (double)(latest - earliest) / 1e9 : 0.0;
    u64 starttime = proc_starttime((int)a->pid);
    char comm[17];
    memcpy(comm, a->comm, 16); comm[16] = 0;
    // Ensure comm printable.
    for (int i = 0; i < 16 && comm[i]; i++) if (!isprint((unsigned char)comm[i])) comm[i] = '?';

    // Evidence file path and save BEFORE any response action.
    mkdir_p(evidence_dir);
    char compact_ts[64];
    time_t sec = (time_t)(latest / 1000000000ULL);
    struct tm tm; gmtime_r(&sec, &tm);
    strftime(compact_ts, sizeof(compact_ts), "%Y%m%dT%H%M%S", &tm);
    char evpath[PATH_MAX];
    snprintf(evpath, sizeof(evpath), "%s/%s.000Z-%s.json", evidence_dir, compact_ts, id);
    FILE *ef = fopen(evpath, "w");
    if (!ef) {
        logmsg("failed to open evidence %s: %s", evpath, strerror(errno));
        return;
    }
    chmod(evpath, 0640);
    fprintf(ef, "{\n  \"schema\": \"hound.evidence.v1\",\n  \"alert_id\": ");
    json_escape(ef, id);
    fprintf(ef, ",\n  \"source\": \"ebpf\",\n  \"timestamp\": ");
    json_escape(ef, ts);
    fprintf(ef, ",\n  \"actor\": {\"type\": \"pid\", \"pid\": %u, \"comm\": ", a->pid);
    json_escape(ef, comm);
    fprintf(ef, ", \"starttime\": %llu},\n  \"signals\": [", (unsigned long long)starttime);
    for (int i = 0; i < nsigs; i++) {
        if (i) fprintf(ef, ",");
        fprintf(ef, "{\"name\": ");
        json_escape(ef, sigs[i].name);
        fprintf(ef, ", \"score\": %d, \"details\": %s}", sigs[i].score, sigs[i].details);
    }
    fprintf(ef, "],\n  \"score\": %d,\n  \"window\": {\"start\": ", total);
    json_escape(ef, wstart);
    fprintf(ef, ", \"end\": ");
    json_escape(ef, wend);
    fprintf(ef, ", \"seconds\": %.3f},\n  \"ebpf\": {\"pid\": %u, \"comm\": ", wsecs, a->pid);
    json_escape(ef, comm);
    fprintf(ef, ", \"starttime\": %llu, \"events\": [", (unsigned long long)starttime);
    int start_i = a->nev > 200 ? a->nev - 200 : 0;
    for (int i = start_i; i < a->nev; i++) {
        struct kvevent *ev = &a->events[i];
        char ets[64], ipstr[INET6_ADDRSTRLEN];
        fmt_rfc3339(ev->wall_ns, ets, sizeof(ets));
        ip_to_str(ev->ip, ev->family, ipstr, sizeof(ipstr));
        if (i > start_i) fprintf(ef, ",");
        fprintf(ef, "{\"ts\": ");
        json_escape(ef, ets);
        fprintf(ef, ", \"dst_ip\": ");
        json_escape(ef, ipstr);
        fprintf(ef, ", \"dst_port\": %u, \"result\": \"attempt\", \"event_type\": ", ev->port);
        json_escape(ef, ev->event_type == 3 ? "execve" : "connect");
        fprintf(ef, "}");
    }
    fprintf(ef, "]},\n  \"response\": []\n}\n");
    fflush(ef);
    fclose(ef);
    chmod(evpath, 0640);

    // Compute sha256 and append incident chain summary.
    size_t evlen = 0;
    char *evbuf = read_file_all(evpath, &evlen);
    char sha[65] = "";
    if (evbuf) { sha256_buf((const u8 *)evbuf, evlen, sha); free(evbuf); }
    append_incident(id, ts, evpath, sha);

    // Build alert JSON (hound.alert.v1).
    char alert_buf[8192];
    FILE *af = fmemopen(alert_buf, sizeof(alert_buf), "w");
    if (!af) return;
    fprintf(af, "{\"schema\":\"hound.alert.v1\",\"id\":");
    json_escape(af, id);
    fprintf(af, ",\"timestamp\":");
    json_escape(af, ts);
    fprintf(af, ",\"source\":\"ebpf\",\"actor\":{\"type\":\"pid\",\"pid\":%u,\"comm\":", a->pid);
    json_escape(af, comm);
    fprintf(af, ",\"starttime\":%llu},\"signals\":[", (unsigned long long)starttime);
    for (int i = 0; i < nsigs; i++) {
        if (i) fprintf(af, ",");
        fprintf(af, "{\"name\":");
        json_escape(af, sigs[i].name);
        fprintf(af, ",\"score\":%d,\"details\":%s}", sigs[i].score, sigs[i].details);
    }
    fprintf(af, "],\"score\":%d,\"threshold\":%d,\"window\":{\"start\":", total, threshold);
    json_escape(af, wstart);
    fprintf(af, ",\"end\":");
    json_escape(af, wend);
    fprintf(af, ",\"seconds\":%.3f},\"evidence_ref\":", wsecs);
    json_escape(af, evpath);
    fprintf(af, ",\"recommended_actions\":[\"kill_process\"]}\n");
    fflush(af);
    fclose(af);

    if (opt_stdout) {
        fputs(alert_buf, stdout);
        fflush(stdout);
    }
    if (alert_file[0]) {
        FILE *out = fopen(alert_file, "a");
        if (out) {
            chmod(alert_file, 0640);
            fputs(alert_buf, out);
            fclose(out);
        } else {
            logmsg("cannot write alert file %s: %s", alert_file, strerror(errno));
        }
    }
    if (respond_socket[0] && !opt_dry_run) {
        send_unix_socket(alert_buf);
    }
    logmsg("ALERT id=%s pid=%u comm=%s score=%d signals=%d evidence_ref=%s", id, a->pid, comm, total, nsigs, evpath);
}

static void process_kernel_event(const struct bpf_event_h *ke)
{
    struct actor *a = find_actor(ke->pid);
    a->total_seen++;
    memcpy(a->comm, ke->comm, 16);
    u64 mono = ke->timestamp_ns ? ke->timestamp_ns : now_mono_ns();
    u64 wall = mono + mono_to_wall_offset_ns;
    struct kvevent ev;
    memset(&ev, 0, sizeof(ev));
    ev.wall_ns = wall; ev.mono_ns = mono; ev.pid = ke->pid;
    ev.event_type = ke->event_type; ev.family = ke->family; ev.port = ke->port;
    memcpy(ev.ip, ke->ip, 16); memcpy(ev.comm, ke->comm, 16);
    // Deduplicate same syscall observed by both kprobe and tracepoint fallback.
    for (int j = a->nev - 1; j >= 0 && j >= a->nev - 8; j--) {
        struct kvevent *prev = &a->events[j];
        int same_kind = (prev->event_type == ev.event_type) ||
                        ((prev->event_type == 1 || prev->event_type == 2) &&
                         (ev.event_type == 1 || ev.event_type == 2));
        int dup = 0;
        if (same_kind && (prev->port != 0 || ev.port != 0)) {
            dup = (prev->port == ev.port) && memcmp(prev->ip, ev.ip, 16) == 0;
        } else if (same_kind && ev.event_type == 3) {
            dup = memcmp(prev->comm, ev.comm, 16) == 0;
        }
        if (dup) {
            u64 d = prev->wall_ns > ev.wall_ns ? prev->wall_ns - ev.wall_ns : ev.wall_ns - prev->wall_ns;
            if (d < 5000000ULL) return;
        }
    }
    if (a->nev >= MAX_EVENTS) {
        memmove(a->events, a->events + 1, (MAX_EVENTS - 1) * sizeof(struct kvevent));
        a->nev = MAX_EVENTS - 1;
    }
    a->events[a->nev++] = ev;
    u64 cutoff = wall - (u64)(window_seconds * 1e9);
    int first = 0;
    while (first < a->nev && a->events[first].wall_ns < cutoff) first++;
    if (first > 0) {
        memmove(a->events, a->events + first, (size_t)(a->nev - first) * sizeof(struct kvevent));
        a->nev -= first;
    }
    if (a->nev == 0) return;

    // Stats
    int connects = 0, execs = 0;
    int port_seen[65536 / 8];
    memset(port_seen, 0, sizeof(port_seen));
    int distinct_ports = 0;
    int hosts_n = 0;
    char hosts[64][INET6_ADDRSTRLEN];
    int host_ports[64];
    memset(host_ports, 0, sizeof(host_ports));
    int same_port_counts[64];
    int same_port_ports[64];
    int same_port_n = 0;
    memset(same_port_counts, 0, sizeof(same_port_counts));
    memset(same_port_ports, 0, sizeof(same_port_ports));
    u64 last_exec = 0;
    int post_exec_connects = 0;
    int post_exec_ports = 0;
    int post_exec_seen[64];
    memset(post_exec_seen, 0, sizeof(post_exec_seen));
    int earliest_idx = 0;
    u64 earliest = a->events[0].wall_ns, latest = a->events[a->nev-1].wall_ns;
    for (int i = 0; i < a->nev; i++) {
        struct kvevent *e = &a->events[i];
        if (e->wall_ns < earliest) earliest = e->wall_ns;
        if (e->wall_ns > latest) latest = e->wall_ns;
        if (e->event_type == 3) { execs++; if (e->wall_ns > last_exec) last_exec = e->wall_ns; continue; }
        connects++;
        if (e->port < 65536) {
            if (!(port_seen[e->port/8] & (1 << (e->port%8)))) {
                port_seen[e->port/8] |= (1 << (e->port%8));
                distinct_ports++;
            }
        }
        char ipstr[INET6_ADDRSTRLEN];
        ip_to_str(e->ip, e->family, ipstr, sizeof(ipstr));
        int hidx = -1;
        for (int h = 0; h < hosts_n; h++) if (strcmp(hosts[h], ipstr) == 0) { hidx = h; break; }
        if (hidx < 0 && hosts_n < 64) { strcpy(hosts[hosts_n], ipstr); hidx = hosts_n++; }
        if (hidx >= 0) {
            // count distinct ports per host using a simple bitmap per host (rare >64 distinct)
            if (e->port < 65536) {
                // track unique via searching prior events on this host
                int seen = 0;
                for (int j = 0; j < i; j++) {
                    if (a->events[j].event_type == 3 || a->events[j].port != e->port) continue;
                    char jip[INET6_ADDRSTRLEN];
                    ip_to_str(a->events[j].ip, a->events[j].family, jip, sizeof(jip));
                    if (strcmp(jip, ipstr) == 0) { seen = 1; break; }
                }
                if (!seen) host_ports[hidx]++;
            }
        }
        int sp = -1;
        for (int k = 0; k < same_port_n; k++) if (same_port_ports[k] == (int)e->port) { sp = k; break; }
        if (sp < 0 && same_port_n < 64) { same_port_ports[same_port_n] = (int)e->port; sp = same_port_n++; }
        if (sp >= 0) same_port_counts[sp]++;
        if (last_exec && e->wall_ns >= last_exec && e->wall_ns - last_exec <= 2000000000ULL) {
            post_exec_connects++;
            int pp = -1;
            for (int k = 0; k < 64; k++) if (post_exec_seen[k] && same_port_ports[k] == (int)e->port) { pp = 1; break; }
            if (pp < 0) {
                for (int k = 0; k < post_exec_ports; k++) {
                    // use post_exec_seen as marker indexed by k over events; simpler count unique via search
                }
                int seen = 0;
                for (int j = 0; j < i; j++) {
                    if (a->events[j].event_type == 3 || a->events[j].port != e->port) continue;
                    if (a->events[j].wall_ns < last_exec) continue;
                    seen = 1; break;
                }
                if (!seen) post_exec_ports++;
            }
        }
    }
    (void)execs;
    int max_host_ports = 0;
    for (int h = 0; h < hosts_n; h++) if (host_ports[h] > max_host_ports) max_host_ports = host_ports[h];
    int max_same_port = 0;
    for (int k = 0; k < same_port_n; k++) if (same_port_counts[k] > max_same_port) max_same_port = same_port_counts[k];
    // rapid burst within 1 second
    int rapid_burst = 0;
    for (int i = 0; i < a->nev; i++) {
        if (a->events[i].event_type == 3) continue;
        int c = 0;
        for (int j = i; j < a->nev; j++) {
            if (a->events[j].event_type == 3) continue;
            if (a->events[j].wall_ns >= a->events[i].wall_ns && a->events[j].wall_ns - a->events[i].wall_ns <= 1000000000ULL) c++;
        }
        if (c > rapid_burst) rapid_burst = c;
    }
    double span = (double)(latest - earliest) / 1e9;
    if (span < 1.0) span = 1.0;
    double rps = (double)connects / span;

    struct score_signal sigs[MAX_SIGNALS];
    int nsigs = 0;
    int total = 0;

    // probe_sweep
    int ps = 0;
    snprintf(sigs[nsigs].details, sizeof(sigs[nsigs].details),
             "{\"distinct_ports\":%d,\"distinct_hosts\":%d,\"connects\":%d,\"connect_rate\":%.3f}",
             distinct_ports, hosts_n, connects, rps);
    if (distinct_ports >= 5) ps += 25;
    if (distinct_ports >= 10) ps += 25;
    if (rps >= 3.0) ps += 10;
    if (rps >= 5.0) ps += 20;
    if (hosts_n >= 2) ps += 10;
    if (connects >= 5) ps += 10;
    if (connects >= 10) ps += 10;
    ps = clamp100(ps);
    if (ps > 0) { sigs[nsigs].name = "probe_sweep"; sigs[nsigs].score = ps; total += ps; nsigs++; }

    // error_learning
    int el = 0;
    snprintf(sigs[nsigs].details, sizeof(sigs[nsigs].details),
             "{\"max_host_ports\":%d,\"rapid_retry_burst\":%d,\"post_exec_connect_burst\":%d}",
             max_host_ports, rapid_burst, post_exec_connects);
    if (max_host_ports >= 3) el += 50;
    if (rapid_burst >= 5) el += 25;
    if (post_exec_connects >= 3) el += 25;
    el = clamp100(el);
    if (el > 0) { sigs[nsigs].name = "error_learning"; sigs[nsigs].score = el; total += el; nsigs++; }

    // cred_velocity
    int cv = 0;
    snprintf(sigs[nsigs].details, sizeof(sigs[nsigs].details),
             "{\"post_exec_connects\":%d,\"post_exec_distinct_ports\":%d,\"max_same_port_connects\":%d}",
             post_exec_connects, post_exec_ports, max_same_port);
    if (post_exec_connects >= 3) cv += 30;
    if (post_exec_ports >= 3) cv += 30;
    if (max_same_port >= 5) cv += 25;
    if (post_exec_connects > 0 && (double)post_exec_connects / span >= 2.0) cv += 15;
    cv = clamp100(cv);
    if (cv > 0) { sigs[nsigs].name = "cred_velocity"; sigs[nsigs].score = cv; total += cv; nsigs++; }

    if (total > 100) total = 100;
    if (total < threshold || nsigs == 0) return;
    if (a->total_seen < 2) return;
    // 1 second cooldown per actor.
    if (a->last_alert_ns && latest >= a->last_alert_ns && latest - a->last_alert_ns < 1000000000ULL) return;
    a->last_alert_ns = latest;
    (void)earliest_idx;
    emit_alert(a, sigs, nsigs, total, earliest, latest);
}

/* ---------------- perf ring reader ---------------- */

static void handle_ring_data(const u8 *data, u32 size)
{
    if (size < sizeof(struct bpf_event_h)) return;
    struct bpf_event_h ke;
    memcpy(&ke, data, sizeof(ke));
    if (ke.pid == 0) return;
    if (ke.event_type != 1 && ke.event_type != 2 && ke.event_type != 3) return;
    if (ke.event_type == 3) {
        // execve: event has no ip; family 0
        ke.family = 0; ke.port = 0;
        memset(ke.ip, 0, sizeof(ke.ip));
    }
    process_kernel_event(&ke);
}

static void read_perf_ctx(struct perf_ctx *pc)
{
    struct perf_event_mmap_page *hdr = (struct perf_event_mmap_page *)pc->map;
    u64 head = __atomic_load_n(&hdr->data_head, __ATOMIC_ACQUIRE);
    u64 tail = hdr->data_tail;
    u8 *base = (u8 *)pc->map + perf_page_size;
    size_t data_size = (size_t)pc->data_pages * perf_page_size;
    while (tail < head) {
        u64 offset = tail % data_size;
        struct perf_event_header eh;
        if (offset + sizeof(eh) <= data_size) {
            memcpy(&eh, base + offset, sizeof(eh));
        } else {
            size_t first = data_size - offset;
            memcpy(&eh, base + offset, first);
            memcpy((u8 *)&eh + first, base, sizeof(eh) - first);
        }
        if (eh.size == 0) break;
        u8 *buf = malloc(eh.size);
        if (!buf) break;
        // copy wrapped event
        size_t first = data_size - offset;
        if (eh.size <= first) {
            memcpy(buf, base + offset, eh.size);
        } else {
            memcpy(buf, base + offset, first);
            memcpy(buf + first, base, eh.size - first);
        }
        if (eh.type == PERF_RECORD_SAMPLE) {
            if (eh.size >= sizeof(eh) + 4) {
                u32 raw_size = 0;
                memcpy(&raw_size, buf + sizeof(eh), 4);
                size_t avail = eh.size - sizeof(eh) - 4;
                if (raw_size > avail) raw_size = (u32)avail;
                handle_ring_data(buf + sizeof(eh) + 4, raw_size);
            }
        }
        free(buf);
        tail += eh.size;
    }
    __atomic_store_n(&hdr->data_tail, tail, __ATOMIC_RELEASE);
}

/* ---------------- main ---------------- */

static void usage(void)
{
    fprintf(stderr, "Usage: hound-ebpf --config FILE [--alert-file FILE] [--stdout] [--duration SECONDS]\n"
                    "                  [--threshold N] [--window SECONDS] [--respond-socket PATH] [--dry-run]\n"
                    "                  [--bpf-obj PATH]\n");
}

int main(int argc, char **argv)
{
    char config_path[PATH_MAX] = "";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--config") == 0 && i+1 < argc) config_path[0] ? 0 : snprintf(config_path, sizeof(config_path), "%s", argv[++i]);
        else if (strcmp(argv[i], "--config") == 0) { usage(); return 2; }
        else if (strcmp(argv[i], "--alert-file") == 0 && i+1 < argc) snprintf(alert_file, sizeof(alert_file), "%s", argv[++i]);
        else if (strcmp(argv[i], "--stdout") == 0) opt_stdout = 1;
        else if (strcmp(argv[i], "--duration") == 0 && i+1 < argc) opt_duration = atoi(argv[++i]);
        else if (strcmp(argv[i], "--threshold") == 0 && i+1 < argc) threshold = atoi(argv[++i]);
        else if (strcmp(argv[i], "--window") == 0 && i+1 < argc) window_seconds = atof(argv[++i]);
        else if (strcmp(argv[i], "--respond-socket") == 0 && i+1 < argc) snprintf(respond_socket, sizeof(respond_socket), "%s", argv[++i]);
        else if (strcmp(argv[i], "--dry-run") == 0) opt_dry_run = 1;
        else if (strcmp(argv[i], "--bpf-obj") == 0 && i+1 < argc) snprintf(bpf_obj_path, sizeof(bpf_obj_path), "%s", argv[++i]);
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) { usage(); return 0; }
        else { fprintf(stderr, "hound-ebpf: unknown arg %s\n", argv[i]); usage(); return 2; }
    }
    if (config_path[0]) {
        size_t len = 0;
        char *js = read_file_all(config_path, &len);
        if (!js) { logmsg("cannot read config %s: %s", config_path, strerror(errno)); return 2; }
        threshold = config_int(js, "threshold", threshold);
        window_seconds = config_double(js, "window_seconds", window_seconds);
        char tmp[PATH_MAX];
        if (config_string(js, "evidence_dir", tmp, sizeof(tmp))) snprintf(evidence_dir, sizeof(evidence_dir), "%s", tmp);
        if (!alert_file[0] && config_string(js, "alert_file", tmp, sizeof(tmp))) snprintf(alert_file, sizeof(alert_file), "%s", tmp);
        free(js);
    }
    if (threshold <= 0 || threshold > 100) threshold = 70;
    if (window_seconds <= 0) window_seconds = 10.0;
    if (!bpf_obj_path[0]) {
        // Locate hound.bpf.o next to executable /proc/self/exe.
        char exe[PATH_MAX];
        ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe)-1);
        if (n > 0) {
            exe[n] = 0;
            char *slash = strrchr(exe, '/');
            if (slash) {
                *slash = 0;
                snprintf(bpf_obj_path, sizeof(bpf_obj_path), "%s/hound.bpf.o", exe);
            }
        }
        if (!bpf_obj_path[0] || access(bpf_obj_path, R_OK) != 0) {
            snprintf(bpf_obj_path, sizeof(bpf_obj_path), "bin/hound.bpf.o");
        }
    }
    mono_to_wall_offset_ns = now_wall_ns() - now_mono_ns();

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    for (int i = 0; i < 16; i++) { map_fds[i] = -1; attach_fds[i] = -1; }
    if (load_bpf_object(bpf_obj_path) != 0) {
        logmsg("failed to load BPF object %s", bpf_obj_path);
        return 1;
    }
    if (attach_all() != 0) {
        logmsg("failed to attach any kprobe");
        detach_all();
        return 1;
    }
    logmsg("ebpf detector running threshold=%d window=%.1fs duration=%d dry_run=%d", threshold, window_seconds, opt_duration, opt_dry_run);

    struct pollfd pfds[128];
    u64 start_mono = now_mono_ns();
    while (!stop_flag) {
        if (opt_duration > 0) {
            u64 elapsed = (now_mono_ns() - start_mono) / 1000000000ULL;
            if (elapsed >= (u64)opt_duration) break;
        }
        int n = npctx < 128 ? npctx : 128;
        for (int i = 0; i < n; i++) {
            pfds[i].fd = pctx[i].fd;
            pfds[i].events = POLLIN;
            pfds[i].revents = 0;
        }
        int rc = poll(pfds, (nfds_t)n, 100);
        if (rc < 0) {
            if (errno == EINTR) continue;
            logmsg("poll error: %s", strerror(errno));
            break;
        }
        for (int i = 0; i < n; i++) {
            if (pfds[i].revents & POLLIN) read_perf_ctx(&pctx[i]);
        }
        // Also drain rings periodically in case wakeup_events missed.
        if (rc == 0) {
            for (int i = 0; i < n; i++) read_perf_ctx(&pctx[i]);
        }
    }
    logmsg("shutting down; detaching kprobes");
    detach_all();
    return 0;
}
