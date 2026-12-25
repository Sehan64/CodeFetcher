// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 gh: Sehan64 / tg: @Sehannnnn
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <linux/android/binder.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

#define SYST_HEADER 0x53595354u
#define BINDER_MAP_SIZE (1024 * 1024)
#define MAX_SEEN 1024

#define GET_SERVICE_CODE 1u
#define INTERFACE_TRANSACTION_CODE 0x5f4e5446u  /* '_NTF' */
#define CF_BR_FROZEN_REPLY _IO('r', 18)
#define CF_BR_ONEWAY_SPAM_SUSPECT _IO('r', 19)
/* Private markers: real errno values could collide with ioctl errors. */
#define CF_E_FAILED_REPLY (100000 + 1)  /* BR_FAILED_REPLY */
#define CF_E_NO_DESCRIPTOR (100000 + 2) /* INTERFACE_TRANSACTION len == 0 or -1 */

struct stats {
    int files_opened, dex_seen, jars_without_dex;
    int skipped_deflated, skipped_unreadable, skipped_bad_dex, skipped_dirs;
    int dex_stored, dex_inflated;
};
static struct stats stats;

static int verbose;
#define VLOG(...) do { if (verbose) fprintf(stderr, __VA_ARGS__); } while (0)

static volatile sig_atomic_t timed_out;
static volatile sig_atomic_t armed;

static void on_alarm(int sig) {
    (void)sig;
    if (armed) timed_out = 1;
}

struct timeout_state {
    struct sigaction action;
    sigset_t alarms;
    int was_blocked;
};

static void timeout_restore_signals(const struct timeout_state *saved) {
    /* A full SIG_SETMASK restore would drop real-time signals on 32-bit
     * Android, where sigset_t only holds the low 32 signal bits. */
    if (saved->was_blocked) sigprocmask(SIG_BLOCK, &saved->alarms, NULL);
    sigaction(SIGALRM, &saved->action, NULL);
}

static int timeout_arm(struct timeout_state *saved) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_alarm;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGALRM, &sa, &saved->action) < 0) return -1;
    /* exec preserves the parent's signal mask. Install our handler before
     * unblocking SIGALRM so a pending alarm cannot terminate the CLI. */
    sigset_t old_mask;
    sigemptyset(&saved->alarms);
    sigaddset(&saved->alarms, SIGALRM);
    if (sigprocmask(SIG_UNBLOCK, &saved->alarms, &old_mask) < 0) {
        int err = errno;
        sigaction(SIGALRM, &saved->action, NULL);
        errno = err;
        return -1;
    }
    saved->was_blocked = sigismember(&old_mask, SIGALRM) == 1;
    struct itimerval it;
    memset(&it, 0, sizeof(it));
    it.it_value.tv_sec = 3;
    it.it_interval.tv_usec = 100000;
    timed_out = 0;
    armed = 1;
    if (setitimer(ITIMER_REAL, &it, NULL) < 0) {
        int err = errno;
        armed = 0;
        timeout_restore_signals(saved);
        errno = err;
        return -1;
    }
    return 0;
}

static void timeout_disarm(const struct timeout_state *saved) {
    armed = 0;
    struct itimerval it;
    memset(&it, 0, sizeof(it));
    setitimer(ITIMER_REAL, &it, NULL);
    timeout_restore_signals(saved);
}

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }

static int fits(size_t n, uint64_t off, uint64_t count, uint64_t size) {
    return off <= n && count * size <= n - off;
}

static int uleb(const uint8_t *b, size_t n, size_t *pos, uint32_t *out) {
    uint32_t r = 0;
    for (int shift = 0, i = 0; i < 5; ++i, shift += 7) {
        if (*pos >= n) return -1;
        uint8_t c = b[(*pos)++];
        r |= (uint32_t)(c & 0x7f) << shift;
        if (!(c & 0x80)) { *out = r; return 0; }
    }
    return -1;
}

struct dex {
    const uint8_t *b;
    size_t n;
    uint32_t stride;  /* 041 logical file size, zero for standalone DEX */
    uint32_t str_n, str_off, type_n, type_off, field_n, field_off, class_n, class_off;
};

/* Return zero for an invalid 041 header. Only a following header needs
 * four-byte alignment. The container itself may end on any byte. */
static uint32_t dex041_stride(const uint8_t *base, size_t n, size_t off) {
    if (off > n || n - off < 0x78 || off % 4 != 0) return 0;
    const uint8_t *b = base + off;
    if (memcmp(b, "dex\n041\0", 8) != 0 || rd32(b + 36) != 0x78 ||
        rd32(b + 40) != 0x12345678u || rd32(b + 0x70) != n || rd32(b + 0x74) != off)
        return 0;
    uint32_t size = rd32(b + 32);
    return size >= 0x78 && size <= n - off ? size : 0;
}

static int dex_open(struct dex *d, const uint8_t *base, size_t n, size_t hdr_off) {
    if (hdr_off > n || n - hdr_off < 0x70) return -1;
    const uint8_t *b = base + hdr_off;
    if (memcmp(b + 4, "041\0", 4) == 0) {
        d->stride = dex041_stride(base, n, hdr_off);
        if (!d->stride) return -1;
        /* A match stops the scan, so verify where file_size lands first. */
        size_t next = hdr_off + d->stride;
        if (next < n && !dex041_stride(base, n, next)) return -1;
    } else {
        if (memcmp(b, "dex\n", 4) != 0 || rd32(b + 40) != 0x12345678u) return -1;
        d->stride = 0;
    }
    d->b = base;
    d->n = n;
    d->str_n = rd32(b + 56);   d->str_off = rd32(b + 60);
    d->type_n = rd32(b + 64);  d->type_off = rd32(b + 68);
    d->field_n = rd32(b + 80); d->field_off = rd32(b + 84);
    d->class_n = rd32(b + 96); d->class_off = rd32(b + 100);
    if (!fits(n, d->str_off, d->str_n, 4) || !fits(n, d->type_off, d->type_n, 4) ||
        !fits(n, d->field_off, d->field_n, 8) || !fits(n, d->class_off, d->class_n, 32))
        return -1;
    return 0;
}

static const char *dex_string(const struct dex *d, uint32_t idx) {
    if (idx >= d->str_n) return NULL;
    size_t pos = rd32(d->b + d->str_off + (size_t)idx * 4);
    uint32_t ulen;
    if (pos >= d->n || uleb(d->b, d->n, &pos, &ulen) < 0 || pos >= d->n) return NULL;
    if (!memchr(d->b + pos, 0, d->n - pos)) return NULL;
    return (const char *)d->b + pos;
}

/* One UTF-16 code unit from MUTF-8; -1 at the terminating NUL or at the end of
 * the buffer. DEX sorts strings by UTF-16 code unit, so binary search must
 * compare in that domain, not by raw bytes: an embedded NUL is stored as C0 80,
 * which strcmp would rank after ASCII. */
static int mutf8_unit(const uint8_t **p, const uint8_t *end) {
    if (*p >= end) return -1;
    uint8_t c = *(*p)++;
    if (!c) return -1;
    if (c < 0x80) return c;
    if ((c & 0xe0) == 0xc0) {
        /* Do not consume a NUL or another lead byte as a continuation: a
         * malformed 0xC3 0x00 must still terminate at the NUL. */
        if (*p >= end || (**p & 0xc0) != 0x80) return 0xfffd;
        return ((c & 0x1f) << 6) | (*(*p)++ & 0x3f);
    }
    if ((c & 0xf0) == 0xe0) {
        if (end - *p < 2 || ((*p)[0] & 0xc0) != 0x80 || ((*p)[1] & 0xc0) != 0x80)
            return 0xfffd;
        int v = ((c & 0x0f) << 12) | (((*p)[0] & 0x3f) << 6) | ((*p)[1] & 0x3f);
        *p += 2;
        return v;
    }
    return 0xfffd;  /* invalid lead byte */
}

/* a is a string inside the dex, b is a NUL-terminated query string. */
static int dex_cmp(const struct dex *d, const char *a, const char *b) {
    const uint8_t *pa = (const uint8_t *)a, *ea = d->b + d->n;
    const uint8_t *pb = (const uint8_t *)b, *eb = pb + strlen(b) + 1;
    for (;;) {
        int ua = mutf8_unit(&pa, ea), ub = mutf8_unit(&pb, eb);
        if (ua != ub) return ua < ub ? -1 : 1;
        if (ua < 0) return 0;
    }
}

static int64_t find_string(const struct dex *d, const char *s, int untrusted) {
    if (untrusted) {
        /* Equality does not depend on ordering, so a linear scan stays correct
         * even if the string table of a hand-edited file is not sorted. */
        for (uint32_t i = 0; i < d->str_n; ++i) {
            const char *m = dex_string(d, i);
            if (m && !strcmp(m, s)) return i;
        }
        return -1;
    }
    uint32_t lo = 0, hi = d->str_n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        const char *m = dex_string(d, mid);
        if (!m) return -1;
        int c = dex_cmp(d, m, s);
        if (!c) return mid;
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return -1;
}

static int64_t find_type(const struct dex *d, uint32_t sidx, int untrusted) {
    if (untrusted) {
        for (uint32_t i = 0; i < d->type_n; ++i)
            if (rd32(d->b + d->type_off + (size_t)i * 4) == sidx) return i;
        return -1;
    }
    uint32_t lo = 0, hi = d->type_n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        uint32_t v = rd32(d->b + d->type_off + (size_t)mid * 4);
        if (v == sidx) return mid;
        if (v < sidx) lo = mid + 1; else hi = mid;
    }
    return -1;
}

static int skip_value(const uint8_t *b, size_t n, size_t *pos, int depth) {
    if (depth > 8 || *pos >= n) return -1;
    uint8_t h = b[(*pos)++];
    unsigned type = h & 0x1f, arg = h >> 5;
    uint32_t cnt, tmp;
    switch (type) {
        case 0x1c:
            if (uleb(b, n, pos, &cnt) < 0 || cnt > n - *pos) return -1;
            while (cnt--) if (skip_value(b, n, pos, depth + 1) < 0) return -1;
            return 0;
        case 0x1d:
            if (uleb(b, n, pos, &tmp) < 0 || uleb(b, n, pos, &cnt) < 0 ||
                cnt > (n - *pos) / 2) return -1;
            while (cnt--)
                if (uleb(b, n, pos, &tmp) < 0 || skip_value(b, n, pos, depth + 1) < 0) return -1;
            return 0;
        case 0x1e:
        case 0x1f:
            return 0;
        default:
            if ((size_t)arg + 1 > n - *pos) return -1;
            *pos += arg + 1;
            return 0;
    }
}

enum { R_FOUND, R_NO_CLASS, R_NO_FIELD, R_BAD };

static int dex_lookup(const struct dex *d, const char *cls, const char *field,
                      int32_t *out, int untrusted) {
    int64_t s = find_string(d, cls, untrusted);
    if (s < 0) return R_NO_CLASS;
    int64_t t = find_type(d, (uint32_t)s, untrusted);
    if (t < 0) return R_NO_CLASS;

    for (uint32_t i = 0; i < d->class_n; ++i) {
        const uint8_t *cd = d->b + d->class_off + (size_t)i * 32;
        if (rd32(cd) != (uint32_t)t) continue;
        uint32_t data_off = rd32(cd + 24), vals_off = rd32(cd + 28);
        if (!data_off || !vals_off) return R_NO_FIELD;
        if (data_off >= d->n || vals_off >= d->n) return R_BAD;

        size_t pos = data_off;
        uint32_t sf, inf, dm, vm;
        if (uleb(d->b, d->n, &pos, &sf) < 0 || uleb(d->b, d->n, &pos, &inf) < 0 ||
            uleb(d->b, d->n, &pos, &dm) < 0 || uleb(d->b, d->n, &pos, &vm) < 0) return R_BAD;
        if (sf > (d->n - pos) / 2) return R_BAD;
        uint32_t idx = 0;
        int64_t found = -1;
        for (uint32_t k = 0; k < sf; ++k) {
            uint32_t diff, flags;
            if (uleb(d->b, d->n, &pos, &diff) < 0 || uleb(d->b, d->n, &pos, &flags) < 0) return R_BAD;
            if (diff >= d->field_n - idx) return R_BAD;
            idx += diff;
            const char *nm = dex_string(d, rd32(d->b + d->field_off + (size_t)idx * 8 + 4));
            if (nm && !strcmp(nm, field)) { found = k; break; }
        }
        if (found < 0) return R_NO_FIELD;

        size_t vp = vals_off;
        uint32_t cnt;
        if (uleb(d->b, d->n, &vp, &cnt) < 0) return R_BAD;
        if ((uint64_t)found >= cnt) return R_NO_FIELD;
        for (int64_t k = 0; k < found; ++k)
            if (skip_value(d->b, d->n, &vp, 0) < 0) return R_BAD;

        if (vp >= d->n) return R_BAD;
        uint8_t h = d->b[vp++];
        unsigned type = h & 0x1f, arg = h >> 5;
        if (type != 0x04 && type != 0x00 && type != 0x02) return R_NO_FIELD;
        unsigned size = arg + 1;
        if ((type == 0x00 && size != 1) || (type == 0x02 && size > 2) ||
            size > 4 || size > d->n - vp) return R_BAD;
        uint32_t v = 0;
        for (unsigned k = 0; k < size; ++k) v |= (uint32_t)d->b[vp + k] << (8 * k);
        if (size < 4 && (v & (1u << (size * 8 - 1)))) v |= ~0u << (size * 8);
        /* A later copy of the stub may contain a valid AIDL code. */
        if (v == 0 || v > 0x00ffffffu) {
            VLOG("skip %s in %s: invalid AIDL transaction code %d\n", field, cls, (int32_t)v);
            return R_NO_FIELD;
        }
        *out = (int32_t)v;
        return R_FOUND;
    }
    return R_NO_CLASS;
}

typedef int (*dex_cb)(const uint8_t *dex, size_t size, void *ctx);

typedef int (*zinit_t)(z_stream *, int, const char *, int);
typedef int (*zinflate_t)(z_stream *, int);
typedef int (*zend_t)(z_stream *);

static int inflate_dex(const uint8_t *src, uint32_t csize, uint8_t *dst, uint32_t usize) {
    static int tried;
    static void *zh;
    static zinit_t zinit;
    static zinflate_t zinflate;
    static zend_t zend;
    if (!tried) {
        tried = 1;
        zh = dlopen("libz.so", RTLD_LAZY | RTLD_LOCAL);
#ifndef __ANDROID__
        if (!zh) zh = dlopen("libz.so.1", RTLD_LAZY | RTLD_LOCAL);
#endif
        if (zh) {
            zinit = (zinit_t)dlsym(zh, "inflateInit2_");
            zinflate = (zinflate_t)dlsym(zh, "inflate");
            zend = (zend_t)dlsym(zh, "inflateEnd");
        }
        if (!zinit || !zinflate || !zend)
            VLOG("libz unavailable, compressed dex will be skipped\n");
    }
    if (!zinit || !zinflate || !zend) return -1;
    z_stream s;
    memset(&s, 0, sizeof(s));
    s.next_in = (Bytef *)(uintptr_t)src;
    s.avail_in = csize;
    s.next_out = dst;
    s.avail_out = usize;
    if (zinit(&s, -MAX_WBITS, ZLIB_VERSION, (int)sizeof(z_stream)) != Z_OK) return -1;
    int r = zinflate(&s, Z_FINISH);
    if (zend(&s) != Z_OK) return -1;
    return r == Z_STREAM_END && s.total_out == usize && s.total_in == csize ? 0 : -1;
}

/* Only classes.dex and classesN.dex (decimal N) are DEX entries. Streaming
 * writers may put zero sizes in the LFH; sizes are always read from the CD. */
static int is_classes_dex(const char *name, uint16_t nlen) {
    if (nlen == 11) return !memcmp(name, "classes.dex", 11);
    if (nlen < 12 || memcmp(name, "classes", 7) || memcmp(name + nlen - 4, ".dex", 4))
        return 0;
    for (uint16_t i = 7; i < nlen - 4; ++i)
        if (name[i] < '0' || name[i] > '9') return 0;
    return 1;
}

static int zip_each_dex(const uint8_t *z, size_t n, dex_cb cb, void *ctx) {
    if (n < 22) { stats.skipped_bad_dex++; return 0; }
    size_t eocd = (size_t)-1;
    size_t lowest = n > 22 + 65535 ? n - 22 - 65535 : 0;
    /* Scan backwards: the EOCD (with its trailing comment) is the last record.
     * A candidate must end exactly at EOF and its Central Directory must lie
     * before it; otherwise it is a signature in the comment or file data.
     * A *complete* fake EOCD at the highest matching address is inherently
     * indistinguishable from the real one (ZIP has no checksum here), so we
     * accept it rather than guess. */
    for (size_t i = n - 22 + 1; i-- > lowest;) {
        if (rd32(z + i) != 0x06054b50u) continue;
        uint32_t cd_off = rd32(z + i + 16), cd_size = rd32(z + i + 12);
        uint32_t entries = rd16(z + i + 10);
        if ((uint64_t)entries * 46 > cd_size) continue;  /* CD cannot hold entries */
        if ((uint64_t)i + 22 + rd16(z + i + 20) != n) continue;
        if (cd_off > i || (uint64_t)cd_off + cd_size > i) continue;
        if (cd_size > 0 && rd32(z + cd_off) != 0x02014b50u) continue;
        eocd = i;
        break;
    }
    if (eocd == (size_t)-1) { stats.skipped_bad_dex++; return 0; }
    uint32_t entries = rd16(z + eocd + 10), cd_off = rd32(z + eocd + 16);
    uint32_t cd_size = rd32(z + eocd + 12);
    uint32_t dex_entries = 0;
    size_t p = cd_off;
    for (uint32_t e = 0; e < entries; ++e) {
        if (p > n || n - p < 46 || rd32(z + p) != 0x02014b50u) {
            stats.skipped_bad_dex++;
            return 0;
        }
        uint16_t method = rd16(z + p + 10);
        uint32_t csize = rd32(z + p + 20), usize = rd32(z + p + 24);
        uint16_t nlen = rd16(z + p + 28), elen = rd16(z + p + 30), clen = rd16(z + p + 32);
        uint32_t lho = rd32(z + p + 42);
        const char *name = (const char *)z + p + 46;
        uint64_t next = (uint64_t)p + 46 + nlen + elen + clen;
        if (next > n || next > (uint64_t)cd_off + cd_size) {
            stats.skipped_bad_dex++;
            return 0;
        }

        if (is_classes_dex(name, nlen)) {
            dex_entries++;
            if (!fits(n, lho, 1, 30) || rd32(z + lho) != 0x04034b50u) {
                stats.skipped_bad_dex++;
                p = (size_t)next;
                continue;
            }
            uint64_t data = (uint64_t)lho + 30 + rd16(z + lho + 26) + rd16(z + lho + 28);
            if (!usize || usize > (256u << 20) || csize > (256u << 20) ||
                !fits(n, data, csize, 1)) {
                stats.skipped_bad_dex++;
            } else {
                const uint8_t *src = z + (size_t)data;
                int ok = 0;
                if (method == 0 && csize == usize) {
                    stats.dex_stored++;
                    ok = cb(src, usize, ctx);
                } else if (method == 8) {
                    uint8_t *buf = malloc(usize);
                    if (!buf) {
                        stats.skipped_deflated++;
                    } else {
                        int inflated = inflate_dex(src, csize, buf, usize) == 0;
                        if (!inflated) stats.skipped_deflated++;
                        else {
                            stats.dex_inflated++;
                            ok = cb(buf, usize, ctx);
                        }
                        free(buf);
                    }
                } else {
                    stats.skipped_bad_dex++;
                }
                if (ok) return 1;
            }
        }
        p = (size_t)next;
    }
    if (dex_entries == 0) stats.jars_without_dex++;
    return 0;
}

struct query {
    char class_desc[512];
    char field[256];
    int32_t code;
    int state;               /* 0 = not found, 1 = found, 2 = class found but no valid code */
    int untrusted;           /* -j files may be hand-edited: linear lookup, no sorted tables */
    char where[PATH_MAX];    /* file being scanned / where the constant was found */
    char partial[PATH_MAX];  /* where state 2 was first seen */
};

static int on_dex(const uint8_t *b, size_t n, void *ctx) {
    struct query *q = ctx;
    if (n < 0x70) { stats.skipped_bad_dex++; return 0; }
    size_t off = 0;
    while (off <= n && n - off >= 0x70) {
        struct dex d;
        if (dex_open(&d, b, n, off) < 0) { stats.skipped_bad_dex++; break; }
        stats.dex_seen++;
        int r = dex_lookup(&d, q->class_desc, q->field, &q->code, q->untrusted);
        if (r == R_BAD) stats.skipped_bad_dex++;
        if (r == R_FOUND) { q->state = 1; return 1; }
        if (r == R_NO_FIELD && q->state < 2) {
            q->state = 2;
            snprintf(q->partial, sizeof(q->partial), "%s", q->where);
        }
        if (!d.stride) break;
        off += d.stride;
    }
    return 0;
}

static const char *seen[MAX_SEEN];
static int nseen;

static int already_seen(const char *path) {
    for (int i = 0; i < nseen; ++i) if (!strcmp(seen[i], path)) return 1;
    if (nseen < MAX_SEEN) {
        char *copy = strdup(path);
        if (copy) seen[nseen++] = copy;
    }
    return 0;
}

static void reset_seen(void) {
    for (int i = 0; i < nseen; ++i) free((void *)seen[i]);
    nseen = 0;
}

static DIR *sys_opendir(const char *path) { return opendir(path); }
static DIR *(*cf_opendir)(const char *) = sys_opendir;  /* test hook */

static int search_path(const char *path, struct query *q) {
    if (already_seen(path)) return 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { stats.skipped_unreadable++; VLOG("skip %s: %s\n", path, strerror(errno)); return 0; }
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || (uint64_t)st.st_size > SIZE_MAX) {
        stats.skipped_unreadable++;
        close(fd);
        return 0;
    }
    if (st.st_size < 22) {  /* Too short for a ZIP end record or a DEX header. */
        stats.skipped_bad_dex++;
        close(fd);
        return 0;
    }
    size_t n = (size_t)st.st_size;
    void *m = mmap(NULL, n, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (m == MAP_FAILED) { stats.skipped_unreadable++; return 0; }
    stats.files_opened++;
    VLOG("scan %s\n", path);
    snprintf(q->where, sizeof(q->where), "%s", path);
    int done = memcmp(m, "dex\n", 4) == 0 ? on_dex(m, n, q) : zip_each_dex(m, n, on_dex, q);
    munmap(m, n);
    return done;
}

static int scan_dir(const char *dir, struct query *q) {
    DIR *d = cf_opendir(dir);
    if (!d) {
        /* A missing directory is normal; anything else (EACCES, ENOTDIR, …)
         * hides jars from the scan and must not yield a clean 5/6. */
        if (errno != ENOENT) stats.skipped_dirs++;
        VLOG("skip dir %s: %s\n", dir, strerror(errno));
        return 0;
    }
    struct dirent *e;
    int done = 0;
    while (!done && (e = readdir(d))) {
        size_t l = strlen(e->d_name);
        if (l < 5 || strcmp(e->d_name + l - 4, ".jar")) continue;
        char path[PATH_MAX];
        int n = snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
        if (n < 0 || (size_t)n >= sizeof(path)) continue;
        done = search_path(path, q);
    }
    closedir(d);
    return done;
}

static int scan_env(const char *name, struct query *q) {
    const char *v = getenv(name);
    if (!v) return 0;
    char *copy = strdup(v), *save = NULL;
    if (!copy) return 0;
    int done = 0;
    for (char *tok = strtok_r(copy, ":", &save); tok && !done; tok = strtok_r(NULL, ":", &save))
        done = search_path(tok, q);
    free(copy);
    return done;
}

static int scan_apex_root(const char *root, struct query *q) {
    DIR *d = cf_opendir(root);
    if (!d) {
        if (errno != ENOENT) stats.skipped_dirs++;
        VLOG("skip dir %s: %s\n", root, strerror(errno));
        return 0;
    }
    struct dirent *e;
    int done = 0;
    while (!done && (e = readdir(d))) {
        if (e->d_name[0] == '.' || strchr(e->d_name, '@')) continue;
        /* /apex also contains regular files (e.g. apex-info-list.xml).
         * Only mounted APEX directories can have a javalib/ child; treating
         * a file as a directory would increment skipped_dirs on every boot. */
        char apex[PATH_MAX], dir[PATH_MAX];
        int n = snprintf(apex, sizeof(apex), "%s/%s", root, e->d_name);
        if (n < 0 || (size_t)n >= sizeof(apex)) continue;
        struct stat st;
        if (stat(apex, &st) < 0 || !S_ISDIR(st.st_mode)) continue;
        n = snprintf(dir, sizeof(dir), "%s/javalib", apex);
        if (n < 0 || (size_t)n >= sizeof(dir)) continue;
        done = scan_dir(dir, q);
    }
    closedir(d);
    return done;
}

static int scan_apex(struct query *q) { return scan_apex_root("/apex", q); }

static int scan_system(struct query *q) {
    return scan_env("BOOTCLASSPATH", q) || scan_env("DEX2OATBOOTCLASSPATH", q) ||
           scan_env("SYSTEMSERVERCLASSPATH", q) || scan_dir("/system/framework", q) ||
           scan_dir("/system_ext/framework", q) || scan_dir("/product/framework", q) ||
           scan_dir("/vendor/framework", q) || scan_dir("/odm/framework", q) ||
           scan_apex(q);
}

/* ------------------------------------------------------------------ */
/* minimal binder client                                               */
/* ------------------------------------------------------------------ */

static int bfd = -1;
static int token_words = 3;
static uint8_t rbuf[4096];

struct parcel { uint8_t data[512]; size_t size; };

static int put_i32(struct parcel *p, int32_t v) {
    if (p->size + 4 > sizeof(p->data)) { errno = E2BIG; return -1; }
    memcpy(p->data + p->size, &v, 4);
    p->size += 4;
    return 0;
}

static int put_string(struct parcel *p, const char *s) {
    size_t len = strlen(s);
    size_t body = ((len + 1) * 2 + 3) & ~(size_t)3;
    if (4 + body > sizeof(p->data) - p->size) { errno = E2BIG; return -1; }
    for (size_t i = 0; i < len; ++i) if ((uint8_t)s[i] >= 0x80) { errno = EINVAL; return -1; }
    if (put_i32(p, (int32_t)len) < 0) return -1;
    memset(p->data + p->size, 0, body);
    for (size_t i = 0; i < len; ++i) p->data[p->size + 2 * i] = (uint8_t)s[i];
    p->size += body;
    return 0;
}

static int put_token(struct parcel *p, const char *descriptor) {
    if (put_i32(p, 0) < 0) return -1;
    if (token_words >= 2 && put_i32(p, -1) < 0) return -1;
    if (token_words >= 3 && put_i32(p, (int32_t)SYST_HEADER) < 0) return -1;
    return put_string(p, descriptor);
}

static int sys_ioctl(int fd, unsigned long req, void *arg) {
#ifdef __BIONIC__
    return ioctl(fd, (int)req, arg);
#else
    return ioctl(fd, req, arg);
#endif
}
static int (*cf_ioctl)(int, unsigned long, void *) = sys_ioctl;  /* test hook */

static int bwrite(const void *data, size_t size) {
    size_t used = 0;
    while (used < size) {
        /* Do not start another blocking ioctl after the deadline expired. */
        if (timed_out) { errno = ETIMEDOUT; return -1; }
        struct binder_write_read rw = {0};
        rw.write_size = size - used;
        rw.write_buffer = (binder_uintptr_t)(uintptr_t)((const char *)data + used);
        if (cf_ioctl(bfd, BINDER_WRITE_READ, &rw) < 0) {
            if (errno == EINTR) {
                if (timed_out) { errno = ETIMEDOUT; return -1; }
                continue;
            }
            return -1;
        }
        if (!rw.write_consumed) { errno = EIO; return -1; }
        used += rw.write_consumed;
    }
    return 0;
}

static int send_u32(uint32_t cmd, uint32_t value) {
    struct { uint32_t c, v; } m = {cmd, value};
    return bwrite(&m, sizeof(m));
}

static int free_buffer(binder_uintptr_t ptr) {
    uint8_t m[4 + sizeof(ptr)];
    uint32_t c = BC_FREE_BUFFER;
    memcpy(m, &c, 4);
    memcpy(m + 4, &ptr, sizeof(ptr));
    return bwrite(m, sizeof(m));
}

static int transact(uint32_t handle, uint32_t code, const struct parcel *p,
                    struct binder_transaction_data *reply) {
    struct binder_transaction_data tr = {0};
    tr.target.handle = handle;
    tr.code = code;
    tr.flags = 0;
    tr.data_size = p->size;
    tr.data.ptr.buffer = (binder_uintptr_t)(uintptr_t)p->data;
    uint8_t msg[4 + sizeof(tr)];
    uint32_t cmd = BC_TRANSACTION;
    memcpy(msg, &cmd, 4);
    memcpy(msg + 4, &tr, sizeof(tr));
    if (bwrite(msg, sizeof(msg)) < 0) return -1;

    for (;;) {
        if (timed_out) { errno = ETIMEDOUT; return -1; }
        struct binder_write_read rw = {0};
        rw.read_size = sizeof(rbuf);
        rw.read_buffer = (binder_uintptr_t)(uintptr_t)rbuf;
        if (cf_ioctl(bfd, BINDER_WRITE_READ, &rw) < 0) {
            if (errno == EINTR) {
                if (timed_out) { errno = ETIMEDOUT; return -1; }
                continue;
            }
            return -1;
        }
        size_t pos = 0, n = rw.read_consumed;
        if (n > sizeof(rbuf)) { errno = EPROTO; return -1; }
        while (n - pos >= 4) {
            uint32_t c;
            memcpy(&c, rbuf + pos, 4);
            pos += 4;
            switch (c) {
                case BR_REPLY:
                    if (n - pos < sizeof(*reply)) { errno = EPROTO; return -1; }
                    memcpy(reply, rbuf + pos, sizeof(*reply));
                    return 0;
                case BR_ERROR: {
                    int32_t e = 0;
                    if (n - pos >= 4) memcpy(&e, rbuf + pos, 4);
                    /* -INT32_MIN would overflow; treat it as a bad error. */
                    errno = (e < 0 && e > INT32_MIN) ? -e : EIO;
                    return -1;
                }
                case BR_NOOP:
                case BR_OK:
                case BR_TRANSACTION_COMPLETE:
                case BR_SPAWN_LOOPER:
                case CF_BR_ONEWAY_SPAM_SUSPECT:
                    break;
                case BR_DEAD_REPLY: errno = EPIPE; return -1;
                case BR_FAILED_REPLY: errno = CF_E_FAILED_REPLY; return -1;
                case CF_BR_FROZEN_REPLY: errno = EBUSY; return -1;
                default: errno = EPROTO; return -1;
            }
        }
    }
}

static int sys_open(const char *path, int flags) { return open(path, flags); }
static int (*cf_open)(const char *, int) = sys_open;  /* test hook */

static int binder_start(void) {
    bfd = cf_open("/dev/binder", O_RDWR | O_CLOEXEC);
    if (bfd < 0 && errno == ENOENT)
        bfd = cf_open("/dev/binderfs/binder", O_RDWR | O_CLOEXEC);
    if (bfd < 0) return -1;  /* keep the last errno: EACCES must not become ENOENT */
    struct binder_version v;
    if (cf_ioctl(bfd, BINDER_VERSION, &v) < 0) {
        int e = errno;
        close(bfd);
        bfd = -1;
        errno = e;
        return -1;
    }
    if (v.protocol_version != BINDER_CURRENT_PROTOCOL_VERSION) {
        fprintf(stderr, "codefetcher: binder protocol %d, expected %d\n",
                v.protocol_version, BINDER_CURRENT_PROTOCOL_VERSION);
        close(bfd);
        bfd = -1;
        errno = EPROTO;
        return -1;
    }
    if (mmap(NULL, BINDER_MAP_SIZE, PROT_READ, MAP_PRIVATE | MAP_NORESERVE, bfd, 0) == MAP_FAILED) {
        int e = errno;
        close(bfd);
        bfd = -1;
        errno = e;
        return -1;
    }
    return 0;
}

/* One getService call using the current token_words layout. */
static int lookup_once(const char *name, uint32_t *handle, int *rejected) {
    if (rejected) *rejected = 0;
    struct parcel p = {{0}, 0};
    if (put_token(&p, "android.os.IServiceManager") < 0 || put_string(&p, name) < 0) return -1;
    struct binder_transaction_data r;
    if (transact(0, GET_SERVICE_CODE, &p, &r) < 0) return -1;

    const uint8_t *data = (const void *)(uintptr_t)r.data.ptr.buffer;
    int ok = 0, err = ENOENT;
    struct flat_binder_object obj = {0};

    if (r.flags & TF_STATUS_CODE) {
        err = EPROTO;
        /* Only a rejected layout can be fixed by probing another token size;
         * a corrupt reply with the same errno cannot. */
        if (rejected) *rejected = 1;
    } else if (!data && (r.data_size || r.offsets_size)) {
        err = EPROTO;
    } else if (r.offsets_size > 0) {
        /* Any non-zero size is a corrupt reply unless it holds whole
         * binder_size_t entries; partial sizes must not look like "not found". */
        err = EPROTO;
        if (r.offsets_size >= sizeof(binder_size_t) &&
            r.offsets_size % sizeof(binder_size_t) == 0 &&
            data && r.data.ptr.offsets) {
            binder_size_t off;
            memcpy(&off, (const void *)(uintptr_t)r.data.ptr.offsets, sizeof(off));
            if (off <= r.data_size && sizeof(obj) <= r.data_size - off) {
                memcpy(&obj, data + off, sizeof(obj));
                if (obj.hdr.type == BINDER_TYPE_HANDLE && obj.handle != 0) {
                    if (send_u32(BC_ACQUIRE, obj.handle) == 0) {
                        *handle = obj.handle;
                        ok = 1;
                    } else {
                        err = errno;
                    }
                }
            }
        }
    } else if (data && r.data_size >= 4) {
        int32_t first;
        memcpy(&first, data, 4);
        if (first != 0) err = EACCES;
    }

    int free_err = 0;
    if (r.data.ptr.buffer != 0 && free_buffer(r.data.ptr.buffer) < 0) free_err = errno;
    if (!ok) { errno = err; return -1; }  /* do not mask the lookup verdict */
    if (free_err) { errno = free_err; return -1; }
    return 0;
}

/* The header layout is not knowable in advance, but servicemanager only accepts
 * a request whose header and interface name both parse, so a valid handle is
 * proof the layout was right. Start with the newest (3 words) and fall back. */
static int lookup_handle(const char *name, uint32_t *handle) {
    int err = ENOENT;
    for (int words = 3; words >= 1; --words) {
        int rejected = 0;
        token_words = words;
        if (lookup_once(name, handle, &rejected) == 0) {
            VLOG("servicemanager accepted the %d-word header\n", words);
            return 0;
        }
        err = errno;
        VLOG("%d-word header failed: %s\n", words, strerror(err));
        /* Only a rejected layout can be fixed by another probe. */
        if (err != EPROTO || !rejected) break;
    }
    errno = err;
    return -1;
}

static int fetch_descriptor(uint32_t handle, char *out, size_t cap) {
    struct parcel p = {{0}, 0};
    struct binder_transaction_data r;
    if (transact(handle, INTERFACE_TRANSACTION_CODE, &p, &r) < 0) return -1;
    const uint8_t *data = (const void *)(uintptr_t)r.data.ptr.buffer;
    int ok = 0, no_desc = 0;
    int32_t len = 0;
    if (data && !(r.flags & TF_STATUS_CODE) && r.data_size >= 4) {
        memcpy(&len, data, 4);
        /* C++ writes len == 0, Java writes len == -1 for a null string16.
         * Both mean the service has no interface descriptor, not a corrupt
         * reply: dbinfo/meminfo and other native services behave this way. */
        if (len == 0 || len == -1) {
            no_desc = 1;
        } else if (len > 0 && (size_t)len < cap && (size_t)len < 1024 &&
                   r.data_size >= 4 + ((size_t)len + 1) * 2) {
            ok = 1;
            for (int32_t i = 0; i < len; ++i) {
                uint16_t ch = rd16(data + 4 + 2 * i);
                if (ch == 0 || ch >= 0x80) { ok = 0; break; }
                out[i] = (char)ch;
            }
            if (ok) out[len] = 0;
        }
    }
    int free_err = 0;
    if (r.data.ptr.buffer != 0 && free_buffer(r.data.ptr.buffer) < 0) free_err = errno;
    if (!ok) { errno = no_desc ? CF_E_NO_DESCRIPTOR : EPROTO; return -1; }
    if (free_err) { errno = free_err; return -1; }
    return 0;
}

/* Pure errno → exit-code mappings. Lookup errors come from transact() and
 * include BR_FAILED_REPLY; binder_start() never transacts, so its meanings are
 * deliberately separate (do not share one helper across ENOENT meanings). */
static int exit_for_lookup_errno(int e) {
    if (e == CF_E_NO_DESCRIPTOR) return 5;
    if (e == EACCES || e == EPERM || e == EPROTO || e == CF_E_FAILED_REPLY) return 4;
    if (e == ENOENT) return 3;
    return 1;  /* ETIMEDOUT, EPIPE, EBUSY, EIO, ... */
}

static int exit_for_start_errno(int e) {
    if (e == EACCES || e == EPERM || e == EPROTO) return 4;
    return 1;
}

static const char *binder_err_text(int e) {
    if (e == CF_E_FAILED_REPLY)
        return "binder transaction failed (BR_FAILED_REPLY); check logcat/dmesg for avc denials";
    if (e == CF_E_NO_DESCRIPTOR)
        return "service has no interface descriptor";
    return strerror(e);
}

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [-v] [-j FILE] [-d DESCRIPTOR] [SERVICE] METHOD\n"
            "  -d DESCRIPTOR\n"
            "      skip binder lookup, e.g. android.os.IPowerManager\n"
            "  -j FILE\n"
            "      search this jar/apk/dex instead of the default locations (repeatable)\n"
            "  -v\n"
            "      verbose diagnostics on stderr\n"
            "Exit: 0 found, 1 binder/runtime/timeout/dead/frozen, 2 usage,\n"
            "      3 service not found, 4 binder access/protocol (BR_FAILED_REPLY),\n"
            "      5 no stub class, 6 no valid constant (may become 7 if a DEX was skipped),\n"
            "      7 no searchable DEX or inconclusive scan\n",
             prog);
}

static int valid_name(const char *s, int allow_dot) {
    if (!*s) return 0;
    for (; *s; ++s)
        if (!((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'z') ||
              (*s >= 'A' && *s <= 'Z') || *s == '_' || *s == '$' ||
              (allow_dot && *s == '.'))) return 0;
    return 1;
}

static int valid_descriptor_name(const char *s) {
    size_t n = strlen(s);
    return valid_name(s, 1) && *s != '.' && s[n - 1] != '.' && !strstr(s, "..");
}

/* One-shot CLI body; main() below resets globals so cf_main() can be called
 * repeatedly from the test harness without inheriting state. */
static int cf_run(int argc, char **argv) {
    const char *descriptor_arg = NULL;
    const char *jars[64];
    int njars = 0, opt;
    while ((opt = getopt(argc, argv, "+vd:j:h")) != -1) {
        switch (opt) {
            case 'v': verbose = 1; break;
            case 'd': descriptor_arg = optarg; break;
            case 'j':
                if (njars == 64) { fprintf(stderr, "too many -j\n"); return 2; }
                jars[njars++] = optarg;
                break;
            case 'h': usage(argv[0]); return 0;
            default: usage(argv[0]); return 2;
        }
    }

    int positional = argc - optind;
    int want = descriptor_arg ? 1 : 2;
    if (positional != want) { usage(argv[0]); return 2; }
    const char *service = descriptor_arg ? NULL : argv[optind];
    if (service) {
        int bad = !*service || strlen(service) > 200;
        for (const char *s = service; !bad && *s; ++s)
            if ((uint8_t)*s >= 0x80) bad = 1;
        if (bad) {
            fprintf(stderr, "codefetcher: invalid service name\n");
            return 2;
        }
    }
    const char *method = argv[argc - 1];
    if (!strncmp(method, "TRANSACTION_", 12)) method += 12;
    if (!valid_name(method, 0) || strlen(method) > 200) {
        fprintf(stderr, "codefetcher: invalid method name\n");
        return 2;
    }
    if (descriptor_arg && (strlen(descriptor_arg) >= 400 || !valid_descriptor_name(descriptor_arg))) {
        fprintf(stderr, "codefetcher: invalid descriptor\n");
        return 2;
    }

    char descriptor[512];
    if (descriptor_arg) {
        snprintf(descriptor, sizeof(descriptor), "%s", descriptor_arg);
    } else {
        if (binder_start() < 0) {
            int e = errno;
            fprintf(stderr, "codefetcher: binder: %s\n", binder_err_text(e));
            return exit_for_start_errno(e);
        }
        struct timeout_state saved;
        if (timeout_arm(&saved) < 0) {
            fprintf(stderr, "codefetcher: cannot arm binder timeout: %s\n", strerror(errno));
            return 1;
        }
        uint32_t handle;
        if (lookup_handle(service, &handle) < 0) {
            int e = errno;
            timeout_disarm(&saved);
            fprintf(stderr, "codefetcher: cannot find service %s: %s\n", service, binder_err_text(e));
            return exit_for_lookup_errno(e);
        }
        if (fetch_descriptor(handle, descriptor, sizeof(descriptor) - 16) < 0) {
            int e = errno;
            timeout_disarm(&saved);
            /* A native service with no interface descriptor has no DEX stub
             * to look for: report it as a definitive miss before scanning. */
            if (e == CF_E_NO_DESCRIPTOR) {
                fprintf(stderr, "codefetcher: service %s has no interface descriptor\n", service);
                return 5;
            }
            fprintf(stderr, "codefetcher: cannot get descriptor of %s: %s\n", service, binder_err_text(e));
            return exit_for_lookup_errno(e);
        }
        timeout_disarm(&saved);
        VLOG("descriptor: %s\n", descriptor);
    }

    struct query q;
    memset(&q, 0, sizeof(q));
    q.untrusted = njars > 0;
    size_t k = 0;
    q.class_desc[k++] = 'L';
    for (const char *s = descriptor; *s && k < sizeof(q.class_desc) - 8; ++s)
        q.class_desc[k++] = *s == '.' ? '/' : *s;
    memcpy(q.class_desc + k, "$Stub;", 7);
    snprintf(q.field, sizeof(q.field), "TRANSACTION_%s", method);

    reset_seen();
    if (njars) {
        for (int i = 0; i < njars; ++i)
            if (search_path(jars[i], &q)) break;
    } else {
        scan_system(&q);
    }

    VLOG("files=%d dex=%d jars_without_dex=%d dex(stored=%d inflated=%d) "
         "skipped(deflate=%d unreadable=%d baddex=%d dirs=%d)\n",
         stats.files_opened, stats.dex_seen, stats.jars_without_dex,
         stats.dex_stored, stats.dex_inflated,
         stats.skipped_deflated, stats.skipped_unreadable, stats.skipped_bad_dex,
         stats.skipped_dirs);

    if (q.state == 1) {
        VLOG("found in %s\n", q.where);
        printf("%d\n", (int)q.code);
        return 0;
    }
    /* An inconclusive scan must never be reported as a definitive miss, but a
     * stub that was found still deserves its diagnostic on exit 7. */
    if (stats.skipped_deflated > 0 || stats.skipped_bad_dex > 0 || stats.skipped_dirs > 0) {
        if (q.state == 2)
            fprintf(stderr, "codefetcher: incomplete scan for %s (partial stub %s had no valid value for %s; "
                            "deflate=%d unreadable=%d baddex=%d dirs=%d; try -j)\n",
                    descriptor, q.partial, q.field, stats.skipped_deflated,
                    stats.skipped_unreadable, stats.skipped_bad_dex, stats.skipped_dirs);
        else
            fprintf(stderr, "codefetcher: incomplete scan for %s (deflate=%d unreadable=%d "
                            "baddex=%d dirs=%d; try -j)\n",
                    descriptor, stats.skipped_deflated, stats.skipped_unreadable,
                    stats.skipped_bad_dex, stats.skipped_dirs);
        return 7;
    }
    if (q.state == 2) {
        fprintf(stderr, "codefetcher: %s exists (%s) but has no valid value for %s\n",
                descriptor, q.partial, q.field);
        return 6;
    }
    if (stats.files_opened == 0 || stats.dex_seen == 0) {
        fprintf(stderr, "codefetcher: no searchable DEX bytecode for %s (files=%d dex=%d "
                        "deflate=%d unreadable=%d baddex=%d dirs=%d; try -j)\n",
                descriptor, stats.files_opened, stats.dex_seen, stats.skipped_deflated,
                stats.skipped_unreadable, stats.skipped_bad_dex, stats.skipped_dirs);
        return 7;
    }
    fprintf(stderr, "codefetcher: no Java stub class for %s found (native AIDL service? "
                    "deflate=%d unreadable=%d baddex=%d 0dex_jars=%d; try -j)\n",
            descriptor, stats.skipped_deflated, stats.skipped_unreadable,
            stats.skipped_bad_dex, stats.jars_without_dex);
    return 5;
}

int main(int argc, char **argv) {
    memset(&stats, 0, sizeof(stats));
    verbose = 0;
    timed_out = 0;
    armed = 0;
    token_words = 3;
    optind = 1;
    if (bfd >= 0) { close(bfd); bfd = -1; }
    reset_seen();
    int rc = cf_run(argc, argv);
    if (bfd >= 0) { close(bfd); bfd = -1; }
    reset_seen();
    return rc;
}
