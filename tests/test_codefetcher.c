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

#ifdef NDEBUG
#error "test_codefetcher.c requires assertions; rebuild without -DNDEBUG"
#endif

/* Makefile compiles with -Dmain=cf_main; define it here too so the harness
 * also builds when compiled directly without that flag. */
#ifndef main
#define main cf_main
#endif

#include "../src/codefetcher.c"
#undef main

#include <assert.h>
#include <time.h>

static void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void wr16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }

static uint8_t *make_dex_named(size_t *out_n, const char *cls) {
    size_t clen = strlen(cls);
    assert(clen < 100);
    size_t n = 0x100;
    uint8_t *b = calloc(1, n);
    assert(b);
    memcpy(b, "dex\n035\0", 8);
    wr32(b + 32, (uint32_t)n);
    wr32(b + 36, 0x70);
    wr32(b + 40, 0x12345678);
    wr32(b + 56, 2);  wr32(b + 60, 0x70);
    wr32(b + 64, 1);  wr32(b + 68, 0x78);
    wr32(b + 80, 1);  wr32(b + 84, 0x7c);
    wr32(b + 96, 1);  wr32(b + 100, 0x84);

    size_t s0 = 0xa4, s1 = s0 + 1 + clen + 1;
    wr32(b + 0x70, (uint32_t)s0);
    wr32(b + 0x74, (uint32_t)s1);
    b[s0] = (uint8_t)clen;  memcpy(b + s0 + 1, cls, clen);
    b[s1] = 15;  memcpy(b + s1 + 1, "TRANSACTION_FOO", 15);

    wr32(b + 0x78, 0);
    wr32(b + 0x7c, 0);
    wr32(b + 0x80, 1);
    wr32(b + 0x84, 0);
    wr32(b + 0x84 + 24, 0xd0);
    wr32(b + 0x84 + 28, 0xe0);

    uint8_t cd[] = {1, 0, 0, 0, 0, 0};
    uint8_t sv[] = {1, 0x64, 7, 0, 0, 0};
    memcpy(b + 0xd0, cd, sizeof(cd));
    memcpy(b + 0xe0, sv, sizeof(sv));
    *out_n = n;
    return b;
}

static uint8_t *make_dex(size_t *out_n) {
    return make_dex_named(out_n, "Landroid/os/IFoo$Stub;");
}

/* Three static fields: DESCRIPTOR (VALUE_STRING), ARRAY_FIELD (VALUE_ARRAY),
 * then TRANSACTION_FOO (VALUE_INT). dex_lookup() must skip two encoded values
 * before reading the target. */
static uint8_t *make_dex_with_skips(size_t *out_n) {
    const char *cls = "Landroid/os/IFoo$Stub;";
    size_t n = 0x200;
    uint8_t *b = calloc(1, n);
    assert(b);
    memcpy(b, "dex\n035\0", 8);
    wr32(b + 32, (uint32_t)n);
    wr32(b + 36, 0x70);
    wr32(b + 40, 0x12345678);
    wr32(b + 56, 4);  wr32(b + 60, 0x70);
    wr32(b + 64, 1);  wr32(b + 68, 0x80);
    wr32(b + 80, 3);  wr32(b + 84, 0x84);
    wr32(b + 96, 1);  wr32(b + 100, 0x9c);

    /* Sorted by UTF-16: ARRAY_FIELD, DESCRIPTOR, class, TRANSACTION_FOO. */
    size_t s0 = 0xc0;
    size_t s1 = s0 + 1 + strlen("ARRAY_FIELD") + 1;
    size_t s2 = s1 + 1 + strlen("DESCRIPTOR") + 1;
    size_t s3 = s2 + 1 + strlen(cls) + 1;
    wr32(b + 0x70, (uint32_t)s0);
    wr32(b + 0x74, (uint32_t)s1);
    wr32(b + 0x78, (uint32_t)s2);
    wr32(b + 0x7c, (uint32_t)s3);
    b[s0] = 11; memcpy(b + s0 + 1, "ARRAY_FIELD", 11);
    b[s1] = 10; memcpy(b + s1 + 1, "DESCRIPTOR", 10);
    b[s2] = (uint8_t)strlen(cls); memcpy(b + s2 + 1, cls, strlen(cls));
    b[s3] = 15; memcpy(b + s3 + 1, "TRANSACTION_FOO", 15);

    wr32(b + 0x80, 2);                       /* type -> class string index 2 */
    wr32(b + 0x84, 0); wr32(b + 0x88, 0);    /* field 0: ARRAY_FIELD */
    wr32(b + 0x8c, 0); wr32(b + 0x90, 1);    /* field 1: DESCRIPTOR */
    wr32(b + 0x94, 0); wr32(b + 0x98, 3);    /* field 2: TRANSACTION_FOO */
    wr32(b + 0x9c, 0);
    wr32(b + 0x9c + 24, 0x140);
    wr32(b + 0x9c + 28, 0x150);

    b[0x140] = 3;                            /* three static fields */
    b[0x146] = 1;                            /* field idx diff -> 1 */
    b[0x148] = 1;                            /* field idx diff -> 2 */
    b[0x150] = 3;                            /* static_values size */
    b[0x151] = 0x17; b[0x152] = 0;           /* VALUE_STRING */
    b[0x153] = 0x1c; b[0x154] = 2;           /* VALUE_ARRAY, two elements */
    b[0x155] = 0; b[0x156] = 1;
    b[0x157] = 0; b[0x158] = 2;
    b[0x159] = 0x64; wr32(b + 0x15a, 7);     /* VALUE_INT, target */
    *out_n = n;
    return b;
}

static void shift_dex_offsets(uint8_t *b, size_t shift) {
    uint32_t so = rd32(b + 60), to = rd32(b + 68);
    uint32_t fo = rd32(b + 84), co = rd32(b + 100);
    wr32(b + 60, so + (uint32_t)shift);
    wr32(b + 68, to + (uint32_t)shift);
    wr32(b + 84, fo + (uint32_t)shift);
    wr32(b + 100, co + (uint32_t)shift);
    wr32(b + so, rd32(b + so) + (uint32_t)shift);
    wr32(b + so + 4, rd32(b + so + 4) + (uint32_t)shift);
    wr32(b + co + 24, rd32(b + co + 24) + (uint32_t)shift);
    wr32(b + co + 28, rd32(b + co + 28) + (uint32_t)shift);
}

static void test_dex041(void) {
    size_t n1, n2;
    uint8_t *first = make_dex_named(&n1, "Landroid/os/Other$Stub;");
    uint8_t *second = make_dex_named(&n2, "Landroid/os/IFoo$Stub;");
    assert(n1 == n2);
    /* Leave room for the two extra header words before the string IDs.
     * All table and data offsets are relative to the whole container. */
    size_t stride = n1 + 8, n = 2 * stride;
    uint8_t *box = calloc(1, n);
    assert(box);
    for (size_t off = 0; off < n; off += stride) {
        uint8_t *dex = off == 0 ? first : second;
        shift_dex_offsets(dex, off + 8);
        memcpy(box + off, dex, 0x70);
        memcpy(box + off + 0x78, dex + 0x70, n1 - 0x70);
        memcpy(box + off, "dex\n041\0", 8);
        wr32(box + off + 36, 0x78);
        wr32(box + off + 32, (uint32_t)stride);
        wr32(box + off + 0x70, (uint32_t)n);
        wr32(box + off + 0x74, (uint32_t)off);
    }

    struct query q;
    memset(&q, 0, sizeof(q));
    snprintf(q.class_desc, sizeof(q.class_desc), "Landroid/os/IFoo$Stub;");
    snprintf(q.field, sizeof(q.field), "TRANSACTION_FOO");
    snprintf(q.where, sizeof(q.where), "container.dex");
    assert(on_dex(box, n, &q) == 1);
    assert(q.state == 1 && q.code == 7);

    /* Check both headers, including the one containing a matching field. */
    for (size_t off = 0; off < n; off += stride) {
        uint32_t bad_sizes[] = {0, 0x74, 0x78, (uint32_t)stride - 1,
                                (uint32_t)stride - 4, (uint32_t)(n - off) + 4};
        for (size_t i = 0; i < sizeof(bad_sizes) / sizeof(bad_sizes[0]); ++i) {
            wr32(box + off + 32, bad_sizes[i]);
            q.state = q.code = 0;
            memset(&stats, 0, sizeof(stats));
            assert(on_dex(box, n, &q) == 0);
            assert(q.state == 0 && q.code == 0);
            assert(stats.skipped_bad_dex == 1);
        }
        wr32(box + off + 32, (uint32_t)stride);
    }

    /* A 041 header is exactly 120 bytes, even when a larger one would fit. */
    struct dex d;
    wr32(box + stride + 36, 0x7c);
    assert(dex_open(&d, box, n, stride) < 0);
    wr32(box + stride + 36, (uint32_t)stride + 4);
    assert(dex_open(&d, box, n, stride) < 0);
    wr32(box + stride + 36, 0x78);
    wr32(box + stride + 0x70, (uint32_t)n - 4);
    assert(dex_open(&d, box, n, stride) < 0);
    wr32(box + stride + 0x70, (uint32_t)n);
    wr32(box + stride + 0x74, 0);
    assert(dex_open(&d, box, n, stride) < 0);

    /* An early match must not hide a successor with the right magic but
     * a header_offset that points back to the first DEX. */
    struct query early = { .class_desc = "Landroid/os/Other$Stub;", .field = "TRANSACTION_FOO" };
    memset(&stats, 0, sizeof(stats));
    assert(on_dex(box, n, &early) == 0);
    assert(early.state == 0 && stats.skipped_bad_dex == 1);
    wr32(box + stride + 0x74, (uint32_t)stride);
    assert(on_dex(box, n, &early) == 1 && early.code == 7);

    /* Drop one byte of final padding. The end of the container can be odd. */
    --n;
    wr32(box + 0x70, (uint32_t)n);
    wr32(box + stride + 0x70, (uint32_t)n);
    wr32(box + stride + 32, (uint32_t)stride - 1);
    q.state = q.code = 0;
    memset(&stats, 0, sizeof(stats));
    assert(on_dex(box, n, &q) == 1);
    assert(q.state == 1 && q.code == 7 && stats.skipped_bad_dex == 0);

    /* The next header still has to be aligned even when its magic is present. */
    size_t unaligned = stride - 1;
    memmove(box + unaligned, box + stride, 0x78);
    wr32(box + 32, (uint32_t)unaligned);
    wr32(box + unaligned + 0x74, (uint32_t)unaligned);
    wr32(box + unaligned + 32, (uint32_t)(n - unaligned));
    assert(dex_open(&d, box, n, 0) < 0);

    free(box);
    free(first);
    free(second);
}

static void test_trailing_padding(void) {
    size_t n;
    uint8_t *dex = make_dex(&n);
    size_t padded_n = n + 120;
    uint8_t *padded = calloc(1, padded_n);
    assert(padded);
    memcpy(padded, dex, n);

    struct query q;
    memset(&q, 0, sizeof(q));
    snprintf(q.class_desc, sizeof(q.class_desc), "Landroid/os/IFoo$Stub;");
    snprintf(q.field, sizeof(q.field), "TRANSACTION_BAR");
    int before = stats.skipped_bad_dex;
    assert(on_dex(padded, padded_n, &q) == 0);
    assert(q.state == 2);
    assert(stats.skipped_bad_dex == before);

    free(padded);
    free(dex);
}

static void test_mutf8(void) {
    const uint8_t c3nul[] = {0xC3, 0x00};
    const uint8_t *p = c3nul;
    assert(mutf8_unit(&p, c3nul + sizeof(c3nul)) == 0xfffd);
    assert(p == c3nul + 1);
    assert(mutf8_unit(&p, c3nul + sizeof(c3nul)) == -1);

    const uint8_t e380nul[] = {0xE3, 0x80, 0x00};
    p = e380nul;
    assert(mutf8_unit(&p, e380nul + sizeof(e380nul)) == 0xfffd);
    assert(p == e380nul + 1);  /* first continuation left for the next unit */
    assert(mutf8_unit(&p, e380nul + sizeof(e380nul)) == 0xfffd);
    assert(p == e380nul + 2);  /* 0x80 treated as invalid lead */
    assert(mutf8_unit(&p, e380nul + sizeof(e380nul)) == -1);  /* NUL ends it */

    /* Valid 2- and 3-byte MUTF-8 still decode, and the NUL still ends it. */
    const uint8_t valid[] = {0xC3, 0xA9, 0xE3, 0x81, 0x82, 0x00};
    p = valid;
    assert(mutf8_unit(&p, valid + sizeof(valid)) == 0xe9);
    assert(mutf8_unit(&p, valid + sizeof(valid)) == 0x3042);
    assert(mutf8_unit(&p, valid + sizeof(valid)) == -1);
}

static void test_dex(void) {
    size_t n;
    uint8_t *dex = make_dex(&n);
    struct dex d;
    assert(dex_open(&d, dex, n, 0) == 0);
    int32_t code = -1;
    assert(dex_lookup(&d, "Landroid/os/IFoo$Stub;", "TRANSACTION_FOO", &code, 0) == R_FOUND);
    assert(code == 7);
    assert(dex_lookup(&d, "Landroid/os/IFoo$Stub;", "TRANSACTION_FOO", &code, 1) == R_FOUND);
    assert(code == 7);
    assert(dex_lookup(&d, "Landroid/os/IFoo$Stub;", "TRANSACTION_BAR", &code, 0) == R_NO_FIELD);
    assert(dex_lookup(&d, "Landroid/os/IOther$Stub;", "TRANSACTION_FOO", &code, 0) == R_NO_CLASS);
    free(dex);
}

static void test_dex_edge_cases(void) {
    const char *cls = "Landroid/os/IFoo$Stub;";
    size_t n;
    int32_t code = 0;
    struct dex d;

    /* Sign extension must happen before checking the AIDL code range. */
    const struct { uint8_t h; uint32_t value; int result; } cases[] = {
        {0x00, 0x7f, R_FOUND}, {0x22, 0x7fff, R_FOUND},
        {0x04, 1, R_FOUND}, {0x24, 0x80, R_FOUND},
        {0x44, 0x8000, R_FOUND}, {0x64, 0x00ffffff, R_FOUND},
        {0x00, 0xff, R_NO_FIELD}, {0x22, 0xffff, R_NO_FIELD},
        {0x04, 0xff, R_NO_FIELD}, {0x24, 0x8000, R_NO_FIELD},
        {0x44, 0xffffff, R_NO_FIELD}, {0x64, 0xffffffff, R_NO_FIELD},
        {0x04, 0, R_NO_FIELD}, {0x64, 0x01000000, R_NO_FIELD},
        {0x20, 1, R_BAD}, /* two-byte VALUE_BYTE */
        {0x42, 1, R_BAD}, /* three-byte VALUE_SHORT */
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        uint8_t *dex = make_dex(&n);
        dex[0xe0] = 1;
        dex[0xe1] = cases[i].h;
        wr32(dex + 0xe2, cases[i].value);
        code = -1;
        assert(dex_open(&d, dex, n, 0) == 0);
        assert(dex_lookup(&d, cls, "TRANSACTION_FOO", &code, 0) == cases[i].result);
        assert(code == (cases[i].result == R_FOUND ? (int32_t)cases[i].value : -1));
        free(dex);
    }

    /* Unsorted string/type tables: binary search fails, linear succeeds. */
    uint8_t *dex = make_dex_with_skips(&n);
    uint32_t a = rd32(dex + 0x70), c = rd32(dex + 0x78);
    wr32(dex + 0x70, c);  /* class string moved to front */
    wr32(dex + 0x78, a);
    wr32(dex + 0x80, 0);  /* type id follows the class string */
    assert(dex_open(&d, dex, n, 0) == 0);
    assert(dex_lookup(&d, cls, "TRANSACTION_FOO", &code, 0) == R_NO_CLASS);
    assert(dex_lookup(&d, cls, "TRANSACTION_FOO", &code, 1) == R_FOUND);
    assert(code == 7);
    free(dex);

    /* found = 2: skip VALUE_STRING and VALUE_ARRAY before the target. */
    dex = make_dex_with_skips(&n);
    assert(dex_open(&d, dex, n, 0) == 0);
    assert(dex_lookup(&d, cls, "TRANSACTION_FOO", &code, 0) == R_FOUND);
    assert(code == 7);
    free(dex);
}

static uint8_t *make_zip_ex(const uint8_t *data, size_t data_n, size_t usize,
                            uint16_t method, size_t *out_n, const char *name) {
    size_t nl = strlen(name);
    size_t cd_off = 30 + nl + data_n;
    size_t n = cd_off + 46 + nl + 22;
    uint8_t *z = calloc(1, n);
    assert(z);
    uint8_t *p = z;
    wr32(p, 0x04034b50); wr16(p + 4, 20); wr16(p + 8, method);
    wr32(p + 18, (uint32_t)data_n); wr32(p + 22, (uint32_t)usize);
    wr16(p + 26, (uint16_t)nl);
    memcpy(p + 30, name, nl);
    memcpy(p + 30 + nl, data, data_n);
    p = z + cd_off;
    wr32(p, 0x02014b50); wr16(p + 4, 20); wr16(p + 6, 20); wr16(p + 10, method);
    wr32(p + 20, (uint32_t)data_n); wr32(p + 24, (uint32_t)usize);
    wr16(p + 28, (uint16_t)nl);
    memcpy(p + 46, name, nl);
    p = z + cd_off + 46 + nl;
    wr32(p, 0x06054b50); wr16(p + 8, 1); wr16(p + 10, 1);
    wr32(p + 12, (uint32_t)(46 + nl)); wr32(p + 16, (uint32_t)cd_off);
    *out_n = n;
    return z;
}

static uint8_t *make_zip(const uint8_t *data, size_t data_n, size_t *out_n, const char *name) {
    return make_zip_ex(data, data_n, data_n, 0, out_n, name);
}

/* Append an archive comment to an existing ZIP by extending the EOCD's
 * comment-length field; the EOCD itself stays at the same offset. */
static uint8_t *zip_with_comment(uint8_t *z, size_t *n, const uint8_t *comment, size_t clen) {
    assert(clen <= 65535);
    size_t old = *n;
    uint8_t *p = realloc(z, old + clen);
    assert(p);
    memcpy(p + old, comment, clen);
    wr16(p + old - 22 + 20, (uint16_t)clen);
    *n = old + clen;
    return p;
}

static void write_temp(const uint8_t *b, size_t n, char *path, size_t cap);

static int count_cb(const uint8_t *b, size_t n, void *ctx) {
    (void)b; (void)n;
    ++*(int *)ctx;
    return 0;
}

static void test_zip(void) {
    size_t dn, zn;
    uint8_t *dex = make_dex(&dn);
    uint8_t *zip = make_zip(dex, dn, &zn, "classes.dex");
    struct query q;
    memset(&q, 0, sizeof(q));
    snprintf(q.class_desc, sizeof(q.class_desc), "Landroid/os/IFoo$Stub;");
    snprintf(q.field, sizeof(q.field), "TRANSACTION_FOO");
    snprintf(q.where, sizeof(q.where), "test.jar");
    memset(&stats, 0, sizeof(stats));
    assert(zip_each_dex(zip, zn, on_dex, &q) == 1);
    assert(q.state == 1 && q.code == 7);
    assert(stats.dex_stored == 1 && stats.dex_inflated == 0);
    free(zip);

    zip = make_zip(dex, dn, &zn, "notes.txt");
    memset(&q, 0, sizeof(q));
    int before = stats.jars_without_dex;
    assert(zip_each_dex(zip, zn, on_dex, &q) == 0);
    assert(stats.jars_without_dex == before + 1);
    free(zip);
    free(dex);
}

static void test_eocd_scan(void) {
    size_t dn, zn;
    uint8_t *dex = make_dex(&dn);
    int count;

    /* Regression: valid ZIP, no comment. */
    uint8_t *base = make_zip(dex, dn, &zn, "classes.dex");
    memset(&stats, 0, sizeof(stats));
    count = 0;
    assert(zip_each_dex(base, zn, count_cb, &count) == 0);
    assert(count == 1 && stats.skipped_bad_dex == 0);

    /* Fake signature in the comment, length field does not reach EOF. */
    uint8_t fake_bad[24] = {'P', 'K', 5, 6};
    size_t z2n = zn;
    uint8_t *z2 = zip_with_comment(make_zip(dex, dn, &z2n, "classes.dex"), &z2n,
                                   fake_bad, sizeof(fake_bad));
    memset(&stats, 0, sizeof(stats));
    count = 0;
    assert(zip_each_dex(z2, z2n, count_cb, &count) == 0);
    assert(count == 1 && stats.skipped_bad_dex == 0);
    free(z2);

    /* Maximum-length comment: real EOCD sits exactly at the lower bound. */
    uint8_t *big = malloc(65535);
    assert(big);
    memset(big, 'A', 65535);
    size_t z3n = zn;
    uint8_t *z3 = zip_with_comment(make_zip(dex, dn, &z3n, "classes.dex"), &z3n, big, 65535);
    memset(&stats, 0, sizeof(stats));
    count = 0;
    assert(zip_each_dex(z3, z3n, count_cb, &count) == 0);
    assert(count == 1 && stats.skipped_bad_dex == 0);
    free(z3);
    free(big);

    /* Fake EOCD that ends at EOF but whose CD is outside the record. */
    uint8_t fake_cd[40];
    memset(fake_cd, 'A', sizeof(fake_cd));
    memcpy(fake_cd, "PK\x05\x06", 4);
    wr32(fake_cd + 12, 0x1000);       /* cd_size */
    wr32(fake_cd + 16, 0xffffffffu);  /* cd_off > eocd */
    wr16(fake_cd + 20, 18);           /* length reaches exactly EOF */
    size_t z4n = zn;
    uint8_t *z4 = zip_with_comment(make_zip(dex, dn, &z4n, "classes.dex"), &z4n,
                                   fake_cd, sizeof(fake_cd));
    memset(&stats, 0, sizeof(stats));
    count = 0;
    assert(zip_each_dex(z4, z4n, count_cb, &count) == 0);
    assert(count == 1 && stats.skipped_bad_dex == 0);
    free(z4);

    /* Fake EOCD ending at EOF: CD in range but no CD signature at cd_off. */
    uint8_t fake_cdsig[40];
    memset(fake_cdsig, 'A', sizeof(fake_cdsig));
    memcpy(fake_cdsig, "PK\x05\x06", 4);
    wr32(fake_cdsig + 12, 4);
    wr32(fake_cdsig + 16, 0);         /* points at the local header */
    wr16(fake_cdsig + 20, 18);
    size_t z5n = zn;
    uint8_t *z5 = zip_with_comment(make_zip(dex, dn, &z5n, "classes.dex"), &z5n,
                                   fake_cdsig, sizeof(fake_cdsig));
    memset(&stats, 0, sizeof(stats));
    count = 0;
    assert(zip_each_dex(z5, z5n, count_cb, &count) == 0);
    assert(count == 1 && stats.skipped_bad_dex == 0);
    free(z5);

    /* Forged EOCD with entries > 0 but cd_size == 0 must not stop the scan. */
    uint8_t fake_empty_cd[40];
    memset(fake_empty_cd, 'A', sizeof(fake_empty_cd));
    memcpy(fake_empty_cd, "PK\x05\x06", 4);
    wr16(fake_empty_cd + 10, 1);       /* entries > 0 */
    wr32(fake_empty_cd + 12, 0);       /* cd_size == 0: inconsistent */
    wr32(fake_empty_cd + 16, 0);
    wr16(fake_empty_cd + 20, 18);      /* reaches EOF */
    size_t z6n = zn;
    uint8_t *z6 = zip_with_comment(make_zip(dex, dn, &z6n, "classes.dex"), &z6n,
                                   fake_empty_cd, sizeof(fake_empty_cd));
    memset(&stats, 0, sizeof(stats));
    count = 0;
    assert(zip_each_dex(z6, z6n, count_cb, &count) == 0);
    assert(count == 1 && stats.skipped_bad_dex == 0);
    free(z6);

    /* CD entry that runs past cd_size but before EOF is malformed. */
    uint8_t *z7 = make_zip(dex, dn, &zn, "classes.dex");
    size_t z7cd = 30 + strlen("classes.dex") + dn;
    wr16(z7 + z7cd + 32, 20);          /* CD comment length extends past cd_size */
    memset(&stats, 0, sizeof(stats));
    count = 0;
    assert(zip_each_dex(z7, zn, count_cb, &count) == 0);
    assert(count == 0 && stats.skipped_bad_dex == 1);
    free(z7);

    /* No EOCD at all is now counted as a bad dex. */
    uint8_t truncated[64];
    memset(truncated, 0, sizeof(truncated));
    memset(&stats, 0, sizeof(stats));
    count = 0;
    assert(zip_each_dex(truncated, sizeof(truncated), count_cb, &count) == 0);
    assert(count == 0 && stats.skipped_bad_dex == 1);

    free(base);
    free(dex);
}

static void write_temp(const uint8_t *b, size_t n, char *path, size_t cap) {
    const char *tmp = getenv("TMPDIR");
    if (!tmp || snprintf(path, cap, "%s/cf_scan_XXXXXX", tmp) >= (int)cap)
        snprintf(path, cap, "cf_scan_XXXXXX");
    int fd = mkstemp(path);
    assert(fd >= 0);
    assert(write(fd, b, n) == (ssize_t)n);
    close(fd);
}

static void test_truncated_exit7(void) {
    char path[256];
    uint8_t junk[48] = {0};
    write_temp(junk, sizeof(junk), path, sizeof(path));

    memset(&stats, 0, sizeof(stats));
    optind = 1;
    char *argv[] = {"codefetcher", "-j", path, "-d", "android.os.IPowerManager", "FOO"};
    assert(cf_main(6, argv) == 7);
    assert(stats.skipped_bad_dex == 1);
    unlink(path);

    /* A readable file shorter than the minimum ZIP header makes an
     * otherwise definitive missing-field result inconclusive. */
    char valid[256];
    size_t dn;
    uint8_t *dex = make_dex(&dn);
    write_temp(dex, dn, valid, sizeof(valid));
    free(dex);
    const size_t sizes[] = {0, 10, 21};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        write_temp(junk, sizes[i], path, sizeof(path));
        char *both[] = {"codefetcher", "-j", valid, "-j", path, "-d", "android.os.IFoo", "BAR"};
        assert(cf_main(8, both) == 7);
        assert(stats.skipped_bad_dex == 1 && stats.skipped_unreadable == 0);
        unlink(path);
    }
    unlink(valid);
}

static void test_out_of_range_codes(void) {
    char invalid[256], valid[256];
    size_t dn;
    uint8_t *dex = make_dex(&dn);
    write_temp(dex, dn, valid, sizeof(valid));
    const uint32_t codes[] = {0, 0xffffffff, 0x01000000};
    for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); ++i) {
        wr32(dex + 0xe2, codes[i]);
        write_temp(dex, dn, invalid, sizeof(invalid));
        char *one[] = {"codefetcher", "-j", invalid, "-d", "android.os.IFoo", "FOO"};
        assert(cf_main(6, one) == 6);
        char *both[] = {"codefetcher", "-j", invalid, "-j", valid, "-d", "android.os.IFoo", "FOO"};
        assert(cf_main(8, both) == 0);
        assert(stats.dex_seen == 2);
        unlink(invalid);
    }
    unlink(valid);
    free(dex);
}

static DIR *mock_opendir_fail(const char *path) {
    if (!strcmp(path, "/apex")) { errno = EACCES; return NULL; }
    errno = ENOENT;  /* do not scan real host directories */
    return NULL;
}

/* A stub found with a missing constant would be 6, but an unlistable dir
 * makes the scan inconclusive, so cf_main() must return 7. */
static void test_skipped_dirs_exit7(void) {
    char path[256];
    size_t dn, zn;
    uint8_t *dex = make_dex(&dn);
    uint8_t *zip = make_zip(dex, dn, &zn, "classes.dex");
    write_temp(zip, zn, path, sizeof(path));

    setenv("BOOTCLASSPATH", path, 1);
    unsetenv("DEX2OATBOOTCLASSPATH");
    unsetenv("SYSTEMSERVERCLASSPATH");
    cf_opendir = mock_opendir_fail;
    optind = 1;
    char *argv[] = {"codefetcher", "-d", "android.os.IFoo", "BAR"};
    assert(cf_main(4, argv) == 7);
    assert(stats.skipped_dirs == 1);
    cf_opendir = sys_opendir;
    unsetenv("BOOTCLASSPATH");

    unlink(path);
    free(zip);
    free(dex);
}

/* skipped_unreadable alone must not turn a definitive 5/6 into a 7. */
static void test_unreadable_only_exit(void) {
    char missing[] = "/no/such/cf_missing_12345.jar";
    char path[256];
    size_t dn, zn;

    /* Stub found, constant missing -> 6. */
    uint8_t *dex = make_dex(&dn);
    uint8_t *zip = make_zip(dex, dn, &zn, "classes.dex");
    write_temp(zip, zn, path, sizeof(path));
    memset(&stats, 0, sizeof(stats));
    optind = 1;
    char *argv1[] = {"codefetcher", "-j", missing, "-j", path,
                     "-d", "android.os.IFoo", "BAR"};
    assert(cf_main(8, argv1) == 6);
    assert(stats.skipped_unreadable == 1 && stats.skipped_deflated == 0 &&
           stats.skipped_bad_dex == 0);
    unlink(path);
    free(zip);
    free(dex);

    /* No stub class -> 5. */
    dex = make_dex_named(&dn, "Landroid/os/Other$Stub;");
    zip = make_zip(dex, dn, &zn, "classes.dex");
    write_temp(zip, zn, path, sizeof(path));
    memset(&stats, 0, sizeof(stats));
    optind = 1;
    char *argv2[] = {"codefetcher", "-j", missing, "-j", path,
                     "-d", "android.os.IFoo", "FOO"};
    assert(cf_main(8, argv2) == 5);
    assert(stats.skipped_unreadable == 1 && stats.skipped_deflated == 0 &&
           stats.skipped_bad_dex == 0);
    unlink(path);
    free(zip);
    free(dex);
}

static void test_corrupt_deflate_exit7(void) {
    size_t dn, zn;
    uint8_t *dex = make_dex(&dn);
    size_t cap = compressBound((uLong)dn);
    uint8_t *comp = malloc(cap);
    assert(comp);
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    assert(deflateInit2_(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8,
                         Z_DEFAULT_STRATEGY, ZLIB_VERSION, sizeof(zs)) == Z_OK);
    zs.next_in = dex;
    zs.avail_in = (uInt)dn;
    zs.next_out = comp;
    zs.avail_out = (uInt)cap;
    assert(deflate(&zs, Z_FINISH) == Z_STREAM_END);
    size_t cn = zs.total_out;
    assert(deflateEnd(&zs) == Z_OK);
    memset(comp, 0xa5, cn);  /* corrupt the deflate stream */

    uint8_t *zip = make_zip_ex(comp, cn, dn, 8, &zn, "classes.dex");
    char path[256];
    write_temp(zip, zn, path, sizeof(path));
    memset(&stats, 0, sizeof(stats));
    optind = 1;
    char *argv[] = {"codefetcher", "-j", path, "-d", "android.os.IFoo", "FOO"};
    assert(cf_main(6, argv) == 7);
    assert(stats.skipped_deflated == 1);
    unlink(path);
    free(zip);
    free(comp);
    free(dex);
}

static void test_dex_names_and_data_descriptor(void) {
    size_t dn, zn;
    uint8_t *dex = make_dex(&dn);
    int count;

    /* classesN.dex is accepted. */
    uint8_t *zip = make_zip(dex, dn, &zn, "classes12.dex");
    memset(&stats, 0, sizeof(stats));
    count = 0;
    assert(zip_each_dex(zip, zn, count_cb, &count) == 0);
    assert(count == 1 && stats.skipped_bad_dex == 0);
    free(zip);

    /* classesX.dex is not a DEX entry. */
    zip = make_zip(dex, dn, &zn, "classesX.dex");
    memset(&stats, 0, sizeof(stats));
    count = 0;
    assert(zip_each_dex(zip, zn, count_cb, &count) == 0);
    assert(count == 0 && stats.jars_without_dex == 1);
    free(zip);

    /* Streaming ZIP: bit 0x0008, zero LFH sizes, real sizes only in CD. */
    zip = make_zip_ex(dex, dn, dn, 0, &zn, "classes.dex");
    wr16(zip + 6, 8);
    wr32(zip + 18, 0);
    wr32(zip + 22, 0);
    wr16(zip + 30 + strlen("classes.dex") + dn + 8, 8);
    memset(&stats, 0, sizeof(stats));
    count = 0;
    assert(zip_each_dex(zip, zn, count_cb, &count) == 0);
    assert(count == 1 && stats.dex_stored == 1 && stats.skipped_bad_dex == 0);
    free(zip);
    free(dex);
}

static void test_bad_class_offsets(void) {
    size_t dn;
    int32_t code = 0;
    struct dex d;
    struct query q;
    const char *cls = "Landroid/os/IFoo$Stub;";
    const char *field = "TRANSACTION_FOO";
    uint8_t *dex = make_dex(&dn);
    memset(&q, 0, sizeof(q));
    snprintf(q.class_desc, sizeof(q.class_desc), "%s", cls);
    snprintf(q.field, sizeof(q.field), "%s", field);
    assert(dex_open(&d, dex, dn, 0) == 0);

    /* Zero offsets legitimately mean no class data / all-zero defaults. */
    wr32(dex + 0x84 + 24, 0);
    wr32(dex + 0x84 + 28, 0);
    assert(dex_lookup(&d, cls, field, &code, 0) == R_NO_FIELD);

    /* Out-of-bounds offsets are malformed, not a missing constant. */
    wr32(dex + 0x84 + 24, (uint32_t)dn);
    wr32(dex + 0x84 + 28, 0xe0);
    assert(dex_lookup(&d, cls, field, &code, 0) == R_BAD);
    memset(&stats, 0, sizeof(stats));
    assert(on_dex(dex, dn, &q) == 0);
    assert(stats.skipped_bad_dex == 1);

    wr32(dex + 0x84 + 24, 0xd0);
    wr32(dex + 0x84 + 28, (uint32_t)dn + 1);
    assert(dex_lookup(&d, cls, field, &code, 0) == R_BAD);
    free(dex);
}

static void test_bad_dex_stats(void) {
    size_t dn, zn;
    struct query q;

    /* Malformed class_data: R_BAD must be counted once. */
    uint8_t *dex = make_dex(&dn);
    memset(&q, 0, sizeof(q));
    snprintf(q.class_desc, sizeof(q.class_desc), "Landroid/os/IFoo$Stub;");
    snprintf(q.field, sizeof(q.field), "TRANSACTION_FOO");
    memset(dex + 0xd0, 0xff, 5);
    memset(&stats, 0, sizeof(stats));
    assert(on_dex(dex, dn, &q) == 0);
    assert(stats.skipped_bad_dex == 1);
    free(dex);

    /* Corrupt Central Directory signature. */
    dex = make_dex(&dn);
    uint8_t *zip = make_zip(dex, dn, &zn, "classes.dex");
    size_t cd = 30 + strlen("classes.dex") + dn;
    wr32(zip + cd, 0);
    memset(&stats, 0, sizeof(stats));
    int count = 0;
    assert(zip_each_dex(zip, zn, count_cb, &count) == 0);
    assert(stats.skipped_bad_dex == 1 && count == 0);
    free(zip);

    /* Central Directory name length past EOF. */
    zip = make_zip(dex, dn, &zn, "classes.dex");
    wr16(zip + cd + 28, 0xffff);
    memset(&stats, 0, sizeof(stats));
    count = 0;
    assert(zip_each_dex(zip, zn, count_cb, &count) == 0);
    assert(stats.skipped_bad_dex == 1 && count == 0);
    free(zip);
    free(dex);
}

/* Deterministic mutation sweep: any OOB/UB shows up under ASan/UBSan. */
static void test_fuzz_sweep(void) {
    uint32_t seed = 0x12345678u;
    size_t dn, zn;
    uint8_t *dex0 = make_dex(&dn);
    uint8_t *zip0 = make_zip(dex0, dn, &zn, "classes.dex");
    uint8_t *dex = malloc(dn), *zip = malloc(zn);
    assert(dex && zip);
    struct query q;
    memset(&q, 0, sizeof(q));
    snprintf(q.class_desc, sizeof(q.class_desc), "Landroid/os/IFoo$Stub;");
    snprintf(q.field, sizeof(q.field), "TRANSACTION_FOO");

    for (int i = 0; i < 2000; ++i) {
        int32_t code = 0;
        int count = 0;
        seed = seed * 1664525u + 1013904223u;
        memcpy(dex, dex0, dn);
        for (int j = 0; j < 1 + (int)(seed & 3); ++j) {
            seed = seed * 1664525u + 1013904223u;
            dex[(seed >> 8) % dn] ^= (uint8_t)(seed >> 16);
        }
        struct dex d;
        if (dex_open(&d, dex, dn, 0) == 0)
            dex_lookup(&d, q.class_desc, q.field, &code, i & 1);

        seed = seed * 1664525u + 1013904223u;
        memcpy(zip, zip0, zn);
        for (int j = 0; j < 1 + (int)(seed & 3); ++j) {
            seed = seed * 1664525u + 1013904223u;
            zip[(seed >> 8) % zn] ^= (uint8_t)(seed >> 16);
        }
        zip_each_dex(zip, zn, count_cb, &count);
    }
    free(dex);
    free(zip);
    free(dex0);
    free(zip0);
}

static void test_stats_gaps(void) {
    struct query q;
    uint8_t tiny[50] = {0};

    memset(&stats, 0, sizeof(stats));
    size_t zn;
    uint8_t *zip = make_zip(tiny, sizeof(tiny), &zn, "classes.dex");
    memset(&q, 0, sizeof(q));
    assert(zip_each_dex(zip, zn, on_dex, &q) == 0);
    assert(stats.skipped_bad_dex == 1 && stats.dex_seen == 0);
    free(zip);

    memset(&stats, 0, sizeof(stats));
    size_t dn;
    uint8_t *dex = make_dex(&dn);
    zip = make_zip(dex, dn, &zn, "classes.dex");
    size_t cd = 30 + strlen("classes.dex") + dn;
    wr16(zip + 8, 9);
    wr16(zip + cd + 10, 9);
    memset(&q, 0, sizeof(q));
    assert(zip_each_dex(zip, zn, on_dex, &q) == 0);
    assert(stats.skipped_bad_dex == 1);
    free(zip);

    zip = make_zip(dex, dn, &zn, "classes.dex");
    cd = 30 + strlen("classes.dex") + dn;
    wr32(zip + cd + 20, (uint32_t)dn + 1);
    memset(&stats, 0, sizeof(stats));
    memset(&q, 0, sizeof(q));
    assert(zip_each_dex(zip, zn, on_dex, &q) == 0);
    assert(stats.skipped_bad_dex == 1);
    free(zip);
    free(dex);

    memset(&stats, 0, sizeof(stats));
    memset(&q, 0, sizeof(q));
    assert(search_path("/tmp", &q) == 0);
    assert(stats.files_opened == 0 && stats.skipped_unreadable >= 1);
}

static void test_deflated_zip(void) {
    size_t dn, zn;
    uint8_t *dex = make_dex(&dn);
    size_t cap = compressBound((uLong)dn);
    uint8_t *comp = malloc(cap);
    assert(comp);
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    assert(deflateInit2_(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8,
                         Z_DEFAULT_STRATEGY, ZLIB_VERSION, sizeof(zs)) == Z_OK);
    zs.next_in = dex;
    zs.avail_in = (uInt)dn;
    zs.next_out = comp;
    zs.avail_out = (uInt)cap;
    assert(deflate(&zs, Z_FINISH) == Z_STREAM_END);
    size_t cn = zs.total_out;
    assert(deflateEnd(&zs) == Z_OK);
    assert(cn < dn);

    uint8_t *zip = make_zip_ex(comp, cn, dn, 8, &zn, "classes.dex");
    memset(&stats, 0, sizeof(stats));
    struct query q;
    memset(&q, 0, sizeof(q));
    snprintf(q.class_desc, sizeof(q.class_desc), "Landroid/os/IFoo$Stub;");
    snprintf(q.field, sizeof(q.field), "TRANSACTION_FOO");
    assert(zip_each_dex(zip, zn, on_dex, &q) == 1);
    assert(q.state == 1 && q.code == 7);
    assert(stats.dex_seen == 1 && stats.skipped_deflated == 0);
    assert(stats.dex_inflated == 1 && stats.dex_stored == 0);
    free(zip);

    memset(comp, 0xa5, cn);
    zip = make_zip_ex(comp, cn, dn, 8, &zn, "classes.dex");
    memset(&stats, 0, sizeof(stats));
    memset(&q, 0, sizeof(q));
    assert(zip_each_dex(zip, zn, on_dex, &q) == 0);
    assert(stats.skipped_deflated == 1);
    assert(stats.dex_inflated == 0 && stats.dex_stored == 0);
    free(zip);
    free(comp);
    free(dex);
}

static void test_bounds(void) {
    uint8_t a[] = {0x1c, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x00};
    size_t pos = 0;
    assert(skip_value(a, sizeof(a), &pos, 0) == -1);
    uint8_t b[] = {0x1d, 0x00, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x00};
    pos = 0;
    assert(skip_value(b, sizeof(b), &pos, 0) == -1);
}

static uint8_t mock_data[128], mock_offsets[32], mock_stream[4096];
static struct binder_transaction_data mock_reply;
static size_t mock_stream_len;
static int32_t mock_status = -1;
static int mock_acquire_fail, mock_free_fail, mock_probe_until_word;
static int mock_raw_stream, mock_eintr, mock_stall, mock_io_fail_errno, mock_read_errno;
static int mock_transactions, mock_last_handle, mock_last_code;
static int mock_bad_version, mock_open_fd, mock_timeout_on_read, mock_read_overflow;

static void mock_reset(void) {
    memset(&mock_reply, 0, sizeof(mock_reply));
    memset(mock_stream, 0, sizeof(mock_stream));
    mock_stream_len = 0;
    mock_acquire_fail = mock_free_fail = mock_probe_until_word = 0;
    mock_raw_stream = mock_eintr = mock_stall = mock_io_fail_errno = mock_read_errno = 0;
    mock_transactions = mock_last_handle = mock_last_code = 0;
    mock_bad_version = 0;
    mock_timeout_on_read = 0;
    mock_read_overflow = 0;
    timed_out = 0;
}

static void build_reply_stream(void) {
    struct binder_transaction_data r = mock_reply;
    if (mock_probe_until_word && token_words > mock_probe_until_word) {
        r.flags = TF_STATUS_CODE;
        r.data_size = 4;
        r.offsets_size = 0;
        r.data.ptr.buffer = (binder_uintptr_t)(uintptr_t)&mock_status;
        r.data.ptr.offsets = 0;
    }
    uint8_t *p = mock_stream;
    uint32_t cmd = BR_REPLY;
    memcpy(p, &cmd, 4); p += 4;
    memcpy(p, &r, sizeof(r)); p += sizeof(r);
    mock_stream_len = p - mock_stream;
}

static void set_cmd_stream(uint32_t cmd, int32_t payload) {
    uint8_t *p = mock_stream;
    memcpy(p, &cmd, 4); p += 4;
    if (cmd == BR_ERROR) { memcpy(p, &payload, 4); p += 4; }
    mock_stream_len = p - mock_stream;
    mock_raw_stream = 1;
}

static int mock_ioctl(int fd, unsigned long req, void *arg) {
    (void)fd;
    if (req == BINDER_VERSION) {
        struct binder_version *v = arg;
        v->protocol_version = mock_bad_version ? 7 : BINDER_CURRENT_PROTOCOL_VERSION;
        return 0;
    }
    if (req != BINDER_WRITE_READ) { errno = EINVAL; return -1; }
    struct binder_write_read *rw = arg;
    if (mock_io_fail_errno) { errno = mock_io_fail_errno; return -1; }
    if (rw->write_size) {
        const uint8_t *p = (const uint8_t *)(uintptr_t)rw->write_buffer;
        size_t left = rw->write_size, used = 0;
        while (left >= 4) {
            uint32_t cmd;
            memcpy(&cmd, p, 4);
            size_t step = 4;
            if (cmd == BC_TRANSACTION) {
                struct binder_transaction_data tr;
                if (step + sizeof(tr) > left) break;
                memcpy(&tr, p + 4, sizeof(tr));
                mock_transactions++;
                mock_last_handle = (int)tr.target.handle;
                mock_last_code = (int)tr.code;
                step += sizeof(tr);
            } else if (cmd == BC_ACQUIRE) {
                step += 4;
            } else if (cmd == BC_FREE_BUFFER) {
                step += sizeof(binder_uintptr_t);
            }
            if (step > left) break;
            if (cmd == BC_ACQUIRE && mock_acquire_fail) {
                rw->write_consumed = used; errno = EACCES; return -1;
            }
            if (cmd == BC_FREE_BUFFER && mock_free_fail) {
                rw->write_consumed = used; errno = EIO; return -1;
            }
            p += step; used += step; left -= step;
        }
        rw->write_consumed = mock_stall ? 0 : used;
        return 0;
    }
    if (mock_timeout_on_read) {
        timed_out = 1;
        rw->read_consumed = 0;
        return 0;
    }
    if (mock_read_overflow) {
        rw->read_consumed = rw->read_size + 1;
        return 0;
    }
    if (mock_read_errno) { errno = mock_read_errno; return -1; }
    if (mock_eintr) { timed_out = 1; errno = EINTR; return -1; }
    if (!mock_raw_stream) build_reply_stream();
    if (rw->read_size) {
        size_t n = mock_stream_len < rw->read_size ? mock_stream_len : rw->read_size;
        memcpy((void *)(uintptr_t)rw->read_buffer, mock_stream, n);
        rw->read_consumed = n;
    } else {
        rw->read_consumed = 0;
    }
    return 0;
}

static void set_reply(uint32_t flags, const void *data, size_t dsz,
                      const binder_size_t *offs, size_t noffs, int null_buffer) {
    memset(&mock_reply, 0, sizeof(mock_reply));
    mock_reply.flags = flags;
    mock_reply.data_size = dsz;
    mock_reply.offsets_size = noffs * sizeof(binder_size_t);
    if (null_buffer) return;
    assert(dsz <= sizeof(mock_data));
    memcpy(mock_data, data, dsz);
    mock_reply.data.ptr.buffer = (binder_uintptr_t)(uintptr_t)mock_data;
    if (noffs) {
        assert(noffs * sizeof(binder_size_t) <= sizeof(mock_offsets));
        memcpy(mock_offsets, offs, noffs * sizeof(binder_size_t));
        mock_reply.data.ptr.offsets = (binder_uintptr_t)(uintptr_t)mock_offsets;
    }
}

static void test_lookup_once(void) {
    struct flat_binder_object obj;
    memset(&obj, 0, sizeof(obj));
    obj.hdr.type = BINDER_TYPE_HANDLE;
    obj.handle = 7;
    uint32_t handle = 0;
    binder_size_t off;
    int rejected;

    mock_reset();
    off = 0;
    set_reply(0, &obj, sizeof(obj), &off, 1, 0);
    assert(lookup_once("power", &handle, &rejected) == 0 && handle == 7);

    mock_reset();
    uint8_t aidl[64];
    memset(aidl, 0, sizeof(aidl));
    memcpy(aidl + 4, &obj, sizeof(obj));
    off = 4;
    set_reply(0, aidl, 4 + sizeof(obj), &off, 1, 0);
    handle = 0;
    assert(lookup_once("power", &handle, &rejected) == 0 && handle == 7);

    mock_reset();
    uint8_t zero[4] = {0, 0, 0, 0};
    set_reply(0, zero, 4, NULL, 0, 0);
    assert(lookup_once("nosuch", &handle, &rejected) == -1 && errno == ENOENT);

    mock_reset();
    set_reply(0, NULL, 0, NULL, 0, 1);
    assert(lookup_once("nosuch", &handle, &rejected) == -1 && errno == ENOENT);

    mock_reset();
    set_reply(0, NULL, 4, NULL, 0, 1);
    rejected = -1;
    assert(lookup_once("nosuch", &handle, &rejected) == -1 && errno == EPROTO);
    assert(rejected == 0);  /* corrupt reply, not a rejected layout */

    /* offsets_size must be a whole number of binder_size_t entries. */
    mock_reset();
    uint8_t zero4[4] = {0};
    set_reply(0, zero4, 4, NULL, 0, 0);
    mock_reply.offsets_size = 1;
    assert(lookup_once("nosuch", &handle, &rejected) == -1 && errno == EPROTO);

    /* offsets_size must be a multiple of binder_size_t, not merely >= it. */
    mock_reset();
    off = 0;
    set_reply(0, &obj, sizeof(obj), &off, 1, 0);
    mock_reply.offsets_size = sizeof(binder_size_t) + 1;
    assert(lookup_once("power", &handle, &rejected) == -1 && errno == EPROTO);

    /* A failed BC_FREE_BUFFER must not mask a not-found verdict. */
    mock_reset();
    set_reply(0, zero4, 4, NULL, 0, 0);
    mock_free_fail = 1;
    assert(lookup_once("nosuch", &handle, &rejected) == -1 && errno == ENOENT);

    mock_reset();
    int32_t bad = -1;
    set_reply(TF_STATUS_CODE, &bad, 4, NULL, 0, 0);
    rejected = 0;
    assert(lookup_once("power", &handle, &rejected) == -1 && errno == EPROTO);
    assert(rejected == 1);  /* layout rejection: probing may help */

    mock_reset();
    off = 0x1000;
    set_reply(0, &obj, sizeof(obj), &off, 1, 0);
    assert(lookup_once("power", &handle, &rejected) == -1 && errno == EPROTO);

    mock_reset();
    off = 0;
    set_reply(0, &obj, sizeof(obj), &off, 1, 0);
    mock_acquire_fail = 1;
    assert(lookup_once("power", &handle, &rejected) == -1 && errno == EACCES);

    /* Non-zero first word with no offsets is a bad token (EACCES). */
    mock_reset();
    int32_t nonzero = 1;
    set_reply(0, &nonzero, 4, NULL, 0, 0);
    assert(lookup_once("power", &handle, &rejected) == -1 && errno == EACCES);

    /* BC_FREE_BUFFER failure after a valid handle preserves EIO. */
    mock_reset();
    off = 0;
    set_reply(0, &obj, sizeof(obj), &off, 1, 0);
    mock_free_fail = 1;
    assert(lookup_once("power", &handle, &rejected) == -1 && errno == EIO);

    mock_reset();
    off = 0;
    set_reply(0, &obj, sizeof(obj), &off, 1, 0);
    mock_probe_until_word = 1;
    handle = 0;
    assert(lookup_handle("power", &handle) == 0 && handle == 7 && token_words == 1);
    assert(mock_transactions == 3);

    /* Corrupt reply with EPROTO must stop immediately (1 probe, not 3). */
    mock_reset();
    set_reply(0, NULL, 4, NULL, 0, 1);
    assert(lookup_handle("power", &handle) == -1 && errno == EPROTO);
    assert(mock_transactions == 1 && token_words == 3);

    mock_reset();
    mock_eintr = 1;
    assert(lookup_handle("power", &handle) == -1 && errno == ETIMEDOUT);
    assert(mock_transactions == 1);

    mock_reset();
    mock_read_errno = EACCES;
    assert(lookup_handle("power", &handle) == -1 && errno == EACCES);
    assert(mock_transactions == 1);
}

static void test_fetch_descriptor(void) {
    char out[128];
    mock_reset();
    uint8_t s16[12] = {3, 0, 0, 0, 'a', 0, 'b', 0, 'c', 0, 0, 0};
    set_reply(0, s16, sizeof(s16), NULL, 0, 0);
    assert(fetch_descriptor(1, out, sizeof(out) - 16) == 0);
    assert(!strcmp(out, "abc"));

    /* Java null string16 and C++ empty string both mean "no descriptor",
     * not a corrupt reply. */
    mock_reset();
    int32_t neg = -1;
    set_reply(0, &neg, 4, NULL, 0, 0);
    assert(fetch_descriptor(1, out, sizeof(out) - 16) == -1 && errno == CF_E_NO_DESCRIPTOR);
    assert(exit_for_lookup_errno(errno) == 5);

    mock_reset();
    int32_t zero_len = 0;
    set_reply(0, &zero_len, 4, NULL, 0, 0);
    assert(fetch_descriptor(1, out, sizeof(out) - 16) == -1 && errno == CF_E_NO_DESCRIPTOR);
    assert(exit_for_lookup_errno(errno) == 5);

    mock_reset();
    set_reply(TF_STATUS_CODE, &neg, 4, NULL, 0, 0);
    assert(fetch_descriptor(1, out, sizeof(out) - 16) == -1 && errno == EPROTO);

    mock_reset();
    uint8_t nonascii[6] = {1, 0, 0, 0x80, 0, 0};
    set_reply(0, nonascii, sizeof(nonascii), NULL, 0, 0);
    assert(fetch_descriptor(1, out, sizeof(out) - 16) == -1 && errno == EPROTO);

    mock_reset();
    set_reply(0, NULL, 4, NULL, 0, 1);
    assert(fetch_descriptor(1, out, sizeof(out) - 16) == -1 && errno == EPROTO);

    /* A failed BC_FREE_BUFFER must not mask the "no descriptor" verdict. */
    mock_reset();
    int32_t null_len = 0;
    set_reply(0, &null_len, 4, NULL, 0, 0);
    mock_free_fail = 1;
    assert(fetch_descriptor(1, out, sizeof(out) - 16) == -1 &&
           errno == CF_E_NO_DESCRIPTOR);

    mock_reset();
    uint8_t good[12] = {3, 0, 0, 0, 'a', 0, 'b', 0, 'c', 0, 0, 0};
    set_reply(0, good, sizeof(good), NULL, 0, 0);
    mock_free_fail = 1;
    assert(fetch_descriptor(1, out, sizeof(out) - 16) == -1 && errno == EIO);
}

static void test_cli_validation(void) {
    char long_name[210];
    memset(long_name, 'a', sizeof(long_name) - 1);
    long_name[sizeof(long_name) - 1] = 0;
    char *long_argv[] = {"codefetcher", long_name, "FOO"};
    optind = 1;
    assert(cf_main(3, long_argv) == 2);
    char *empty_argv[] = {"codefetcher", "", "FOO"};
    optind = 1;
    assert(cf_main(3, empty_argv) == 2);
    char *utf8_argv[] = {"codefetcher", "p\303\266wer", "FOO"};
    optind = 1;
    assert(cf_main(3, utf8_argv) == 2);
    char *bad_desc_argv[] = {"codefetcher", "-d", "bad descriptor", "FOO"};
    optind = 1;
    assert(cf_main(4, bad_desc_argv) == 2);
    char *bad_method_argv[] = {"codefetcher", "-d", "android.os.IFoo", "bad-method"};
    optind = 1;
    assert(cf_main(4, bad_method_argv) == 2);
    char *dot_argv[] = {"codefetcher", "-d", ".", "FOO"};
    optind = 1;
    assert(cf_main(4, dot_argv) == 2);
    char *dotdot_argv[] = {"codefetcher", "-d", "a..b", "FOO"};
    optind = 1;
    assert(cf_main(4, dotdot_argv) == 2);
    char *help_argv[] = {"codefetcher", "-h"};
    optind = 1;
    assert(cf_main(2, help_argv) == 0);

    /* TRANSACTION_ prefix is stripped; a valid -d plus -j resolves offline. */
    size_t dn, zn;
    uint8_t *dex = make_dex(&dn);
    uint8_t *zip = make_zip(dex, dn, &zn, "classes.dex");
    char path[256];
    write_temp(zip, zn, path, sizeof(path));
    char *prefix_argv[] = {"codefetcher", "-j", path, "-d", "android.os.IFoo",
                           "TRANSACTION_FOO"};
    optind = 1;
    memset(&stats, 0, sizeof(stats));
    assert(cf_main(6, prefix_argv) == 0);
    unlink(path);
    free(zip);
    free(dex);

    /* 65 -j flags are rejected with usage (exit 2). */
    char *many[140];
    int n = 0;
    many[n++] = "codefetcher";
    many[n++] = "-d";
    many[n++] = "android.os.IFoo";
    for (int i = 0; i < 65; ++i) { many[n++] = "-j"; many[n++] = "/no/such.jar"; }
    many[n++] = "FOO";
    optind = 1;
    assert(cf_main(n, many) == 2);
}

static void test_transport(void) {
    struct parcel p = {{0}, 0};
    struct binder_transaction_data r;

    mock_reset();
    set_reply(0, NULL, 0, NULL, 0, 1);
    assert(transact(3, 0x55, &p, &r) == 0);
    assert(mock_transactions == 1 && mock_last_handle == 3 && mock_last_code == 0x55);

    mock_reset();
    set_cmd_stream(BR_ERROR, -EACCES);
    assert(transact(0, 1, &p, &r) == -1 && errno == EACCES);
    assert(exit_for_lookup_errno(errno) == 4);

    /* SELinux denials at ioctl can surface as EPERM rather than EACCES. */
    mock_reset();
    set_cmd_stream(BR_ERROR, -EPERM);
    assert(transact(0, 1, &p, &r) == -1 && errno == EPERM);
    assert(exit_for_lookup_errno(errno) == 4);

    /* Non-negative BR_ERROR is a runtime error, not a failed transaction. */
    mock_reset();
    set_cmd_stream(BR_ERROR, 0);
    assert(transact(0, 1, &p, &r) == -1 && errno == EIO);

    /* Negating INT32_MIN would be signed overflow; map it to EIO. */
    mock_reset();
    set_cmd_stream(BR_ERROR, INT32_MIN);
    assert(transact(0, 1, &p, &r) == -1 && errno == EIO);

    mock_reset();
    set_cmd_stream(BR_DEAD_REPLY, 0);
    assert(transact(0, 1, &p, &r) == -1 && errno == EPIPE);

    /* BR_FAILED_REPLY has its own errno (exit 4), distinct from runtime EIO. */
    mock_reset();
    set_cmd_stream(BR_FAILED_REPLY, 0);
    assert(transact(0, 1, &p, &r) == -1 && errno == CF_E_FAILED_REPLY);

    mock_reset();
    set_cmd_stream(CF_BR_FROZEN_REPLY, 0);
    assert(transact(0, 1, &p, &r) == -1 && errno == EBUSY);

    mock_reset();
    set_reply(0, NULL, 0, NULL, 0, 1);
    build_reply_stream();
    {
        uint8_t *s = mock_stream;
        size_t n = mock_stream_len;
        uint32_t spam = CF_BR_ONEWAY_SPAM_SUSPECT;
        memmove(s + 4, s, n);
        memcpy(s, &spam, 4);
        mock_stream_len = n + 4;
        mock_raw_stream = 1;
    }
    assert(transact(0, 1, &p, &r) == 0);

    mock_reset();
    set_reply(0, NULL, 0, NULL, 0, 1);
    build_reply_stream();
    {
        uint8_t *s = mock_stream;
        size_t n = mock_stream_len;
        uint32_t noop = BR_NOOP;
        memmove(s + 4, s, n);
        memcpy(s, &noop, 4);
        mock_stream_len = n + 4;
        mock_raw_stream = 1;
    }
    assert(transact(0, 1, &p, &r) == 0);

    mock_reset();
    mock_eintr = 1;
    assert(transact(0, 1, &p, &r) == -1 && errno == ETIMEDOUT);

    mock_reset();
    mock_stall = 1;
    assert(send_u32(BC_ACQUIRE, 1) == -1 && errno == EIO);

    /* Deadline already expired: no further ioctl, ETIMEDOUT before EIO. */
    mock_reset();
    mock_stall = 1;
    timed_out = 1;
    assert(send_u32(BC_ACQUIRE, 1) == -1 && errno == ETIMEDOUT);
    timed_out = 0;

    /* Deadline expires between the write phase and the read loop. */
    mock_reset();
    mock_raw_stream = 1;
    mock_stream_len = 0;
    mock_timeout_on_read = 1;
    assert(transact(0, 1, &p, &r) == -1 && errno == ETIMEDOUT);

    /* A read_consumed larger than the buffer is rejected, not trusted. */
    mock_reset();
    mock_raw_stream = 1;
    mock_read_overflow = 1;
    assert(transact(0, 1, &p, &r) == -1 && errno == EPROTO);
}

static int mock_open_errno1, mock_open_errno2, mock_open_calls;
static int mock_open(const char *path, int flags) {
    (void)flags;
    mock_open_calls++;
    errno = strstr(path, "binderfs") ? mock_open_errno2 : mock_open_errno1;
    return -1;
}

static int64_t monotonic_us(void) {
    struct timespec now;
    assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
    return (int64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000;
}

/* A parent can leave SIGALRM blocked across exec. The timer must still
 * interrupt a blocking syscall and restore just the alarm's mask bit. */
static void test_real_alarm(void) {
    sigset_t alarms, other, original, current;
    sigemptyset(&alarms);
    sigaddset(&alarms, SIGALRM);
    assert(sigprocmask(SIG_BLOCK, &alarms, &original) == 0);
    struct timeout_state saved;
    struct itimerval timer;
    int64_t start = monotonic_us();
    assert(timeout_arm(&saved) == 0);
    assert(getitimer(ITIMER_REAL, &timer) == 0);
    int64_t elapsed = monotonic_us() - start;
    int64_t remaining = (int64_t)timer.it_value.tv_sec * 1000000 + timer.it_value.tv_usec;
    /* Allow time spent between calls and rounding to whole microseconds. */
    assert(remaining <= 3000000 && remaining + elapsed >= 3000000 - 2);
    assert(timer.it_interval.tv_sec == 0 && timer.it_interval.tv_usec == 100000);
    assert(sigprocmask(SIG_BLOCK, NULL, &current) == 0);
    assert(sigismember(&current, SIGALRM) == 0);

    /* Replacing the entire mask on disarm would undo this unrelated change. */
    sigemptyset(&other);
    sigaddset(&other, SIGUSR1);
    assert(sigprocmask(SIG_BLOCK, &other, NULL) == 0);
    struct timespec req = {5, 0}, rem;
    while (!timed_out && nanosleep(&req, &rem) < 0 && errno == EINTR) req = rem;
    assert(timed_out == 1);
    timeout_disarm(&saved);
    assert(armed == 0);
    assert(getitimer(ITIMER_REAL, &timer) == 0);
    assert(timer.it_value.tv_sec == 0 && timer.it_value.tv_usec == 0);
    assert(timer.it_interval.tv_sec == 0 && timer.it_interval.tv_usec == 0);
    struct sigaction restored;
    assert(sigaction(SIGALRM, NULL, &restored) == 0);
    assert(restored.sa_handler == saved.action.sa_handler);
    assert(sigprocmask(SIG_BLOCK, NULL, &current) == 0);
    assert(sigismember(&current, SIGALRM) == 1);
    assert(sigismember(&current, SIGUSR1) == 1);
    if (!sigismember(&original, SIGUSR1)) assert(sigprocmask(SIG_UNBLOCK, &other, NULL) == 0);
    if (!sigismember(&original, SIGALRM)) {
        assert(sigprocmask(SIG_UNBLOCK, &alarms, NULL) == 0);
        assert(timeout_arm(&saved) == 0);
        timeout_disarm(&saved);
        assert(sigprocmask(SIG_BLOCK, NULL, &current) == 0);
        assert(sigismember(&current, SIGALRM) == 0);
    }
    timed_out = 0;  /* do not affect later mock tests */
}

static void write_file(const char *path, const uint8_t *b, size_t n) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    assert(fd >= 0);
    assert(write(fd, b, n) == (ssize_t)n);
    close(fd);
}

/* A regular file beside APEX directories must not be counted as a skipped
 * directory (Android has /apex/apex-info-list.xml). */
static void test_scan_apex_skips_files(void) {
    char root[256], file[PATH_MAX], dir[PATH_MAX], lib[PATH_MAX], zip[PATH_MAX];
    const char *tmp = getenv("TMPDIR");
    if (!tmp || snprintf(root, sizeof(root), "%s/cf_apex_XXXXXX", tmp) >= (int)sizeof(root))
        snprintf(root, sizeof(root), "cf_apex_XXXXXX");
    assert(mkdtemp(root));
    snprintf(file, sizeof(file), "%s/apex-info-list.xml", root);
    write_file(file, (const uint8_t *)"x", 1);
    snprintf(dir, sizeof(dir), "%s/com.example", root);
    assert(mkdir(dir, 0755) == 0);
    snprintf(lib, sizeof(lib), "%s/javalib", dir);
    assert(mkdir(lib, 0755) == 0);
    size_t dn, zn;
    uint8_t *dex = make_dex(&dn);
    uint8_t *z = make_zip(dex, dn, &zn, "classes.dex");
    snprintf(zip, sizeof(zip), "%s/test.jar", lib);
    write_file(zip, z, zn);

    struct query q;
    memset(&q, 0, sizeof(q));
    memset(&stats, 0, sizeof(stats));
    assert(scan_apex_root(root, &q) == 0);
    assert(stats.skipped_dirs == 0 && stats.files_opened == 1);

    unlink(zip);
    unlink(file);
    assert(rmdir(lib) == 0 && rmdir(dir) == 0 && rmdir(root) == 0);
    free(z);
    free(dex);
}

static int mock_open_ok(const char *path, int flags) {
    (void)path;
    (void)flags;
    return mock_open_fd;
}

static void test_binder_start_fallback(void) {
    cf_open = mock_open;

    /* /dev/binder missing, binderfs denied: report EACCES (exit 4). */
    mock_open_errno1 = ENOENT;
    mock_open_errno2 = EACCES;
    mock_open_calls = 0;
    assert(binder_start() == -1 && errno == EACCES && mock_open_calls == 2);
    assert(exit_for_start_errno(errno) == 4);

    /* Both missing: ENOENT stays ENOENT (exit 1). */
    mock_open_errno2 = ENOENT;
    mock_open_calls = 0;
    assert(binder_start() == -1 && errno == ENOENT && mock_open_calls == 2);
    assert(exit_for_start_errno(errno) == 1);

    /* First open denied: do not try the fallback. */
    mock_open_errno1 = EACCES;
    mock_open_calls = 0;
    assert(binder_start() == -1 && errno == EACCES && mock_open_calls == 1);

    /* Kernel protocol mismatch: EPROTO maps to exit 4. */
    cf_open = mock_open_ok;
    mock_open_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    assert(mock_open_fd >= 0);
    mock_bad_version = 1;
    assert(binder_start() == -1 && errno == EPROTO);
    assert(exit_for_start_errno(errno) == 4);
    cf_open = sys_open;
}

static void test_skipped_dirs(void) {
    struct query q;
    memset(&q, 0, sizeof(q));
    memset(&stats, 0, sizeof(stats));
    /* opendir() on a non-directory fails with ENOTDIR, not ENOENT. */
    assert(scan_dir("/dev/null", &q) == 0);
    assert(stats.skipped_dirs == 1);
    /* A missing directory is normal and must not be counted. */
    memset(&stats, 0, sizeof(stats));
    assert(scan_dir("/no/such/cf_dir_12345", &q) == 0);
    assert(stats.skipped_dirs == 0);
}

static void test_exit_mapping(void) {
    /* Lookup: BR_FAILED_REPLY + access/protocol stay on 4; dead/frozen/
     * timeout/runtime errors are retryable (1); ENOENT is 3. */
    assert(exit_for_lookup_errno(EACCES) == 4);
    assert(exit_for_lookup_errno(EPERM) == 4);
    assert(exit_for_lookup_errno(EPROTO) == 4);
    assert(exit_for_lookup_errno(CF_E_FAILED_REPLY) == 4);
    assert(exit_for_lookup_errno(ENOENT) == 3);
    /* Real errno values must never be mistaken for private markers. */
    assert(exit_for_lookup_errno(ENODATA) == 1);
    assert(exit_for_lookup_errno(EBADMSG) == 1);
    assert(exit_for_lookup_errno(EBUSY) == 1);
    assert(exit_for_lookup_errno(CF_E_NO_DESCRIPTOR) == 5);
    assert(exit_for_lookup_errno(EPIPE) == 1);
    assert(exit_for_lookup_errno(EBUSY) == 1);
    assert(exit_for_lookup_errno(ETIMEDOUT) == 1);
    assert(exit_for_lookup_errno(EIO) == 1);

    /* binder_start() never transacts: no BR_FAILED_REPLY meaning, ENOENT is 1. */
    assert(exit_for_start_errno(EACCES) == 4);
    assert(exit_for_start_errno(EPERM) == 4);
    assert(exit_for_start_errno(EPROTO) == 4);
    assert(exit_for_start_errno(ENOENT) == 1);
    assert(exit_for_start_errno(EIO) == 1);
    assert(exit_for_start_errno(EPIPE) == 1);

    assert(!strcmp(binder_err_text(CF_E_FAILED_REPLY),
                   "binder transaction failed (BR_FAILED_REPLY); check logcat/dmesg for avc denials"));
    assert(!strcmp(binder_err_text(CF_E_NO_DESCRIPTOR),
                   "service has no interface descriptor"));
}

int main(void) {
    cf_ioctl = mock_ioctl;
    test_mutf8();
    test_dex();
    test_dex_edge_cases();
    test_trailing_padding();
    test_dex041();
    test_zip();
    test_eocd_scan();
    test_dex_names_and_data_descriptor();
    test_bad_class_offsets();
    test_bad_dex_stats();
    test_fuzz_sweep();
    test_truncated_exit7();
    test_out_of_range_codes();
    test_skipped_dirs_exit7();
    test_unreadable_only_exit();
    test_deflated_zip();
    test_corrupt_deflate_exit7();
    test_bounds();
    test_stats_gaps();
    test_cli_validation();
    test_lookup_once();
    test_fetch_descriptor();
    test_transport();
    test_exit_mapping();
    test_scan_apex_skips_files();
    test_real_alarm();
    test_binder_start_fallback();
    test_skipped_dirs();
    printf("all tests passed\n");
    return 0;
}
