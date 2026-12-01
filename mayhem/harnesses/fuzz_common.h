// Shared helpers for the VOLK kernel harnesses.
//
// Every VOLK kernel has a public dispatcher `volk_<k>()` (best implementation for this CPU) and
// `volk_<k>_manual(..., impl_name)`. A harness consumes one byte to choose an implementation among
// the ones this CPU can run (same test as volk_rank_archs: impl_deps must be a subset of
// volk_get_lvarch()), so generic and SIMD paths are both reached. Aligned-only ("a_") impls are
// only chosen when every buffer the harness passes is volk_malloc-aligned.
#ifndef VOLK_FUZZ_COMMON_H
#define VOLK_FUZZ_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <volk/volk.h>
#include <volk/volk_cpu.h>
#include <volk/volk_malloc.h>

typedef struct {
    const uint8_t* p;
    size_t n;
} fz_t;

static inline uint8_t fz_u8(fz_t* f)
{
    if (!f->n)
        return 0;
    f->n--;
    return *f->p++;
}
static inline uint32_t fz_u32(fz_t* f)
{
    uint32_t v = 0;
    for (int i = 0; i < 4; i++)
        v |= (uint32_t)fz_u8(f) << (8 * i);
    return v;
}
static inline float fz_f32(fz_t* f)
{
    uint32_t v = fz_u32(f);
    float r;
    memcpy(&r, &v, sizeof r);
    return r;
}

// Choose an implementation name usable on this CPU. Returns NULL for "use the dispatcher".
// `aligned_ok` says whether the buffers handed to the kernel are volk_get_alignment()-aligned.
static inline const char* fz_impl(fz_t* f, volk_func_desc_t d, bool aligned_ok)
{
    unsigned int arch = volk_get_lvarch();
    uint8_t sel = fz_u8(f);
    const char* usable[64];
    size_t n = 0;
    for (size_t i = 0; i < d.n_impls && n < 64; i++) {
        if ((d.impl_deps[i] & ~arch) != 0)
            continue;
        if (d.impl_alignment[i] && !aligned_ok)
            continue;
        usable[n++] = d.impl_names[i];
    }
    if (n == 0 || sel % (n + 1) == n)
        return NULL;
    return usable[sel % (n + 1)];
}

// A fresh zeroed buffer. aligned: volk_malloc'd (needed by a_ impls); else an exact-size malloc,
// so a SIMD over-read past the end lands in the ASan redzone.
typedef struct {
    void* base;
    void* ptr;
    bool volk;
} fz_buf_t;

static inline fz_buf_t fz_buf(size_t len, bool aligned)
{
    fz_buf_t b;
    if (aligned) {
        b.base = volk_malloc(len ? len : 1, volk_get_alignment());
        b.ptr = b.base;
        b.volk = true;
    } else {
        b.base = malloc(len ? len : 1);
        b.ptr = b.base;
        b.volk = false;
    }
    memset(b.ptr, 0, len);
    return b;
}
static inline void fz_fill(fz_buf_t* b, fz_t* f, size_t len)
{
    size_t k = len < f->n ? len : f->n;
    memcpy(b->ptr, f->p, k);
    f->p += k;
    f->n -= k;
}
static inline void fz_free(fz_buf_t* b)
{
    if (b->volk)
        volk_free(b->base);
    else
        free(b->base);
}


// PICK(k): choose an implementation of kernel k (NULL = dispatcher). CALL(k, args...): run it.
#define PICK(k) fz_impl(&f, k##_get_func_desc(), aligned)
#define CALL(k, ...)                        \
    do {                                    \
        if (impl)                           \
            k##_manual(__VA_ARGS__, impl);  \
        else                                \
            k(__VA_ARGS__);                 \
    } while (0)

// Allocate `cnt` elements of type T into fz_buf_t `name`, filled from the input when `fill`.
#define BUF(name, T, cnt, fill)                         \
    fz_buf_t name = fz_buf((size_t)(cnt) * sizeof(T), aligned); \
    if (fill)                                           \
        fz_fill(&name, &f, (size_t)(cnt) * sizeof(T))

// Common prologue: f = input cursor, sel = kernel selector, aligned = buffer alignment mode.
#define FZ_PROLOGUE                       \
    fz_t f = { data, size };              \
    uint8_t sel = fz_u8(&f);              \
    bool aligned = fz_u8(&f) & 1;         \
    const char* impl = NULL;              \
    (void)impl

// out[n] = k(in[n]) with an element-count derived from what is left of the input.
#define UNARY(k, OT, IT)                                       \
    {                                                          \
        impl = PICK(k);                                        \
        unsigned int n = (unsigned int)(f.n / sizeof(IT));     \
        BUF(in, IT, n, 1);                                     \
        BUF(out, OT, n, 0);                                    \
        CALL(k, (OT*)out.ptr, (IT*)in.ptr, n);                 \
        fz_free(&in);                                          \
        fz_free(&out);                                         \
    }                                                          \
    break

// out[n] = k(in[n], scalar)
#define UNARY_S(k, OT, IT)                                     \
    {                                                          \
        impl = PICK(k);                                        \
        float s0 = fz_f32(&f);                                 \
        unsigned int n = (unsigned int)(f.n / sizeof(IT));     \
        BUF(in, IT, n, 1);                                     \
        BUF(out, OT, n, 0);                                    \
        CALL(k, (OT*)out.ptr, (IT*)in.ptr, s0, n);             \
        fz_free(&in);                                          \
        fz_free(&out);                                         \
    }                                                          \
    break

// out[n] = k(a[n], b[n])
#define BINARY(k, OT, AT, BT)                                         \
    {                                                                 \
        impl = PICK(k);                                               \
        unsigned int n = (unsigned int)(f.n / (sizeof(AT) + sizeof(BT))); \
        BUF(a, AT, n, 1);                                             \
        BUF(b, BT, n, 1);                                             \
        BUF(out, OT, n, 0);                                           \
        CALL(k, (OT*)out.ptr, (AT*)a.ptr, (BT*)b.ptr, n);             \
        fz_free(&a);                                                  \
        fz_free(&b);                                                  \
        fz_free(&out);                                                \
    }                                                                 \
    break

// *res = k(a[n], b[n]) (dot products)
#define REDUCE2(k, RT, AT, BT)                                        \
    {                                                                 \
        impl = PICK(k);                                               \
        unsigned int n = (unsigned int)(f.n / (sizeof(AT) + sizeof(BT))); \
        BUF(a, AT, n, 1);                                             \
        BUF(b, BT, n, 1);                                             \
        BUF(out, RT, 1, 0);                                           \
        CALL(k, (RT*)out.ptr, (AT*)a.ptr, (BT*)b.ptr, n);             \
        fz_free(&a);                                                  \
        fz_free(&b);                                                  \
        fz_free(&out);                                                \
    }                                                                 \
    break

// *res = k(in[n])
#define REDUCE1(k, RT, IT)                                     \
    {                                                          \
        impl = PICK(k);                                        \
        unsigned int n = (unsigned int)(f.n / sizeof(IT));     \
        BUF(in, IT, n, 1);                                     \
        BUF(out, RT, 1, 0);                                    \
        CALL(k, (RT*)out.ptr, (IT*)in.ptr, n);                 \
        fz_free(&in);                                          \
        fz_free(&out);                                         \
    }                                                          \
    break

// Same as REDUCE1 for kernels that read in[0] unconditionally (arg-max/min, max-star): their
// contract needs at least one point, so an empty input is rejected.
#define REDUCE1_NZ(k, RT, IT)                                  \
    {                                                          \
        impl = PICK(k);                                        \
        unsigned int n = (unsigned int)(f.n / sizeof(IT));     \
        if (n == 0)                                            \
            return -1;                                         \
        BUF(in, IT, n, 1);                                     \
        BUF(out, RT, 1, 0);                                    \
        CALL(k, (RT*)out.ptr, (IT*)in.ptr, n);                 \
        fz_free(&in);                                          \
        fz_free(&out);                                         \
    }                                                          \
    break

// in-place k(buf[n])
#define INPLACE(k, T)                                          \
    {                                                          \
        impl = PICK(k);                                        \
        unsigned int n = (unsigned int)(f.n / sizeof(T));      \
        BUF(buf, T, n, 1);                                     \
        CALL(k, (T*)buf.ptr, n);                               \
        fz_free(&buf);                                         \
    }                                                          \
    break

#endif
