#include <stdio.h>
#include <inttypes.h>
#include "test_lib.h"

int8_t   l_s8  = 1;
int16_t  l_s16 = 2;
int32_t  l_s32 = 3;
int64_t  l_s64 = 4;
uint8_t  l_u8  = 5;
uint16_t l_u16 = 6;
uint32_t l_u32 = 7;
uint64_t l_u64 = 8;
float    l_f   = 1.5f;
double   l_d   = 2.5;

const char *l_str   = "hello objsymfs";
int        *l_ptr   = &l_s32;
int         l_arr[4] = {10, 20, 30, 40};
union l_u   l_union = { .u = 0xdeadbeefULL };
void      (*l_fn)(void) = l_noop;

struct l_outer l_obj = {
    .label = "hello",
    .inner = { .x = 42, .y = 3.25f },
    .z     = 2.75,
};

void l_noop(void) {
}

void l_print(void) {
    printf("l_s8=%d\n",            (int)l_s8);
    printf("l_s16=%d\n",           (int)l_s16);
    printf("l_s32=%" PRId32 "\n",  l_s32);
    printf("l_s64=%" PRId64 "\n",  l_s64);
    printf("l_u8=%u\n",            (unsigned)l_u8);
    printf("l_u16=%u\n",           (unsigned)l_u16);
    printf("l_u32=%" PRIu32 "\n",  l_u32);
    printf("l_u64=%" PRIu64 "\n",  l_u64);
    printf("l_f=%g\n",             (double)l_f);
    printf("l_d=%g\n",             l_d);
    printf("l_str=%s\n",           l_str);
    printf("l_ptr=%p\n",           (void *)l_ptr);
    printf("l_arr={%d,%d,%d,%d}\n", l_arr[0], l_arr[1], l_arr[2], l_arr[3]);
    printf("l_union.u=%" PRIu64 "\n", l_union.u);
    printf("l_fn=%p\n",            (void *)(uintptr_t)l_fn);
    printf("l_obj={label=%s x=%d y=%g z=%g}\n",
           l_obj.label, l_obj.inner.x, (double)l_obj.inner.y, l_obj.z);
}
