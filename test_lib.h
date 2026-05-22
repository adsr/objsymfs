#pragma once
#include <stdint.h>

struct l_inner {
    int x;
    float y;
};

struct l_outer {
    char label[16];
    struct l_inner inner;
    double z;
};

union l_u {
    uint64_t u;
    int i;
};

void l_noop(void);
void l_print(void);

extern int8_t   l_s8;
extern int16_t  l_s16;
extern int32_t  l_s32;
extern int64_t  l_s64;
extern uint8_t  l_u8;
extern uint16_t l_u16;
extern uint32_t l_u32;
extern uint64_t l_u64;
extern float    l_f;
extern double   l_d;

extern const char    *l_str;
extern int           *l_ptr;
extern int            l_arr[4];
extern union          l_u l_union;
extern void         (*l_fn)(void);
extern struct l_outer l_obj;
