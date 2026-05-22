#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <inttypes.h>
#include "test_lib.h"

int8_t   g_s8  = 10;
int16_t  g_s16 = 20;
int32_t  g_s32 = 30;
int64_t  g_s64 = 40;
uint8_t  g_u8  = 50;
uint16_t g_u16 = 60;
uint32_t g_u32 = 70;
uint64_t g_u64 = 80;
float    g_f   = 1.5f;
double   g_d   = 2.5;

int main(void) {
    while (1) {
        printf("g_s8=%d\n",            (int)g_s8);
        printf("g_s16=%d\n",           (int)g_s16);
        printf("g_s32=%" PRId32 "\n",  g_s32);
        printf("g_s64=%" PRId64 "\n",  g_s64);
        printf("g_u8=%u\n",            (unsigned)g_u8);
        printf("g_u16=%u\n",           (unsigned)g_u16);
        printf("g_u32=%" PRIu32 "\n",  g_u32);
        printf("g_u64=%" PRIu64 "\n",  g_u64);
        printf("g_f=%g\n",             (double)g_f);
        printf("g_d=%g\n",             g_d);
        l_print();
        printf("\n");
        fflush(stdout);
        sleep(1);
    }
    return 0;
}
