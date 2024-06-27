#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "relic.h"
#include "gmssl/error.h"
#include "debug.h"
#include <malloc.h>
#include <sys/times.h>
#include <unistd.h>
#include <signal.h>
#include "bench_multiprocess.h"

// sm2签名和验签正确性测试
#define MAX_SIZE 100000

uint8_t hash[32] = {
            0xbd,  0xff,  0xd7,  0xef,  0x85,  0x4a,  0xcc,  0x2a,  0xf8,  0x1b,  0xe6,  0x51,  0xc4,  0xec,  0xb0,  0x4e,
            0x61,  0x13,  0x64,  0xec,  0x3,  0x34,  0xf8,  0x74,  0x6b,  0x45,  0xf6,  0xdf,  0x2a,  0x8d,  0xa2,  0xb3
};
bn_t r, s;
bn_t hdA, hdS;
ep_t WA, WS, PA;
ep_t QA;
bn_t s1, kA;

void init_vars(){
    bn_null(r);
    bn_null(s);
    bn_new(r);
    bn_new(s);
    bn_null(hdA);
    bn_new(hdA);
    bn_null(hdA);
    bn_new(hdA);
    bn_null(s1);
    bn_new(s1);
    bn_null(kA);
    bn_new(kA);
    ep_null(WA);
    ep_new(WA);
    ep_null(WS);
    ep_new(WS);
    ep_null(PA);
    ep_new(PA);
    ep_null(QA);
    ep_new(QA);
    cp_sm2_cosign_init_sec_key(hdA, WA, NULL, NULL);
    cp_sm2_cosign_init_sec_key(hdS, WS, NULL, NULL);
    cp_sm2_cosign_gen_pub_key(PA, hdA, WS);
}

void run_client_sign(int pid, size_t start, size_t end)
{
    for(int i=start;i<end;i++){
        cp_sm2_cosign_A1(QA, kA, PA);
        // cp_sm2_cosign_B1(r, s1, hash, sizeof(hash), 1, hdS, WS, QA);
        // cp_sm2_cosign_A2(s, r, hdA, kA, s1);
    }
    exit(pid+100);
}

void run_server_sign(int pid, size_t start, size_t end)
{
    cp_sm2_cosign_A1(QA, kA, PA);
    for(int i=start;i<end;i++){
        cp_sm2_cosign_B1(r, s1, hash, sizeof(hash), 1, hdS, WS, QA);
        // cp_sm2_cosign_A2(s, r, hdA, kA, s1);
    }
    exit(pid+100);
}

void run_composite_sign(int pid, size_t start, size_t end)
{
    cp_sm2_cosign_A1(QA, kA, PA);
    cp_sm2_cosign_B1(r, s1, hash, sizeof(hash), 1, hdS, WS, QA);
    for(int i=start;i<end;i++){    
        cp_sm2_cosign_A2(s, r, hdA, kA, s1);
    }
    exit(pid+100);
}

// void run_test(int pid, size_t start, size_t end)
// {
//     for(int i=start;i<end;i++){
//         cp_sm2_cosign_A1(QA, kA, PA);
//         // cp_sm2_cosign_B1(r, s1, hash, sizeof(hash), 1, hdS, WS, QA);
//         // cp_sm2_cosign_A2(s, r, hdA, kA, s1);
//     }
//     exit(pid+100);
// }
void free_vars(){
    bn_free(r);
    bn_free(s);
    bn_free(hdA);
    bn_free(hdS);
    bn_free(s1);
    bn_free(kA);
    ep_free(WA);
    ep_free(WS);
    ep_free(PA);
    ep_free(QA);
}

int main() {
      // 为参数分配空间
    if (core_init() != RLC_OK) {
        printf("参数init失败！\n");
        core_clean();
        return 1;
    }

    // 为参数设置具体的值
    ep_param_set(SM2_P256);

#if 1
    init_vars();
    printf("用户生成随机数kA,计算QA\n");
    bench_multiprocesses("SM2_co_client_sign", 10000, 1, run_client_sign);
    // bench_multiprocesses("SM9_co_sign", MAX_SIZE, 2, run_test);
    // bench_multiprocesses("SM9_co_sign", MAX_SIZE, 4, run_test);
    bench_multiprocesses("SM2_co_client_sign", MAX_SIZE, 16, run_client_sign);
    bench_multiprocesses("SM2_co_client_sign", MAX_SIZE, 32, run_client_sign);
    bench_multiprocesses("SM2_co_client_sign", MAX_SIZE, 64, run_client_sign);
    // bench_multiprocesses("SM2_co_sign", MAX_SIZE, 80, run_test);

    // bench_multiprocesses(MAX_SIZE, 12, run_sign);
    // bench_multiprocesses(MAX_SIZE, 16, run_sign);
#endif
#if 1
    printf("服务器签名生成(r,s1)\n");
     bench_multiprocesses("SM2_co_server_sign", 10000, 1, run_server_sign);
    // bench_multiprocesses("SM9_co_sign", MAX_SIZE, 2, run_test);
    // bench_multiprocesses("SM9_co_sign", MAX_SIZE, 4, run_test);
    bench_multiprocesses("SM2_co_server_sign", MAX_SIZE, 16, run_server_sign);
    bench_multiprocesses("SM2_co_server_sign", MAX_SIZE, 32, run_server_sign);
    bench_multiprocesses("SM2_co_server_sign", MAX_SIZE, 64, run_server_sign);
#endif
#if 1
    printf("用户签名计算s,输出(r,s)\n");
    bench_multiprocesses("SM2_co_composite_sign", 10000, 1, run_composite_sign);
    // bench_multiprocesses("SM9_co_sign", MAX_SIZE, 2, run_test);
    // bench_multiprocesses("SM9_co_sign", MAX_SIZE, 4, run_test);
    bench_multiprocesses("SM2_co_composite_sign", MAX_SIZE, 16, run_composite_sign);
    bench_multiprocesses("SM2_co_composite_sign", MAX_SIZE, 32, run_composite_sign);
    bench_multiprocesses("SM2_co_composite_sign", MAX_SIZE, 64, run_composite_sign);
#endif

    free_vars();
    core_clean();

    //free(data);
    //free(id);
    return 0;
}