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
#define MAX_SIZE 500000

bn_t hdA, hdS;
ep_t WA, WS, PA;
bn_t hdA_in, hdS_in;
ep_t WA_in, WS_in;
void init_vars(){
    bn_null(hdA);
    bn_new(hdA);
    bn_null(hdA);
    bn_new(hdA);
    ep_null(WA);
    ep_new(WA);
    ep_null(WS);
    ep_new(WS);
    ep_null(PA);
    ep_new(PA);

    // 预计算随机数和点乘运算
    bn_t n;
    bn_null(n);
    bn_new(n);
    bn_null(hdA_in);
    bn_new(hdA_in);
    bn_null(hdS_in);
    bn_new(hdS_in);
    ep_null(WA_in);
    ep_new(WA_in);
    ep_null(WS_in);
    ep_new(WS_in);
    
    ep_curve_get_ord(n);

    bn_rand_mod(hdA_in, n);
    ep_mul_gen(WA_in, hdA_in);
    bn_rand_mod(hdS_in, n);
    ep_mul_gen(WS_in, hdS_in);

    bn_free(n);
}

void run_test1(int pid, size_t start, size_t end)
{
    for(int i=start;i<end;i++){
        cp_sm2_cosign_init_sec_key(hdS, WS, hdS_in, WS_in);
        cp_sm2_cosign_init_sec_key(hdA, WA, hdA_in, WA_in);
        // cp_sm2_cosign_init_sec_key(hdS, WS, NULL, NULL);
        // cp_sm2_cosign_init_sec_key(hdA, WA, NULL, NULL);
        cp_sm2_cosign_gen_pub_key(PA, hdA, WS);
    }
    exit(pid+100);
}

void run_test2(int pid, size_t start, size_t end)
{
    for(int i=start;i<end;i++){
        cp_sm2_cosign_init_sec_key(hdS, WS, hdS_in, WS_in);
        cp_sm2_cosign_init_sec_key(hdA, WA, hdA_in, WA_in);
        // cp_sm2_cosign_init_sec_key(hdS, WS, NULL, NULL);
        // cp_sm2_cosign_init_sec_key(hdA, WA, NULL, NULL);
        cp_sm2_cosign_gen_pub_key(PA, hdA, WS);
    }
    exit(pid+100);
}

void run_test3(int pid, size_t start, size_t end)
{
    for(int i=start;i<end;i++){
        cp_sm2_cosign_init_sec_key(hdS, WS, hdS_in, WS_in);
        cp_sm2_cosign_init_sec_key(hdA, WA, hdA_in, WA_in);
        // cp_sm2_cosign_init_sec_key(hdS, WS, NULL, NULL);
        // cp_sm2_cosign_init_sec_key(hdA, WA, NULL, NULL);
        cp_sm2_cosign_gen_pub_key(PA, hdA, WS);
    }
    exit(pid+100);
}


void free_vars(){
    bn_free(hdA);
    bn_free(hdS);
    ep_free(WA);
    ep_free(WS);
    ep_free(PA);
    bn_free(hdA_in);
    bn_free(hdS_in);
    ep_free(WA_in);
    ep_free(WS_in);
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
    printf("step1:用户生成WA,发送(IDA,wA)给服务器\n");
    bench_multiprocesses("SM2_co_sign_gkey_step1", 10000, 1, run_test1);
    // bench_multiprocesses("SM9_co_sign_gkey", MAX_SIZE, 2, run_test);
    // bench_multiprocesses("SM9_co_sign_gkey", MAX_SIZE, 4, run_test);
    bench_multiprocesses("SM2_co_sign_gkey_step1", MAX_SIZE, 16, run_test1);
    bench_multiprocesses("SM2_co_sign_gkey_step1", MAX_SIZE, 32, run_test1);
    bench_multiprocesses("SM2_co_sign_gkey_step1", MAX_SIZE, 64, run_test1);

#endif
#if 1
    printf("step2:服务器计算Ws,PA,发送WS给用户\n");
    bench_multiprocesses("SM2_co_sign_gkey_step2", 10000, 1, run_test2);
    // bench_multiprocesses("SM9_co_sign_gkey", MAX_SIZE, 2, run_test);
    // bench_multiprocesses("SM9_co_sign_gkey", MAX_SIZE, 4, run_test);
    bench_multiprocesses("SM2_co_sign_gkey_step2", MAX_SIZE, 16, run_test2);
    bench_multiprocesses("SM2_co_sign_gkey_step2", MAX_SIZE, 32, run_test2);
    bench_multiprocesses("SM2_co_sign_gkey_step2", MAX_SIZE, 64, run_test2);

#endif

#if 1
    printf("step3:用户计算PA，输出SignCertA\n");
    bench_multiprocesses("SM2_co_sign_gkey_step3", 10000, 1, run_test3);
    // bench_multiprocesses("SM9_co_sign_gkey", MAX_SIZE, 2, run_test);
    // bench_multiprocesses("SM9_co_sign_gkey", MAX_SIZE, 4, run_test);
    bench_multiprocesses("SM2_co_sign_gkey_step3", MAX_SIZE, 16, run_test3);
    bench_multiprocesses("SM2_co_sign_gkey_step3", MAX_SIZE, 32, run_test3);
    bench_multiprocesses("SM2_co_sign_gkey_step3", MAX_SIZE, 64, run_test3);

#endif
    free_vars();
    core_clean();

    //free(data);
    //free(id);

    return 0;
}