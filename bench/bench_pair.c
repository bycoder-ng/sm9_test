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

#define MAX_SIZE 50000

SM9_SIGN_CTX ctx;
SM9_SIGN_KEY sign_key;
SM9_SIGNATURE signature[MAX_SIZE];
uint8_t sig[104];
size_t siglen;
fp12_t g;

int init_vars(){    
    fp12_null(g);
    fp12_new(g);
    for (size_t i = 0; i < MAX_SIZE; i++)
    {
        bn_null(signature[i].h);
        bn_new(signature[i].h);
        ep_null(signature[i].S);
        ep_new(signature[i].S);
    }

    // SM9_SIGN_KEY sign_key;
    SM9_SIGN_MASTER_KEY sign_master;
    sm9_sign_user_key_init(&sign_key);

    sm9_sign_master_key_init(&sign_master);

    // 根据ks生成用户的签名密钥
    const char *id = "Alice";
    int idlen = 5;

    sm9_sign_master_key_extract_key(&sign_master, (char *)id, idlen, &sign_key);

    // 初始化P1
    ep_t SM9_P1;
    ep_null(SM9_P1);
    ep_new(SM9_P1);
    g1_get_gen(SM9_P1);

    // 预计算 g
    sm9_pairing(g, sign_key.Ppubs, SM9_P1);
}

void run_test(int pid, size_t start, size_t end)
{
    fp12_null(g);
    fp12_new(g);
    for (size_t i = 0; i < MAX_SIZE; i++)
    {
        bn_null(signature[i].h);
        bn_new(signature[i].h);
        ep_null(signature[i].S);
        ep_new(signature[i].S);
    }

    // SM9_SIGN_KEY sign_key;
    SM9_SIGN_MASTER_KEY sign_master;
    sm9_sign_user_key_init(&sign_key);

    sm9_sign_master_key_init(&sign_master);

    // 根据ks生成用户的签名密钥
    const char *id = "Alice";
    int idlen = 5;

    sm9_sign_master_key_extract_key(&sign_master, (char *)id, idlen, &sign_key);

    // 初始化P1
    ep_t SM9_P1;
    ep_null(SM9_P1);
    ep_new(SM9_P1);
    g1_get_gen(SM9_P1);

    // printf("pid %d run [%d, %d]\n", pid, start, end);
    for (size_t i = start; i < end; i++)
    {
        sm9_pairing_c(g, sign_key.Ppubs, SM9_P1);
    }
    // 打印调试信息
    // printf("process-%d do %d jobs\n", pid, end-start);
    exit(100+pid);
}


int main(int argc, char *argv[]) {

    if (core_init() != RLC_OK) {
        core_clean();
        return 1;
    }

    // if (pc_param_set_any() != RLC_OK) {
    //     RLC_THROW(ERR_NO_CURVE);
    //     core_clean();
    //     return 0;
    // }
    ep_param_set(SM9_P256);
    ep2_curve_set_twist(RLC_EP_MTYPE);
#if 1
    init_vars();
    bench_multiprocesses("SM9_sign", 5000, 1, run_test);
    // bench_multiprocesses("SM9_cros_sign", 5000, 1, run_fast_test);
    // bench_multiprocesses("SM9_avx_sign", 5000, 1, run_avx_test);
    // bench_multiprocesses("SM9_sign", MAX_SIZE, 2,run_fast_test);
    // bench_multiprocesses("SM9_sign", MAX_SIZE, 4, run_fast_test);
    // bench_multiprocesses("SM9_sign", MAX_SIZE, 32, run_fast_test);
    // bench_multiprocesses("SM9_sign", MAX_SIZE, 64, run_test);
    // bench_multiprocesses("SM9_sign", MAX_SIZE, 80, run_test);

    // bench_multiprocesses(MAX_SIZE, 12, run_sign);
    // bench_multiprocesses(MAX_SIZE, 16, run_sign);
#endif

    core_clean();

    //free(data);
    //free(id);

    return 0;
}

