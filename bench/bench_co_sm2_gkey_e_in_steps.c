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

#define MAX_SIZE 200000



//参数定义为全局变量
// ep_t C1, CS1;
bn_t eA, eS;
SM2_CIPHERTEXT ciphertext;
uint8_t plainbuf[SM2_MAX_PLAINTEXT_SIZE] = {0};
size_t plainlen = 0;
SM2_KEY sm2_key;
uint8_t plaintext[] = "Hello World!";
uint8_t c[32];
bn_t kA;
ep_t WA, WS, PA;

bn_t kA_in, kS_in, dA_in;
ep_t WA_in, WS_in, PA_in;

static void init_vars(){
    bn_null(kA);
    bn_new(kA);
    bn_null(eA);
    bn_new(eA);
    bn_null(eS);
    bn_new(eS);
    ep_null(WA);
    ep_new(WA);
    ep_null(WS);
    ep_new(WS);
    ep_null(PA);
    ep_new(PA);

    // 预计算参数
    bn_null(kA_in);
    bn_new(kA_in);
    bn_null(kS_in);
    bn_new(kS_in);
    bn_null(dA_in);
    bn_new(dA_in);
    ep_null(WA_in);
    ep_new(WA_in);
    ep_null(WS_in);
    ep_new(WS_in);
    ep_null(PA_in);
    ep_new(PA_in);

    bn_t n;
    bn_null(n);
    bn_new(n);
    ec_curve_get_ord(n);

    bn_rand_mod(kA_in, n);
    bn_rand_mod(kS_in, n);
    bn_rand_mod(dA_in, n);
    ec_mul_gen(WA_in, kA_in);
    ec_mul_gen(WS_in, kS_in);
    ec_mul_gen(PA_in, dA_in);
}

void run_test1(int pid, int start,int end){
    for(int i=start;i<end;i++){
        // sm2_codec_key_generate_A1(kA, WA, NULL, NULL);
        // sm2_codec_key_generate_B1(c, WS, PA, eS, WA, NULL, NULL, NULL, NULL);
        // sm2_codec_key_generate_A2(eA, PA, kA, c, WS);
        sm2_codec_key_generate_A1(kA, WA, kA_in, WA_in);
        // sm2_codec_key_generate_B1(c, WS, PA, eS, WA, kS_in, dA_in, WS_in, PA_in);
        // sm2_codec_key_generate_A2(eA, PA, kA, c, WS);
    }
    exit(pid+100);
}

void run_test2(int pid, int start,int end){
    sm2_codec_key_generate_A1(kA, WA, kA_in, WA_in);
    for(int i=start;i<end;i++){
        // sm2_codec_key_generate_A1(kA, WA, NULL, NULL);
        // sm2_codec_key_generate_B1(c, WS, PA, eS, WA, NULL, NULL, NULL, NULL);
        // sm2_codec_key_generate_A2(eA, PA, kA, c, WS);
        
        sm2_codec_key_generate_B1(c, WS, PA, eS, WA, kS_in, dA_in, WS_in, PA_in);
        // sm2_codec_key_generate_A2(eA, PA, kA, c, WS);
    }
    exit(pid+100);
}

void run_test3(int pid, int start,int end){
    sm2_codec_key_generate_A1(kA, WA, kA_in, WA_in);
    sm2_codec_key_generate_B1(c, WS, PA, eS, WA, kS_in, dA_in, WS_in, PA_in);
    for(int i=start;i<end;i++){
        // sm2_codec_key_generate_A1(kA, WA, NULL, NULL);
        // sm2_codec_key_generate_B1(c, WS, PA, eS, WA, NULL, NULL, NULL, NULL);
        // sm2_codec_key_generate_A2(eA, PA, kA, c, WS);
        
        sm2_codec_key_generate_A2(eA, PA, kA, c, WS);
    }
    exit(pid+100);
}

void free_vars(){
    bn_free(eA);
    bn_free(eS);
    bn_free(kA);
    ep_free(WA);
    ep_free(eS);
    ep_free(kA);
    return ;
}


int main() {
    // printf("Break print");
    // printf("RLC_BN_SIZE:%d",RLC_BN_SIZE);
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
    // run_dec(1,0,3);
    // demo_sm2_do_codecrypt();
    printf("step1:用户生成WA，发送(IDA,WA)给服务器");
    bench_multiprocesses("SM2_co_enc_gkey_step1", 10000, 1, run_test1);
    // bench_multiprocesses("SM2_co_enc_gkey", MAX_SIZE, 2, run_test);
    // bench_multiprocesses("SM2_co_enc_gkey", MAX_SIZE, 4, run_test);
    bench_multiprocesses("SM2_co_enc_gkey_step1", MAX_SIZE, 16, run_test1);
    bench_multiprocesses("SM2_co_enc_gkey_step1", MAX_SIZE, 32, run_test1);
    bench_multiprocesses("SM2_co_enc_gkey_step1", MAX_SIZE, 64, run_test1);
    // bench_multiprocesses("SM2_co_enc_gkey", MAX_SIZE, 80, run_test);

    
    // bench_multiprocesses(MAX_SIZE, 12, run_sign);
    // bench_multiprocesses(MAX_SIZE, 16, run_sign);
#endif

#if 1
    printf("step2:服务器生成c、WS、公钥PA,发送c、WS、PA至用户\n");
    bench_multiprocesses("SM2_co_enc_gkey_step1", 10000, 1, run_test2);
    // bench_multiprocesses("SM2_co_enc_gkey", MAX_SIZE, 2, run_test);
    // bench_multiprocesses("SM2_co_enc_gkey", MAX_SIZE, 4, run_test);
    bench_multiprocesses("SM2_co_enc_gkey_step1", MAX_SIZE, 16, run_test2);
    bench_multiprocesses("SM2_co_enc_gkey_step1", MAX_SIZE, 32, run_test2);
    bench_multiprocesses("SM2_co_enc_gkey_step1", MAX_SIZE, 64, run_test2);

#endif
#if 1

    printf("step3:用户计算eA，得到解密证书DecCertA\n");
    bench_multiprocesses("SM2_co_enc_gkey", 10000, 1, run_test3);
    // bench_multiprocesses("SM2_co_enc_gkey", MAX_SIZE, 2, run_test);
    // bench_multiprocesses("SM2_co_enc_gkey", MAX_SIZE, 4, run_test);
    bench_multiprocesses("SM2_co_enc_gkey", MAX_SIZE, 16, run_test3);
    bench_multiprocesses("SM2_co_enc_gkey", MAX_SIZE, 32, run_test3);
    bench_multiprocesses("SM2_co_enc_gkey", MAX_SIZE, 64, run_test3);

#endif

    free_vars();
    core_clean();

    //free(data);
    //free(id);

    return 0;
}