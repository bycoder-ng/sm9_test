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

#define MAX_SIZE 3000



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

}

void run_test(int pid, int start,int end){
   
    for(int i=start;i<end;i++){
        sm2_codec_key_generate_A1(kA, WA);
        sm2_codec_key_generate_B1(c, WS, PA, eS, WA);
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
    
    // bench_multiprocesses("SM2_co_enc_gkey", MAX_SIZE, 1, run_test);
    // bench_multiprocesses("SM2_co_enc_gkey", MAX_SIZE, 2, run_test);
    // bench_multiprocesses("SM2_co_enc_gkey", MAX_SIZE, 4, run_test);
    bench_multiprocesses("SM2_co_enc_gkey", MAX_SIZE, 64, run_test);
    
    // bench_multiprocesses(MAX_SIZE, 12, run_sign);
    // bench_multiprocesses(MAX_SIZE, 16, run_sign);
#endif
    free_vars();
    core_clean();

    //free(data);
    //free(id);

    return 0;
}