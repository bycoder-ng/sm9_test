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

const char *id = "Alice";
SM9_SIGN_KEY sign_key;
SM9_COSIGN_KEYA keyA;
SM9_COSIGN_KEYB keyB;
SM9_SIGNATURE signature[MAX_SIZE];
SM9_SIGN_MASTER_KEY sign_master;
uint8_t sig[104];
size_t siglen;
fp12_t g;
bn_t r1;
fp12_t w1;
bn_t s_t, h;
int idlen=5;
ep_t SM9_P1;
int init_vars(){
    for(size_t i=0;i<MAX_SIZE;i++){
        bn_null(signature[i].h);
        bn_new(signature[i].h);
        ep_null(signature[i].S);
        ep_new(signature[i].S);
    }   
    
    bn_null(r1);
    bn_new(r1);
    fp12_null(w1);
    fp12_new(w1);
    bn_null(s_t);
    bn_new(s_t);
    bn_null(h);
    bn_new(h);
    fp12_null(g);
    fp12_new(g);
    
    ep_null(SM9_P1);
	ep_new(SM9_P1);
    g1_get_gen(SM9_P1);
    sm9_sign_user_key_init(&sign_key);
    sm9_cosign_user_key_init(&keyA, &keyB);
    sm9_sign_master_key_init(&sign_master);
}

void run_test(int pid, size_t start, size_t end){

     for(size_t i=start;i<end;i++){
            
            // 根据ks生成用户的签名密钥
            // keyA，keyB用来协同签名
            sm9_cosign_master_key_extract_key(&sign_master, (char *)id, idlen, &keyA, &keyB);
            // sign_key中的Ppub用来验签
            // sm9_sign_master_key_extract_key(&sign_master, (char *)id, idlen, &sign_key);
    
            // sm9_pairing(g, sign_master.Ppubs, SM9_P1);
     }
     exit(100+pid);
}

void free_vars(){

    bn_free(r1);
    bn_free(s_t);
    bn_free(h);
    ep_free(SM9_P1);
    ep_free(g);
    fp12_free(w1);
    sm9_sign_master_key_free(&sign_master);
    sm9_sign_user_key_free(&sign_key);
    return ;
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
    printf("KGC使用主密钥生成协同签名密钥\n");
    bench_multiprocesses("SM9_co_sign_gkey", 3000, 1, run_test);
    bench_multiprocesses("SM9_co_sign_gkey", MAX_SIZE*2, 2, run_test);
    bench_multiprocesses("SM9_co_sign_gkey", MAX_SIZE*4, 4, run_test);
    bench_multiprocesses("SM9_co_sign_gkey", MAX_SIZE*8, 8, run_test);
    bench_multiprocesses("SM9_co_sign_gkey", MAX_SIZE*16, 16, run_test);

    // bench_multiprocesses(MAX_SIZE, 12, run_sign);
    // bench_multiprocesses(MAX_SIZE, 16, run_sign);
#endif
    free_vars();
    core_clean();

    //free(data);
    //free(id);

    return 0;
}