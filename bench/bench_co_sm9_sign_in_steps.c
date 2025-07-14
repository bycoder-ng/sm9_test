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

#define MAX_SIZE 1000

const char *id = "Alice";
SM9_SIGN_KEY sign_key;
SM9_COSIGN_KEYA keyA;
SM9_COSIGN_KEYB keyB;
SM9_SIGNATURE signature;
SM9_SIGN_MASTER_KEY sign_master;
uint8_t sig[104];
size_t siglen;
fp12_t g;
bn_t r1;
fp12_t w1;
bn_t s_t, h;
ep_t SM9_P1;
int idlen=5;

int init_vars(){
    
    bn_null(signature.h);
    bn_new(signature.h);
    ep_null(signature.S);
    ep_new(signature.S);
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
    sm9_sign_user_key_init(&sign_key);
    sm9_cosign_user_key_init(&keyA, &keyB);
    sm9_sign_master_key_init(&sign_master);
    // 根据ks生成用户的签名密钥
    // keyA，keyB用来协同签名
    sm9_cosign_master_key_extract_key(&sign_master, (char *)id, idlen, &keyA, &keyB);
    // sign_key中的Ppub用来验签
    sm9_sign_master_key_extract_key(&sign_master, (char *)id, idlen, &sign_key);
   
    ep_null(SM9_P1);
	ep_new(SM9_P1);
    g1_get_gen(SM9_P1);
    sm9_pairing(g, sign_master.Ppubs, SM9_P1);
}

void run_sign_step1(int pid, size_t start, size_t end){
     uint8_t data[20] = {0x43, 0x68, 0x69, 0x6E, 0x65, 0x73, 0x65, 0x20, 0x49, 0x42, 0x53, 0x20, 0x73, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64};
     int datalen=20;
     for(size_t i=start;i<end;i++){
        sm9_cosign_A1(&keyA, g, r1, w1);
        // B1：计算s_t和h并发送给A
        // sm9_cosign_B1(&keyB, g, data, datalen, w1, s_t, signature[i].h);
        // // A2：计算S，并输出（h，S）
        // sm9_cosign_A2(&keyA, r1, s_t, signature[i].h, signature[i].S);
     }
     exit(100+pid);
}

void run_sign_step2(int pid, size_t start, size_t end){
     uint8_t data[20] = {0x43, 0x68, 0x69, 0x6E, 0x65, 0x73, 0x65, 0x20, 0x49, 0x42, 0x53, 0x20, 0x73, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64};
     int datalen=20;
     sm9_cosign_A1(&keyA, g, r1, w1);
     for(size_t i=start;i<end;i++){
        // B1：计算s_t和h并发送给A
        sm9_cosign_B1(&keyB, g, data, datalen, w1, s_t, signature.h);
        // A2：计算S，并输出（h，S）
        // sm9_cosign_A2(&keyA, r1, s_t, signature[i].h, signature[i].S);
     }
     exit(100+pid);
}

void run_sign_step3(int pid, size_t start, size_t end){
     uint8_t data[20] = {0x43, 0x68, 0x69, 0x6E, 0x65, 0x73, 0x65, 0x20, 0x49, 0x42, 0x53, 0x20, 0x73, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64};
     int datalen=20;
     sm9_cosign_A1(&keyA, g, r1, w1);
    // B1：计算s_t和h并发送给A
     sm9_cosign_B1(&keyB, g, data, datalen, w1, s_t, signature.h);
     for(size_t i=start;i<end;i++){
        // A2：计算S，并输出（h，S）
        sm9_cosign_A2(&keyA, r1, s_t, signature.h, signature.S);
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
    printf("step1:用户A计算w1,发送用户B\n");
    bench_multiprocesses("SM9_co_sign_A1", MAX_SIZE, 1, run_sign_step1);
    bench_multiprocesses("SM9_co_sign_A1", MAX_SIZE*2, 2, run_sign_step1);
    bench_multiprocesses("SM9_co_sign_A1", MAX_SIZE*4, 4, run_sign_step1);
    bench_multiprocesses("SM9_co_sign_A1", MAX_SIZE*8, 8, run_sign_step1);
    bench_multiprocesses("SM9_co_sign_A1", MAX_SIZE*16, 16, run_sign_step1);

    // bench_multiprocesses(MAX_SIZE, 12, run_sign);
    // bench_multiprocesses(MAX_SIZE, 16, run_sign);
#endif
#if 1
    printf("step2:用户B计算计算s',h,发送用户A\n");
    bench_multiprocesses("SM9_co_sign_B1", MAX_SIZE, 1, run_sign_step2);
    bench_multiprocesses("SM9_co_sign_B1", MAX_SIZE*2, 2, run_sign_step2);
    bench_multiprocesses("SM9_co_sign_B1", MAX_SIZE*4, 4, run_sign_step2);
    bench_multiprocesses("SM9_co_sign_B1", MAX_SIZE*8, 8, run_sign_step2);
    bench_multiprocesses("SM9_co_sign_B1", MAX_SIZE*16, 16, run_sign_step2);

    // bench_multiprocesses(MAX_SIZE, 12, run_sign);
    // bench_multiprocesses(MAX_SIZE, 16, run_sign);
#endif
#if 1
    printf("step3:用户A计算签名第二部分S，输出(h,S)\n");
    bench_multiprocesses("SM9_co_sign_A2", MAX_SIZE, 1, run_sign_step3);
   bench_multiprocesses("SM9_co_sign_A2", MAX_SIZE*2, 2, run_sign_step3);
    bench_multiprocesses("SM9_co_sign_A2", MAX_SIZE*4, 4, run_sign_step3);
    bench_multiprocesses("SM9_co_sign_A2", MAX_SIZE*8, 8, run_sign_step3);
    bench_multiprocesses("SM9_co_sign_A2", MAX_SIZE*16, 16, run_sign_step3);

    // bench_multiprocesses(MAX_SIZE, 12, run_sign);
    // bench_multiprocesses(MAX_SIZE, 16, run_sign);
#endif

    core_clean();

    //free(data);
    //free(id);

    return 0;
}