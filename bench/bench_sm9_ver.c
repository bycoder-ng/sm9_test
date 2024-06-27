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

#define MAX_SIZE 10000

SM9_SIGN_CTX ctx_sign, ctx_var;
SM9_SIGN_KEY sign_key;
SM9_SIGNATURE signature[MAX_SIZE];
uint8_t sig[104];
size_t siglen;

const char *id = "Alice";
int idlen = 5;
uint8_t data[20] = {0x43, 0x68, 0x69, 0x6E, 0x65, 0x73, 0x65, 0x20, 0x49, 0x42, 0x53, 0x20, 0x73, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64};
int datalen = 20;

int init_sign_vars(){    
    fp12_t g;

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
    sm9_sign_master_key_extract_key(&sign_master, (char *)id, idlen, &sign_key);

    // 初始化P1
    ep_t SM9_P1;
    ep_null(SM9_P1);
    ep_new(SM9_P1);
    g1_get_gen(SM9_P1);

    // 预计算 g
    sm9_pairing(g, sign_key.Ppubs, SM9_P1);

    for (size_t i = 0; i < MAX_SIZE; i++)
    {
        sm9_sign_init(&ctx_sign);                  // sm3.update(0x02)
        sm9_sign_update(&ctx_sign, data, datalen);  // sm3.update(M)
        sm9_do_sign(g, &sign_key, &ctx_sign.sm3_ctx, &signature[i]);
    }
    
}

void free_vars(){
    bn_free(g);
    return ;
}
void run_verify(int pid, size_t start, size_t end)
{
    // printf("pid %d run [%d, %d]\n", pid, start, end);
    for (size_t i = start; i < end; i++)
    {
        sm9_verify_init(&ctx_var);
        sm9_verify_update(&ctx_var, data, datalen);
        sm9_do_verify(&sign_key,id,idlen,&ctx_var.sm3_ctx,&signature[i]);
    }
    // 打印调试信息
    // printf("process-%d do %d jobs\n", pid, end-start);
    exit(pid+100);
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
    init_sign_vars();
    
    bench_multiprocesses("SM9_verify", 1000, 1, run_verify);
    // bench_multiprocesses("SM9_verify", MAX_SIZE, 2, run_verify);
    // bench_multiprocesses("SM9_verify", MAX_SIZE, 4, run_verify);
    bench_multiprocesses("SM9_verify", MAX_SIZE, 32, run_verify);

    bench_multiprocesses("SM9_verify", MAX_SIZE, 64, run_verify);
    bench_multiprocesses("SM9_verify", MAX_SIZE, 80, run_verify);

    
    // bench_multiprocesses(MAX_SIZE, 12, run_sign);
    // bench_multiprocesses(MAX_SIZE, 16, run_sign);
#endif
    free_vars();
    core_clean();

    //free(data);
    //free(id);

    return 0;
}