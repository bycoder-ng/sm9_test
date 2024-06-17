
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
#define MAX_SIZE 1000000

bn_t d, r, s;
ec_t q;
uint8_t hash[32] = {
        0xbd,  0xff,  0xd7,  0xef,  0x85,  0x4a,  0xcc,  0x2a,  0xf8,  0x1b,  0xe6,  0x51,  0xc4,  0xec,  0xb0,  0x4e,
        0x61,  0x13,  0x64,  0xec,  0x3,  0x34,  0xf8,  0x74,  0x6b,  0x45,  0xf6,  0xdf,  0x2a,  0x8d,  0xa2,  0xb3
};
uint8_t m[5] = { 0, 1, 2, 3, 4 };

void init_vars(void) {
   


    bn_null(d);
    bn_null(r);
    bn_null(s);
    ec_null(q);

    bn_new(d);
    bn_new(r);
    bn_new(s);
    ec_new(q);

    // 生成公私钥
    cp_sm2_gen(d, q);
    
    // hash==1：将哈希值作为输入
    if(cp_sm2_sig(r, s, hash, sizeof(hash), 1, d) != RLC_OK){
        printf("签名过程出错！\n");
        core_clean();
        return 1;
    }

    if(cp_sm2_ver(r, s, hash, sizeof(hash), 1, q) == 1){
        printf("verify success!\n");
    }else{
        printf("verify failed！\n");
    }



    return 0;
}

void run_test(int pid, size_t start, size_t end)
{
    for(int i=start;i<end;i++){
        if(cp_sm2_sig(r, s, hash, sizeof(hash), 1, d) != RLC_OK){
            printf("签名过程出错！\n");
            core_clean();
            return 1;
        }
    }
    exit(pid+100);
}

void free_vars(){
    bn_free(d);
    bn_free(r);
    bn_free(s);
    ec_free(q);
    return ;
}

int main() {
      // 为参数分配空间
    if (core_init() != RLC_OK) {
        printf("参数init失败！\n");
        core_clean();
        return 1;
    }

    if(ec_param_set_any() != RLC_OK){
        printf("参数set失败！\n");
        core_clean();
        return 1;
    }
    // 为参数设置具体的值
   

#if 1
    init_vars();
    bench_multiprocesses("SM2_sign", 10000, 1, run_test);
    // bench_multiprocesses("SM2_sign", MAX_SIZE, 2, run_test);
    // bench_multiprocesses("SM2_sign", MAX_SIZE, 4, run_test);
    bench_multiprocesses("SM2_sign", MAX_SIZE, 32, run_test);
    bench_multiprocesses("SM2_sign", MAX_SIZE, 48, run_test);
    bench_multiprocesses("SM2_sign", MAX_SIZE, 64, run_test);
    bench_multiprocesses("SM2_sign", MAX_SIZE, 80, run_test);



    // bench_multiprocesses(MAX_SIZE, 12, run_sign);
    // bench_multiprocesses(MAX_SIZE, 16, run_sign);
#endif
    free_vars();
    core_clean();

    //free(data);
    //free(id);

    return 0;
}

// int main(void) {
//     // 为参数分配空间
//     if (core_init() != RLC_OK) {
//         printf("参数init失败！\n");
//         core_clean();
//         return 1;
//     }

//     // 为参数设置具体的值
//     if(ec_param_set_any() != RLC_OK){
//         printf("参数set失败！\n");
//         core_clean();
//         return 1;
//     }

//     int code = RLC_ERR;
//     bn_t e, d, r, s;
//     ec_t q;
//     uint8_t m[5] = { 0, 1, 2, 3, 4 }, h[RLC_MD_LEN];

//     bn_null(e);
//     bn_null(d);
//     bn_null(r);
//     bn_null(s);
//     ec_null(q);

//     bn_new(e);
//     bn_new(d);
//     bn_new(r);
//     bn_new(s);
//     ec_new(q);

//     // 生成公私钥
//     cp_sm2_gen(d, q);

//     // 性能测试
//     util_banner("sm2 sig performance test:", 1);
//     bn_rand(e, RLC_POS, 256);
//     BENCH_ONE("cp_sm2_sig_with_hash", cp_sm2_sig(r, s, m, sizeof(m), 1, d), 1);
//     BENCH_ONE("cp_sm2_sig", cp_sm2_sig(r, s, m, sizeof(m), 0, d), 1);

//     end:
//     bn_free(d);
//     bn_free(r);
//     bn_free(s);
//     ec_free(q);
//     return 0;
// }
