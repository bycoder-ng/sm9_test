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


//参数定义为全局变量
// ep_t C1, CS1;
bn_t eA, eS,kA;
SM2_CIPHERTEXT ciphertext;
uint8_t plainbuf[SM2_MAX_PLAINTEXT_SIZE] = {0};
size_t plainlen = 0;
SM2_KEY sm2_key;
uint8_t plaintext[] = "Hello World!";
uint8_t c[32];
ep_t WA, WS, PA;

static void init_vars(){
    // 参数定义为局部变量
    // ep_t C1, CS1;
    // bn_t eA, eS;
    // SM2_CIPHERTEXT ciphertext;
    // uint8_t plainbuf[SM2_MAX_PLAINTEXT_SIZE] = {0};
    // size_t plainlen = 0;
    // SM2_KEY sm2_key;
    // uint8_t plaintext[] = "Hello World!";
    // uint8_t c[32];
    // bn_t kA;
    // ep_t WA, WS, PA;
    int r = 0;
    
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
    sm2_codec_key_generate_A1(kA, WA, NULL, NULL);
    sm2_codec_key_generate_B1(c, WS, PA, eS, WA, NULL, NULL, NULL, NULL);
    sm2_codec_key_generate_A2(eA, PA, kA, c, WS);

    sm2_key_init(&sm2_key);
    ep_copy(sm2_key.public_key, PA);
    // if (sm2_do_encrypt(&sm2_key, plaintext, sizeof(plaintext), &ciphertext) == 1){
    //     printf("加密成功！\n");
    //     for(int i=0;i<3;i++){
    //         // sm2_do_encrypt(&sm2_key, plaintext, sizeof(plaintext), &ciphertext);
    //         sm2_do_codecrypt_A1(C1, &ciphertext);
    //         sm2_do_codecrypt_B1(CS1, eS, C1);
    //         sm2_do_codecrypt_A2(plainbuf, &plainlen, eA, CS1, C1, &ciphertext);
    //         if (plainlen != sizeof(plaintext)
    //             || memcmp(plainbuf, plaintext, sizeof(plaintext)) != 0) {
    //             printf("解密失败！\n");  
    //             error_print();
    //             return -1;
    //         }
    //         printf("明文对比成功！\n");
    //         printf("%s() ok\n", __FUNCTION__);
    //         // printf("%s\n",plainbuf);
    //     }
    // } 
    sm2_do_encrypt(&sm2_key,plaintext,sizeof(plaintext),&ciphertext);
}

void run_test_step1(int pid, int start,int end){
    ep_t C1, CS1;
    ep_null(C1);
    ep_new(C1);
    ep_null(CS1);
    ep_new(CS1);
    for(int i=start;i<end;i++){        
        sm2_do_codecrypt_A1(C1, &ciphertext);
        // sm2_do_codecrypt_B1(CS1, eS, C1);
        // sm2_do_codecrypt_A2(plainbuf, &plainlen, eA, CS1, C1, &ciphertext);
    }
    exit(pid+100);
}

void run_test_step2(int pid, int start,int end){
    ep_t C1, CS1;
    ep_null(C1);
    ep_new(C1);
    ep_null(CS1);
    ep_new(CS1);
    sm2_do_codecrypt_A1(C1, &ciphertext);
    for(int i=start;i<end;i++){       
        sm2_do_codecrypt_B1(CS1, eS, C1);
        // sm2_do_codecrypt_A2(plainbuf, &plainlen, eA, CS1, C1, &ciphertext);
    }
    exit(pid+100);
}

void run_test_step3(int pid, int start,int end){
    ep_t C1, CS1;
    ep_null(C1);
    ep_new(C1);
    ep_null(CS1);
    sm2_do_codecrypt_A1(C1, &ciphertext);
    sm2_do_codecrypt_B1(CS1, eS, C1);
    for(int i=start;i<end;i++){            
        sm2_do_codecrypt_A2(plainbuf, &plainlen, eA, CS1, C1, &ciphertext);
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
    printf("用户发送c1,IDA至服务器:\n");
    bench_multiprocesses("SM2_co_dec_step1:", 10000, 1, run_test_step1);
    bench_multiprocesses("SM2_co_dec_step1:", MAX_SIZE*2, 2, run_test_step1);
    bench_multiprocesses("SM2_co_dec_step1:", MAX_SIZE*4, 4, run_test_step1);
    bench_multiprocesses("SM2_co_dec_step1:", MAX_SIZE*8, 8, run_test_step1);
    bench_multiprocesses("SM2_co_dec_step1:", MAX_SIZE*16, 16, run_test_step1);


#endif
#if 1
    printf("服务器依据IDA,c1计算c1S,发送c1s至用户:\n");
    bench_multiprocesses("SM2_co_dec_step2:", 10000, 1, run_test_step2);
    bench_multiprocesses("SM2_co_dec_step2:", MAX_SIZE*2, 2, run_test_step2);
    bench_multiprocesses("SM2_co_dec_step2:", MAX_SIZE*4, 4, run_test_step2);
    bench_multiprocesses("SM2_co_dec_step2:", MAX_SIZE*8, 8, run_test_step2);
    bench_multiprocesses("SM2_co_dec_step2:", MAX_SIZE*16, 16, run_test_step2);
#endif
#if 1
    printf("用户进行解密验证hash:\n");
    bench_multiprocesses("SM2_co_dec_step3:", 10000, 1, run_test_step3);
    bench_multiprocesses("SM2_co_dec_step3:", MAX_SIZE*2, 2, run_test_step3);
    bench_multiprocesses("SM2_co_dec_step3:", MAX_SIZE*4, 4, run_test_step3);
    bench_multiprocesses("SM2_co_dec_step3:", MAX_SIZE*8, 8, run_test_step3);
    bench_multiprocesses("SM2_co_dec_step3:", MAX_SIZE*16, 16, run_test_step3);
#endif
    free_vars();
    core_clean();

    //free(data);
    //free(id);

    return 0;
}