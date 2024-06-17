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
#define MAX_SIZE 300000

SM2_KEY sm2_key;
uint8_t plaintext[] = "Hello World!";
SM2_CIPHERTEXT ciphertext;

uint8_t plainbuf[SM2_MAX_PLAINTEXT_SIZE] = {0};
size_t plainlen = 0;


void init_vars()
{
	
	if (sm2_key_generate(&sm2_key) != 1) {
		error_print();
		return -1;
	}

    if (sm2_do_encrypt(&sm2_key, plaintext, sizeof(plaintext), &ciphertext) != 1){
        printf("加密失败！\n");
        error_print();
    }      
	// if (sm2_do_encrypt(&sm2_key, plaintext, sizeof(plaintext), &ciphertext) == 1){
    //     printf("加密成功！\n");
    //     if (sm2_do_decrypt(&sm2_key, &ciphertext, plainbuf, &plainlen) == 1)
    //     {
    //         printf("解密成功！\n");
    //     }else{
    //         printf("解密失败！\n");
    //         error_print();
	// 	    return -1;
    //     }
    // }else{
    //     printf("加密失败！\n");
    //     error_print();
	// 	return -1;
    // }
    
	// if (plainlen != sizeof(plaintext)
	// 	|| memcmp(plainbuf, plaintext, sizeof(plaintext)) != 0) {
	// 	error_print();
	// 	return -1;
	// }
    // printf("明文对比成功！\n");
	// printf("%s() ok\n", __FUNCTION__);
	// return 1;
    return;
}

void run_test(int pid, size_t start, size_t end)
{
    for(int i=start;i<end;i++){
        if (sm2_do_decrypt(&sm2_key, &ciphertext, plainbuf, &plainlen) != 1)
        { 
            printf("解密失败！\n");
            error_print();
        }
    }
    exit(pid+100);
}

void free_vars(){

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
    // O3优化时可以同时测试
    // bench_multiprocesses("SM2_dec", 10000, 1, run_test);

    // bench_multiprocesses("SM2_dec", MAX_SIZE, 2, run_test);
    // bench_multiprocesses("SM2_dec", MAX_SIZE, 4, run_test);
    // bench_multiprocesses("SM2_dec", MAX_SIZE, 32, run_test);

    bench_multiprocesses("SM2_dec", MAX_SIZE, 64, run_test);
    // bench_multiprocesses("SM2_dec", MAX_SIZE, 80, run_test);

    // bench_multiprocesses(MAX_SIZE, 12, run_sign);
    // bench_multiprocesses(MAX_SIZE, 16, run_sign);
#endif
    free_vars();
    core_clean();

    //free(data);
    //free(id);

    return 0;
}