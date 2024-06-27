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

#define MAX_SIZE 30000

SM9_ENC_KEY enc_key;
uint8_t out[1000] = {0};
size_t outlen = 0;
uint8_t IDB[3] = {0x42, 0x6F, 0x62};
uint8_t data[20] = {0x43, 0x68, 0x69, 0x6E, 0x65, 0x73, 0x65, 0x20, 0x49, 0x42, 0x45, 0x20, 0x73, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64};
int init_vars() {
	SM9_ENC_MASTER_KEY msk;

    
    //enc_master_key_init(&msk);
    //enc_user_key_init(&enc_key);
	
	ep_null(enc_key.Ppube);
	ep_new(enc_key.Ppube);
	ep2_null(enc_key.de);
	ep2_new(enc_key.de);

    
	int j = 1;

	//Chinese IBE standard

	uint8_t dec[20] = {0};
	size_t declen = 20;


	

	enc_master_key_init(&msk);

	if (sm9_enc_master_key_extract_key(&msk, (char *)IDB, sizeof(IDB), &enc_key) < 0) error_print(); 
	// format_bytes(stdout, 0, 0, "plaintext", data, 20);
	// if (sm9_encrypt(&enc_key, (char *)IDB, sizeof(IDB), data, sizeof(data), out, &outlen) < 0) error_print();
	// format_bytes(stdout, 0, 0, "ciphertext", out, outlen);
    // if (sm9_decrypt(&enc_key, (char *)IDB, sizeof(IDB), out, outlen, dec, &declen) < 0) goto err; ++j;

	


	return 1;

}

void run_test(int pid, size_t start, size_t end)
{
  

    // printf("pid %d run [%d, %d]\n", pid, start, end);
    for (size_t i = start; i < end; i++)
    {
        if (sm9_encrypt(&enc_key, (char *)IDB, sizeof(IDB), data, sizeof(data), out, &outlen) < 0)  error_print();
    }
    // 打印调试信息
    // printf("process-%d do %d jobs\n", pid, end-start);
    exit(100+pid);
}

void free_vars(){
    ep_free(msk.Ppube);
	bn_free(msk.ke);
	ep_free(enc_key.Ppube);
	ep2_free(enc_key.de);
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
    bench_multiprocesses("SM9_enc", 1000, 1, run_test);
    // bench_multiprocesses("SM9_sign", MAX_SIZE, 2, run_test);
    // bench_multiprocesses("SM9_sign", MAX_SIZE, 4, run_test);
    bench_multiprocesses("SM9_enc", MAX_SIZE, 32, run_test);

    bench_multiprocesses("SM9_enc", MAX_SIZE, 64, run_test);
    bench_multiprocesses("SM9_enc", MAX_SIZE, 80, run_test);

    // bench_multiprocesses(MAX_SIZE, 12, run_sign);
    // bench_multiprocesses(MAX_SIZE, 16, run_sign);
#endif
    free_vars();
    core_clean();

    //free(data);
    //free(id);

    return 0;
}
