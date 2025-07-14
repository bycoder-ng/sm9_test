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


uint8_t IDB[3] = {0x42, 0x6F, 0x62};
SM9_CODEC_KEYA keya;
SM9_CODEC_KEYB keyb;
uint8_t c3[SM3_HMAC_SIZE];
SM9_ENC_MASTER_KEY msk;
SM9_ENC_KEY enc_key;

int init_vars() {
    
    //enc_master_key_init(&msk);
    //enc_user_key_init(&enc_key);
	
	ep_null(enc_key.Ppube);
	ep_new(enc_key.Ppube);
	ep2_null(enc_key.de);
	ep2_new(enc_key.de);
    enc_master_key_init(&msk);
    sm9_codec_user_key_init(&keya, &keyb);

	if (sm9_enc_master_key_extract_key(&msk, (char *)IDB, sizeof(IDB), &enc_key) < 0) error_print();
    return 1;


}

void run_test(int pid ,int start, int end){     
     for(size_t i=start;i<end;i++){
        
        if (sm9_codec_master_key_extract_key(&msk, (char *)IDB, sizeof(IDB), &keya, &keyb) < 0) error_print();
    }
     exit(100+pid);
}

void free_vars(){
    ep_free(msk.Ppube);
	bn_free(msk.ke);
	ep_free(enc_key.Ppube);
	ep2_free(enc_key.de);
    sm9_codec_user_key_free(&keya, &keyb);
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
    printf("KGC使用主密钥生成协同加密密钥\n");
    bench_multiprocesses("SM9_co_sm9_gkey_e", 3000, 1, run_test);
    bench_multiprocesses("SM9_co_sm9_gkey_e", MAX_SIZE*2, 2, run_test);
    bench_multiprocesses("SM9_co_sm9_gkey_e,", MAX_SIZE*4, 4, run_test);
    bench_multiprocesses("SM9_co_sm9_gkey_e", MAX_SIZE*8, 8, run_test);
    bench_multiprocesses("SM9_co_sm9_gkey_e", MAX_SIZE*16, 16, run_test);

    // bench_multiprocesses(MAX_SIZE, 12, run_sign);
    // bench_multiprocesses(MAX_SIZE, 16, run_sign);
#endif
    free_vars();
    core_clean();

    //free(data);
    //free(id);

    return 0;
}