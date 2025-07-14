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

uint8_t data[20] = {0x43, 0x68, 0x69, 0x6E, 0x65, 0x73, 0x65, 0x20, 0x49, 0x42, 0x45, 0x20, 0x73, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64};
uint8_t dec[20] = {0};
ep_t C1;
uint8_t c2[20];
uint8_t IDB[3] = {0x42, 0x6F, 0x62};
SM9_CODEC_KEYA keya;
SM9_CODEC_KEYB keyb;
fp12_t w1;
uint8_t c3[SM3_HMAC_SIZE];

int init_vars() {
	SM9_ENC_MASTER_KEY msk;
    enc_master_key_init(&msk);

	SM9_ENC_KEY enc_key;
	ep_null(enc_key.Ppube);
	ep_new(enc_key.Ppube);
	ep2_null(enc_key.de);
	ep2_new(enc_key.de);
	//Chinese IBE standard
	
	ep_null(C1);
	ep_new(C1);
    fp12_null(w1);
    fp12_new(w1);
    sm9_codec_user_key_init(&keya, &keyb);

    sm9_codec_master_key_extract_key(&msk, (char *)IDB, sizeof(IDB), &keya, &keyb);
    // 加密
    sm9_do_encrypt(&msk, (char *)IDB, sizeof(IDB), data, sizeof(data), C1, c2, c3);

	ep_free(msk.Ppube);
	bn_free(msk.ke);
	ep_free(enc_key.Ppube);
	ep2_free(enc_key.de);

	return 1;
err:
	ep_free(msk.Ppube);
	bn_free(msk.ke);
	ep_free(enc_key.Ppube);
	ep2_free(enc_key.de);

	return -1;
}

void run_test(int pid ,int start, int end){     
     for(size_t i=start;i<end;i++){
        sm9_do_codec_A1(&keya, C1, w1);
        sm9_do_codec_B1(&keyb, (char *)IDB, sizeof(IDB), C1, c2, sizeof(data), c3, w1, dec);
     }
     exit(100+pid);
}
void free_vars(){
    ep_free(C1);
    fp12_free(w1);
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
    bench_multiprocesses("SM9_co_dec", 1000, 1, run_test);
    bench_multiprocesses("SM9_co_dec", MAX_SIZE*2, 2, run_test);
    bench_multiprocesses("SM9_co_dec", MAX_SIZE*4, 4, run_test);
    bench_multiprocesses("SM9_co_dec", MAX_SIZE*8, 8, run_test);
    bench_multiprocesses("SM9_co_dec", MAX_SIZE*16,16, run_test);
    // bench_multiprocesses("SM9_co_dec", MAX_SIZE, 64, run_test);

    // bench_multiprocesses(MAX_SIZE, 12, run_sign);
    // bench_multiprocesses(MAX_SIZE, 16, run_sign);
#endif
    free_vars();
    core_clean();

    //free(data);
    //free(id);

    return 0;
}