#include "relic.h"



int test_sm9_decrypt() {
	SM9_ENC_MASTER_KEY msk;
	SM9_ENC_KEY enc_key;
    
    //enc_master_key_init(&msk);
    //enc_user_key_init(&enc_key);
	
	ep_null(enc_key.Ppube);
	ep_new(enc_key.Ppube);
	ep2_null(enc_key.de);
	ep2_new(enc_key.de);

    uint8_t out[1000] = {0};
	size_t outlen = 0;
	int j = 1;

	//Chinese IBE standard
	uint8_t data[20] = {0x43, 0x68, 0x69, 0x6E, 0x65, 0x73, 0x65, 0x20, 0x49, 0x42, 0x45, 0x20, 0x73, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64};
	uint8_t dec[20] = {0};
	size_t declen = 20;

	//Bob
	uint8_t IDB[3] = {0x42, 0x6F, 0x62};

	enc_master_key_init(&msk);

	if (sm9_enc_master_key_extract_key(&msk, (char *)IDB, sizeof(IDB), &enc_key) < 0) goto err; ++j;
	format_bytes(stdout, 0, 0, "plaintext", data, 20);
	if (sm9_encrypt(&enc_key, (char *)IDB, sizeof(IDB), data, sizeof(data), out, &outlen) < 0) goto err; ++j;
	format_bytes(stdout, 0, 0, "ciphertext", out, outlen);
    if (sm9_decrypt(&enc_key, (char *)IDB, sizeof(IDB), out, outlen, dec, &declen) < 0) goto err; ++j;
	if (memcmp(data, dec, sizeof(data)) != 0) goto err; ++j;
	format_bytes(stdout, 0, 0, "plaintext", dec, declen);
	printf("%s() ok\n", __FUNCTION__);
	
	ep_free(msk.Ppube);
	bn_free(msk.ke);
	ep_free(enc_key.Ppube);
	ep2_free(enc_key.de);
    //enc_master_key_free(&msk);
    //enc_user_key_free(&enc_key);

	return 1;
err:
	ep_free(msk.Ppube);
	bn_free(msk.ke);
	ep_free(enc_key.Ppube);
	ep2_free(enc_key.de);

    //enc_master_key_free(&msk);
    //enc_user_key_free(&enc_key);
	printf("%s test %d failed\n", __FUNCTION__, j);
	error_print();
	return -1;
}

int main(int argc, char *argv[]) {
    if (core_init() != RLC_OK) {
        core_clean();
        return 1;
    }

    // 参数设置
    ep_param_set(SM9_P256);
    ep2_curve_set_twist(RLC_EP_MTYPE);

    // demo_sm9_pairing();
    // demo_sm9_sign_and_ver();
    int ret=test_sm9_decrypt();
    core_clean();
    if(ret==1){
		return 0;
	}else{
		return 1;
	}
}
