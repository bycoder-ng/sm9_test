#include "relic.h"

// 测试sm9的配对运算是否符合标准输入输出
void demo_sm9_pairing(){
    ep_t g1;
    ep2_t Ppub;
    fp12_t r;

    ep_null(g1);
    ep_new(g1);
    ep2_null(Ppub);
    ep2_new(Ppub);

    char g1x[] = "93DE051D62BF718FF5ED0704487D01D6E1E4086909DC3280E8C4E4817C66DDDD";
    char g1y[] = "21FE8DDA4F21E607631065125C395BBC1C1C00CBFA6024350C464CD70A3EA616";
    char g1z[] = "1";

    fp_read_str(g1->x, g1x, strlen(g1x), 16);
    fp_read_str(g1->y, g1y, strlen(g1y), 16);
    fp_read_str(g1->z, g1z, strlen(g1z), 16);

    char x0[] = "29DBA116152D1F786CE843ED24A3B573414D2177386A92DD8F14D65696EA5E32";
    char x1[] = "9F64080B3084F733E48AFF4B41B565011CE0711C5E392CFB0AB1B6791B94C408";
    char y0[] = "41E00A53DDA532DA1A7CE027B7A46F741006E85F5CDFF0730E75C05FB4E3216D";
    char y1[] = "69850938ABEA0112B57329F447E3A0CBAD3E2FDB1A77F335E89E1408D0EF1C25";
    char z0[] = "1";
    char z1[] = "0";

    fp_read_str(Ppub->x[0], x0, strlen(x0), 16);
    fp_read_str(Ppub->x[1], x1, strlen(x1), 16);
    fp_read_str(Ppub->y[0], y0, strlen(y0), 16);
    fp_read_str(Ppub->y[1], y1, strlen(y1), 16);
    fp_read_str(Ppub->z[0], z0, strlen(z0), 16);
    fp_read_str(Ppub->z[1], z1, strlen(z1), 16);

    fp12_null(r);
    fp12_new(r);

    sm9_init();

    sm9_pairing(r, Ppub, g1);
    printf("in: Ppub\n");
    ep2_print(Ppub);
    printf("in: g1\n");
    ep_print(g1);
    printf("out: r\n");
    fp12_print(r);

    sm9_clean();
    g1_free(g1);
    ep2_free(Ppub);
    fp12_free(r);
}

int demo_sm9_sign_and_ver(){
    const char *id = "Alice";
    // data = "Chinese IBS standard"
    uint8_t data[20] = {0x43, 0x68, 0x69, 0x6E, 0x65, 0x73, 0x65, 0x20, 0x49, 0x42, 0x53, 0x20, 0x73, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64};
    int idlen = 5;
    int datalen = 20;
    int j = 1;

    SM9_SIGN_KEY sign_key;
    SM9_SIGN_MASTER_KEY sign_master;

    sm9_sign_user_key_init(&sign_key);
    sm9_sign_master_key_init(&sign_master);

    SM9_SIGN_CTX ctx;
    uint8_t sig[104];
    size_t siglen;

    // 根据ks生成用户的签名密钥
    sm9_sign_master_key_extract_key(&sign_master, (char *)id, idlen, &sign_key);
    sm9_sign_init(&ctx);                  // sm3.update(0x02)
    sm9_sign_update(&ctx,data, datalen);  // sm3.update(M)
    sm9_sign_finish(&ctx, &sign_key, NULL, sig, &siglen);
    format_bytes(stdout, 0, 0, "signature", sig, siglen);

    sm9_verify_init(&ctx);
    sm9_verify_update(&ctx, data, datalen);
    if (sm9_verify_finish(&ctx, sig, siglen, &sign_key,(char *)id, idlen) != 1){
        goto err;
        ++j;
    }else{
        printf("verification successful!\n");
    }

    sm9_sign_master_key_free(&sign_master);
    sm9_sign_user_key_free(&sign_key);

    return 1;
err:
    printf("%s test %d failed\n", __FUNCTION__, j);
    sm9_sign_master_key_free(&sign_master);
    sm9_sign_user_key_free(&sign_key);
    error_print();
    return -1;
}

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
    int ret=demo_sm9_sign_and_ver();
    // test_sm9_decrypt();
    core_clean();
    if(ret==1){
		return 0;
	}else{
		return 1;
	}
    return 0;
}
