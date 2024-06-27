#include "relic.h"

int demo_sm9_enc_and_codec() {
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
    ep_t C1;
	ep_null(C1);
	ep_new(C1);
	uint8_t c2[20];
	uint8_t c3[SM3_HMAC_SIZE];
	//Bob
	uint8_t IDB[3] = {0x42, 0x6F, 0x62};
    SM9_CODEC_KEYA keya;
    SM9_CODEC_KEYB keyb;
    fp12_t w1;
    fp12_null(w1);
    fp12_new(w1);

	enc_master_key_init(&msk);
    sm9_codec_user_key_init(&keya, &keyb);

    printf("协同sm9加密密钥生成\n");
    printf("step1:生成主密钥\n");
	if (sm9_enc_master_key_extract_key(&msk, (char *)IDB, sizeof(IDB), &enc_key) < 0) goto err; ++j;
    printf("step2:KGC使用主密钥生成协同密钥\n");
    if (sm9_codec_master_key_extract_key(&msk, (char *)IDB, sizeof(IDB), &keya, &keyb) < 0) goto err; ++j;

	format_bytes(stdout, 0, 0, "plaintext", data, 20);
    
    // 加密
    if (sm9_do_encrypt(&msk, (char *)IDB, sizeof(IDB), data, sizeof(data), C1, c2, c3) != 1) {
		goto err; ++j;
	}
    ep_print(C1);
    format_bytes(stdout, 0, 0, "c2", c2, sizeof(data));
    format_bytes(stdout, 0, 0, "c3", c3, SM3_HMAC_SIZE);

    // 普通解密
    if (sm9_do_decrypt(&enc_key, (char *)IDB, sizeof(IDB), C1, c2, sizeof(data), c3, dec) != 1) {
		error_print();
		return -1;
	}	
    if (memcmp(data, dec, sizeof(data)) != 0) goto err; ++j;
	format_bytes(stdout, 0, 0, "plaintext", dec, declen);
	printf("%s() ok\n", __FUNCTION__);

    // 协同解密
    printf("协同sm9解密\n");
    printf("step1:用户A密文中提取C1，计算W1,发送下一通信者B\n");
    if (sm9_do_codec_A1(&keya, C1, w1) != 1) {
		error_print();
		return -1;
	}
    printf("W1:\n");
    fp12_print(w1);
    printf("step2:用户B接收C1,w1进行解密\n");
    if (sm9_do_codec_B1(&keyb, (char *)IDB, sizeof(IDB), C1, c2, sizeof(data), c3, w1, dec) != 1) {
		error_print();
		return -1;
	}

    if (memcmp(data, dec, sizeof(data)) != 0) goto err; ++j;
	format_bytes(stdout, 0, 0, "plaintext", dec, declen);
	printf("codec success!\n");
    


	ep_free(msk.Ppube);
	bn_free(msk.ke);
	ep_free(enc_key.Ppube);
	ep2_free(enc_key.de);
    fp12_free(w1);
    sm9_codec_user_key_free(&keya, &keyb);
    // enc_master_key_free(&msk);
    //enc_user_key_free(&enc_key);
	return 1;
err:
	ep_free(msk.Ppube);
	bn_free(msk.ke);
	ep_free(enc_key.Ppube);
	ep2_free(enc_key.de);
    fp12_free(w1);
    sm9_codec_user_key_free(&keya, &keyb);
    //enc_master_key_free(&msk);
    //enc_user_key_free(&enc_key);
	printf("%s test %d failed\n", __FUNCTION__, j);
	error_print();
	return -1;
}

int demo_sm9_cosign_and_ver(){
    const char *id = "Alice";
    // data = "Chinese IBS standard"
    uint8_t data[20] = {0x43, 0x68, 0x69, 0x6E, 0x65, 0x73, 0x65, 0x20, 0x49, 0x42, 0x53, 0x20, 0x73, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64};
    int idlen = 5;
    int datalen = 20;
    int j = 1;

    SM9_SIGN_KEY sign_key;
    SM9_COSIGN_KEYA keyA;
    SM9_COSIGN_KEYB keyB;
    SM9_SIGN_MASTER_KEY sign_master;
    SM9_SIGNATURE signature;
    bn_null(signature.h);
    bn_new(signature.h);
    ep_null(signature.S);
    ep_new(signature.S);

    SM9_SIGN_CTX ctx;
    uint8_t sig[104];
    uint8_t *sig_p = sig;
    size_t siglen;
    
    bn_t r1;
    bn_null(r1);
    bn_new(r1);

    fp12_t w1;
    fp12_null(w1);
    fp12_new(w1);

    bn_t s_t, h;
    bn_null(s_t);
    bn_new(s_t);
    bn_null(h);
    bn_new(h);

    sm9_sign_user_key_init(&sign_key);
    sm9_cosign_user_key_init(&keyA, &keyB);
    sm9_sign_master_key_init(&sign_master);
    // 根据ks生成用户的签名密钥
    
    printf("协同sm9签名密钥生成\n");
    // keyA，keyB用来协同签名
    printf("step1:生成主密钥\n");
    sm9_cosign_master_key_extract_key(&sign_master, (char *)id, idlen, &keyA, &keyB);

    // sign_key中的Ppub用来验签
    printf("step2:KGC使用主密钥生成协同密钥\n");
    sm9_sign_master_key_extract_key(&sign_master, (char *)id, idlen, &sign_key);

    // 预计算g
    fp12_t g;
    fp12_null(g);
    fp12_new(g);
    ep_t SM9_P1;
    ep_null(SM9_P1);
	ep_new(SM9_P1);
    g1_get_gen(SM9_P1);
    sm9_pairing(g, sign_master.Ppubs, SM9_P1);
    // 协同签名
    printf("协同sm9签名\n");
    // A1：计算r1,w1，并发送w1给B
    printf("step1:用户A计算w1,发送用户B\n");
    sm9_cosign_A1(&keyA, g, r1, w1);
    printf("w1:\n");
    fp12_print(w1);
    // B1：计算s_t和h并发送给A
    printf("step2:用户B计算计算s',h,发送用户A\n");
    sm9_cosign_B1(&keyB, g, data, datalen, w1, s_t, signature.h);
    printf("s':\n");
    bn_print(s_t);
    // A2：计算S，并输出（h，S）
    printf("step3:用户A计算签名第二部分S，输出(h,S)\n");
    sm9_cosign_A2(&keyA, r1, s_t, signature.h, signature.S);
    siglen = 0;  // 这条命令不能省略，否则会导致错误
    int ret = sm9_signature_to_der(&signature, &sig_p, &siglen);
    format_bytes(stdout, 0, 0, "signature", sig, siglen);

    sm9_verify_init(&ctx);
    sm9_verify_update(&ctx, data, datalen);
    if (sm9_verify_finish(&ctx, sig, siglen, &sign_key, (char *)id, idlen) != 1){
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

int main(int argc, char *argv[]) {
    if (core_init() != RLC_OK) {
        core_clean();
        return 1;
    }

    // 参数设置
    ep_param_set(SM9_P256);
    ep2_curve_set_twist(RLC_EP_MTYPE);

    demo_sm9_cosign_and_ver();
    demo_sm9_enc_and_codec();

    core_clean();

    return 0;
}