#include <stdio.h>
#include "relic.h"

// sm2签名和验签正确性测试
static int demo_sm2_cosign(void) {
    int code = RLC_ERR;
    bn_t r, s;
    uint8_t hash[32] = {
            0xbd,  0xff,  0xd7,  0xef,  0x85,  0x4a,  0xcc,  0x2a,  0xf8,  0x1b,  0xe6,  0x51,  0xc4,  0xec,  0xb0,  0x4e,
            0x61,  0x13,  0x64,  0xec,  0x3,  0x34,  0xf8,  0x74,  0x6b,  0x45,  0xf6,  0xdf,  0x2a,  0x8d,  0xa2,  0xb3
    };
    uint8_t m[5] = { 0, 1, 2, 3, 4 };

    bn_null(r);
    bn_null(s);

    bn_new(r);
    bn_new(s);

    bn_t hdA, hdS;
    ep_t WA, WS, PA;
    ep_t QA;
    bn_t s1, kA;
    bn_null(hdA);
    bn_new(hdA);
    bn_null(hdS);
    bn_new(hdS);
    bn_null(s1);
    bn_new(s1);
    bn_null(kA);
    bn_new(kA);
    ep_null(WA);
    ep_new(WA);
    ep_null(WS);
    ep_new(WS);
    ep_null(PA);
    ep_new(PA);
    ep_null(QA);
    ep_new(QA);

#if 0
    // 生成公私钥
    cp_sm2_cosign_init_sec_key(hdA, WA, NULL, NULL);
    cp_sm2_cosign_init_sec_key(hdS, WS, NULL, NULL);
#endif
#if 1
    // 预计算生成公私钥
    bn_t n;
    bn_t hdA_in, hdS_in;
    ep_t WA_in, WS_in;
    bn_null(n);
    bn_new(n);
    bn_null(hdA_in);
    bn_new(hdA_in);
    bn_null(hdS_in);
    bn_new(hdS_in);
    ep_null(WA_in);
    ep_new(WA_in);
    ep_null(WS_in);
    ep_new(WS_in);
    
    ep_curve_get_ord(n);

    bn_rand_mod(hdA_in, n);
    ep_mul_gen(WA_in, hdA_in);
    bn_rand_mod(hdS_in, n);
    ep_mul_gen(WS_in, hdS_in);
    printf("协同sm2签名密钥生成:\n");
    printf("step1:用户生成WA,发送(IDA,wA)给服务器\n");
    cp_sm2_cosign_init_sec_key(hdA, WA, hdA_in, WA_in);
    printf("WA:\n");
    ep_print(WA);
    printf("step2:服务器计算Ws,PA,发送WS给用户\n");
    cp_sm2_cosign_init_sec_key(hdS, WS, hdS_in, WS_in);
    printf("WS:\n");
    ep_print(WS);
    bn_free(n);
    bn_free(hdA_in);
    bn_free(hdS_in);
    ep_free(WA_in);
    ep_free(WS_in);
#endif
    
    printf("step3:用户计算PA，输出SignCertA\n");
    cp_sm2_cosign_gen_pub_key(PA, hdA, WS);
    printf("PA:\n");
    ep_print(PA);

    // hash==1：将哈希值作为输入
    printf("两方sm2协同签名\n");
    printf("step1:用户计算QA，发送QA给服务器\n");
    cp_sm2_cosign_A1(QA, kA, PA);
    printf("QA:\n");
    ep_print(QA);
    printf("step2:服务器计算r,s1,发送(r,s1)给用户\n");
    cp_sm2_cosign_B1(r, s1, hash, sizeof(hash), 1, hdS, WS, QA);
    printf("s1:\n");
    bn_print(s1);
    printf("step3:用户计算s,输出签名(r,s)\n");
    cp_sm2_cosign_A2(s, r, hdA, kA, s1);
    printf("signature:\n");
    printf("s:");
    bn_print(s);
    printf("r:");
    bn_print(r);
    if(cp_sm2_ver(r, s, hash, sizeof(hash), 1, PA) == 1){
        printf("verify success!\n");
    }else{
        printf("verify failed！\n");
    }


    // hash==0：将哈希值作为输入
    cp_sm2_cosign_A1(QA, kA, PA);
    cp_sm2_cosign_B1(r, s1, m, sizeof(m), 0, hdS, WS, QA);
    cp_sm2_cosign_A2(s, r, hdA, kA, s1);
    
    if(cp_sm2_ver(r, s, m, sizeof(m), 1, PA) == 0){
        printf("verify success!\n");
    }else{
        printf("verify failed！\n");
    }

end:
    bn_free(r);
    bn_free(s);
    bn_free(hdA);
    bn_free(hdS);
    bn_free(s1);
    bn_free(kA);
    ep_free(WA);
    ep_free(WS);
    ep_free(PA);
    ep_free(QA);
    return 0;
}

bn_t kA_in, kS_in, dA_in;
ep_t WA_in, WS_in, PA_in;

static int demo_sm2_do_codecrypt(void)
{
	SM2_KEY sm2_key;
	uint8_t plaintext[] = "Hello World!";
	SM2_CIPHERTEXT ciphertext;

	uint8_t plainbuf[SM2_MAX_PLAINTEXT_SIZE] = {0};
	size_t plainlen = 0;
	int r = 0;
    
    // 生成公钥证书
    uint8_t c[32];
    bn_t kA, eA, eS;
    ep_t WA, WS, PA;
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
    
    // 预计算参数
    bn_null(kA_in);
    bn_new(kA_in);
    bn_null(kS_in);
    bn_new(kS_in);
    bn_null(dA_in);
    bn_new(dA_in);
    ep_null(WA_in);
    ep_new(WA_in);
    ep_null(WS_in);
    ep_new(WS_in);
    ep_null(PA_in);
    ep_new(PA_in);

    bn_t n;
    bn_null(n);
    bn_new(n);
    ec_curve_get_ord(n);

    bn_rand_mod(kA_in, n);
    bn_rand_mod(kS_in, n);
    bn_rand_mod(dA_in, n);
    ec_mul_gen(WA_in, kA_in);
    ec_mul_gen(WS_in, kS_in);
    ec_mul_gen(PA_in, dA_in);

    // printf("%s: ka\n", __func__);
    // bn_print(kA_in);
    // printf("%s: wa\n", __func__);
    // ep_print(WA_in);
    printf("协同sm2解密密钥生成:\n");
    printf("step1:用户生成WA，发送(IDA,WA)给服务器");
    sm2_codec_key_generate_A1(kA, WA, kA_in, WA_in);
    printf("WA\n");
    ep_print(WA);
    printf("step2:服务器生成c、WS、公钥PA,发送c、WS、PA至用户\n");
    sm2_codec_key_generate_B1(c, WS, PA, eS, WA, kS_in, dA_in, WS_in, PA_in);
    printf("PA:\n");
    ep_print(PA);
    printf("step3:用户计算eA，得到解密证书DecCertA\n");
    sm2_codec_key_generate_A2(eA, PA, kA, c, WS);
    printf("eA:");
    bn_print(eA);
    format_bytes(stdout, 0, 0, "plaintext", plaintext, 13);
    // sm2_codec_key_generate_A1(kA, WA, NULL, NULL);
    // sm2_codec_key_generate_B1(c, WS, PA, eS, WA, NULL, NULL, NULL, NULL);
    // sm2_codec_key_generate_A2(eA, PA, kA, c, WS);

    sm2_key_init(&sm2_key);
    ep_copy(sm2_key.public_key, PA);
	// if (sm2_key_generate(&sm2_key) != 1) {
	// 	error_print();
	// 	return -1;
	// }

	if (sm2_do_encrypt(&sm2_key, plaintext, sizeof(plaintext), &ciphertext) == 1){
        printf("加密成功！\n");

        ep_t C1, CS1;
        ep_null(C1);
        ep_new(C1);
        ep_null(CS1);
        ep_new(CS1);
        printf("协同sm2解密\n");
        printf("step1:用户发送(C1,IDA)给服务器\n");
        sm2_do_codecrypt_A1(C1, &ciphertext);
        printf("C1:\n");
        ep_print(C1);
        printf("step2:服务器计算CS1,发送CS1至用户\n");
        sm2_do_codecrypt_B1(CS1, eS, C1);
        printf("CS1\n");
        ep_print(CS1);
        printf("step3:用户进行解密，对比hash\n");
        sm2_do_codecrypt_A2(plainbuf, &plainlen, eA, CS1, C1, &ciphertext);
        format_bytes(stdout, 0, 0, "ciphertext",ciphertext.ciphertext,ciphertext.ciphertext_size);
        
        // if (sm2_do_decrypt(&sm2_key, &ciphertext, plainbuf, &plainlen) == 1)
        // {
        //     printf("解密成功！\n");
        // }else{
        //     printf("解密失败！\n");
        //     error_print();
		//     return -1;
        // }
    }else{
        printf("加密失败！\n");
        error_print();
		return -1;
    }
    
	if (plainlen != sizeof(plaintext)
		|| memcmp(plainbuf, plaintext, sizeof(plaintext)) != 0) {
        printf("解密失败！\n");  
		error_print();
		return -1;
	}

    
    printf("明文对比成功！\n");
    format_bytes(stdout, 0, 0, "decryption", plainbuf, plainlen);
	printf("%s() ok\n", __FUNCTION__);
	return 1;
}

int main() {
    // 为参数分配空间
    if (core_init() != RLC_OK) {
        printf("参数init失败！\n");
        core_clean();
        return 1;
    }

    // 为参数设置具体的值
    ep_param_set(SM2_P256);
    printf("sm2_co_sign:\n");
    demo_sm2_cosign();
    printf("sm2_co_enc:\n");
    demo_sm2_do_codecrypt();
    core_clean();
    return 0;
}
