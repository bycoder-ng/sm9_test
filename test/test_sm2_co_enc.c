#include <stdio.h>
#include "relic.h"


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

    printf("%s: ka\n", __func__);
    bn_print(kA_in);
    printf("%s: wa\n", __func__);
    ep_print(WA_in);
    sm2_codec_key_generate_A1(kA, WA, kA_in, WA_in);
    sm2_codec_key_generate_B1(c, WS, PA, eS, WA, kS_in, dA_in, WS_in, PA_in);
    sm2_codec_key_generate_A2(eA, PA, kA, c, WS);
    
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
        sm2_do_codecrypt_A1(C1, &ciphertext);
        sm2_do_codecrypt_B1(CS1, eS, C1);
        sm2_do_codecrypt_A2(plainbuf, &plainlen, eA, CS1, C1, &ciphertext);

        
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
		goto err;
    }
    
	if (plainlen != sizeof(plaintext)
		|| memcmp(plainbuf, plaintext, sizeof(plaintext)) != 0) {
        printf("解密失败！\n");  
		error_print();
		goto err;
	}

    end:
    printf("明文对比成功！\n");
	printf("%s() ok\n", __FUNCTION__);
    bn_free(kA);
    bn_free(eA);
    bn_free(eS);
    bn_free(kA_in);
    bn_free(kS_in);
    bn_free(dA_in);
    bn_free(n);
    ep_free(WA);
    ep_free(WS);
    ep_free(PA);
    ep_free(WA_in);
    ep_free(WS_in);
    ep_free(PA_in);
    return 1;
	err:
    bn_free(kA);
    bn_free(eA);
    bn_free(eS);
    bn_free(kA_in);
    bn_free(kS_in);
    bn_free(dA_in);
    bn_free(n);
    ep_free(WA);
    ep_free(WS);
    ep_free(PA);
    ep_free(WA_in);
    ep_free(WS_in);
    ep_free(PA_in);
    return -1;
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

    // demo_sm2_cosign();
    int ret=demo_sm2_do_codecrypt();
    core_clean();
    if(ret==1){
		return 0;
	}else{
		return 1;
	}
    
}
