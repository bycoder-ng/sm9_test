#include <stdio.h>
#include "relic.h"
#include "debug.h"
#include "gmssl/sm2.h"
// sm2签名和验签正确性测试
static int sm2_sign(void) {
    int code = RLC_ERR;
    bn_t d, r, s;
    ec_t q;
    uint8_t hash[32] = {
            0xbd,  0xff,  0xd7,  0xef,  0x85,  0x4a,  0xcc,  0x2a,  0xf8,  0x1b,  0xe6,  0x51,  0xc4,  0xec,  0xb0,  0x4e,
            0x61,  0x13,  0x64,  0xec,  0x3,  0x34,  0xf8,  0x74,  0x6b,  0x45,  0xf6,  0xdf,  0x2a,  0x8d,  0xa2,  0xb3
    };
    uint8_t m[5] = { 0, 1, 2, 3, 4 };

    bn_null(d);
    bn_null(r);
    bn_null(s);
    ec_null(q);

    bn_new(d);
    bn_new(r);
    bn_new(s);
    ec_new(q);

    // 生成公私钥
    cp_sm2_gen(d, q);
    
    // hash==1：将哈希值作为输入
    if(cp_sm2_sig(r, s, hash, sizeof(hash), 1, d) != RLC_OK){
        printf("签名过程出错！\n");
        core_clean();
        return 1;
    }

    if(cp_sm2_ver(r, s, hash, sizeof(hash), 1, q) == 1){
        printf("verify success!\n");
    }else{
        printf("verify failed！\n");
    }

    // hash==0：将消息作为输入
    if(cp_sm2_sig(r, s, m, sizeof(m), 0, d) != RLC_OK){
        printf("签名过程出错！\n");
        core_clean();
        return 1;
    }
    if(cp_sm2_ver(r, s, m, sizeof(m), 0, q) == 1){
        printf("verify success!\n");
    }else{
        printf("verify failed！\n");
    }

    end:
    bn_free(d);
    bn_free(r);
    bn_free(s);
    ec_free(q);
    return 0;
}

static int demo_sm2_do_encrypt(void)
{
	SM2_KEY sm2_key;
    bn_null(sm2_key.private_key);
    bn_new(sm2_key.private_key);
    ep_null(sm2_key.public_key);
    ep_new(sm2_key.public_key);

	uint8_t plaintext[] = "Hello World!";
	SM2_CIPHERTEXT ciphertext;

	uint8_t plainbuf[SM2_MAX_PLAINTEXT_SIZE] = {0};
	size_t plainlen = 0;
	int r = 0;

	if (sm2_key_generate(&sm2_key) != 1) {
		error_print();
		return -1;
	}
    format_bytes(stderr, 0, 4, "plaintext", plaintext, sizeof(plaintext));
    sm2_do_encrypt(&sm2_key, plaintext, sizeof(plaintext), &ciphertext);
    if (sm2_do_decrypt(&sm2_key, &ciphertext, plainbuf, &plainlen) == 1)
    {
        format_bytes(stderr, 0, 4, "decrypted text", plainbuf, plainlen);
        printf("解密成功！\n");
    }else{
        format_bytes(stderr, 0, 4, "decrypted text", plainbuf, plainlen);
        printf("解密失败！\n");
        error_print();
        return -1;
    }
	// if ( == 1){
    //     printf("加密成功！\n");
    //     if (sm2_do_decrypt(&sm2_key, &ciphertext, plainbuf, &plainlen) == 1)
    //     {
	// 	    format_bytes(stderr, 0, 4, "decrypted text", plainbuf, &plainlen);
    //         printf("解密成功！\n");
    //     }else{
	// 	    format_bytes(stderr, 0, 4, "decrypted text", plainbuf, &plainlen);
    //         printf("解密失败！\n");
    //         error_print();
	// 	    return -1;
    //     }
    // }else{
    //     printf("加密失败！\n");
    //     error_print();
	// 	return -1;
    // }
    
	if (plainlen != sizeof(plaintext)
		|| memcmp(plainbuf, plaintext, sizeof(plaintext)) != 0) {
		error_print();
		return -1;
	}
    printf("明文对比成功！\n");
	printf("%s() ok\n", __FUNCTION__);
    bn_free(sm2_key.private_key);
    ep_free(sm2_key.public_key);
	return 1;
}


static int demo_sm2_encrypt(void)
{
	SM2_KEY sm2_key;
	uint8_t msg[SM2_MAX_PLAINTEXT_SIZE];
	uint8_t cbuf[SM2_MAX_CIPHERTEXT_SIZE+100];
	uint8_t mbuf[SM2_MAX_CIPHERTEXT_SIZE];
	size_t lens[] = {
//		0,
		1,
		16,
		SM2_MAX_PLAINTEXT_SIZE,
	};
	size_t clen, mlen;
	int i;

	if (sm2_key_generate(&sm2_key) != 1) {
		error_print();
		return -1;
	}

	for (i = 0; i < sizeof(msg); i++) {
		msg[i] = (uint8_t)i;
	}

	for (i = 0; i < sizeof(lens)/sizeof(lens[0]); i++) {
		format_print(stderr, 0, 0, "test %d\n", i + 1);
		format_bytes(stderr, 0, 4, "msg", msg, lens[i]);

		if (sm2_encrypt(&sm2_key, msg, lens[i], cbuf, &clen) != 1) {
			error_print();
			return -1;
		}
		// format_bytes(stderr, 0, 4, "ciphertext", cbuf, clen);
		// sm2_ciphertext_print(stderr, 0, 4, "Ciphertext", cbuf, clen);
		// format_print(stderr, 0, 0, "\n");

		if (sm2_decrypt(&sm2_key, cbuf, clen, mbuf, &mlen) != 1) {
			error_print();
			return -1;
		}
		format_bytes(stderr, 0, 4, "decrypted text", mbuf, mlen);

		if (mlen != lens[i]
			|| memcmp(mbuf, msg, lens[i]) != 0) {
			error_print();
			return -1;
		}
	}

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

#if 1
    // 打印参数
    bn_t n;
    bn_null(n);
    bn_new(n);

    ec_curve_get_ord(n);
    
    printf("%s: n\n", __func__);
    bn_print(n);
    
    bn_free(n);
#endif
    sm2_sign();
    demo_sm2_do_encrypt();
    demo_sm2_encrypt();

    core_clean();
    return 0;
}
