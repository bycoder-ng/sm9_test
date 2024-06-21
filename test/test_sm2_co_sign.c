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
    
    cp_sm2_cosign_init_sec_key(hdA, WA, hdA_in, WA_in);
    cp_sm2_cosign_init_sec_key(hdS, WS, hdS_in, WS_in);

    bn_free(n);
    bn_free(hdA_in);
    bn_free(hdS_in);
    ep_free(WA_in);
    ep_free(WS_in);
#endif
    

    cp_sm2_cosign_gen_pub_key(PA, hdA, WS);

    // hash==1：将哈希值作为输入
    cp_sm2_cosign_A1(QA, kA, PA);
    cp_sm2_cosign_B1(r, s1, hash, sizeof(hash), 1, hdS, WS, QA);
    cp_sm2_cosign_A2(s, r, hdA, kA, s1);

    if(cp_sm2_ver(r, s, hash, sizeof(hash), 1, PA) == 1){
        printf("verify success!\n");
    }else{
        printf("verify failed！\n");
        goto err;
    }


    // hash==0：将哈希值作为输入
    cp_sm2_cosign_A1(QA, kA, PA);
    cp_sm2_cosign_B1(r, s1, m, sizeof(m), 0, hdS, WS, QA);
    cp_sm2_cosign_A2(s, r, hdA, kA, s1);

    if(cp_sm2_ver(r, s, m, sizeof(m), 1, PA) == 0){
        printf("verify success!\n");
    }else{
        printf("verify failed！\n");
        goto err;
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
    return 1;

err:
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

    int ret=demo_sm2_cosign();
    // demo_sm2_do_codecrypt();
    core_clean();
     if(ret==1){
		return 0;
	}else{
		return 1;
	}
}
