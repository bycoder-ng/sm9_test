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
        goto err;
    }

    if(cp_sm2_ver(r, s, hash, sizeof(hash), 1, q) == 1){
        printf("verify success!\n");
    }else{
        printf("verify failed！\n");
        goto err;
    }

    // hash==0：将消息作为输入
    if(cp_sm2_sig(r, s, m, sizeof(m), 0, d) != RLC_OK){
        printf("签名过程出错！\n");
        core_clean();
        goto err;
    }
    if(cp_sm2_ver(r, s, m, sizeof(m), 0, q) == 1){
        printf("verify success!\n");
    }else{
        printf("verify failed！\n");
        goto err;
    }

    end:
    bn_free(d);
    bn_free(r);
    bn_free(s);
    ec_free(q);
    return 1;
    err:
    bn_free(d);
    bn_free(r);
    bn_free(s);
    ec_free(q);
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

    int ret=sm2_sign();
    // demo_sm2_do_encrypt();
    // demo_sm2_encrypt();

    core_clean();
    if(ret==1){
		return 0;
	}else{
		return 1;
	}
  
}
