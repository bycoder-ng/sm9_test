#include <stdio.h>
#include "relic.h"

static int ecdsa_sign(void) {


    int code = RLC_ERR;
    bn_t d, r, s;
    ec_t q;
    uint8_t m[32] = { 0, 1, 2, 3, 4 }, h[RLC_MD_LEN];
    uint8_t hash[32] = {
            0xbd,  0xff,  0xd7,  0xef,  0x85,  0x4a,  0xcc,  0x2a,  0xf8,  0x1b,  0xe6,  0x51,  0xc4,  0xec,  0xb0,  0x4e,
            0x61,  0x13,  0x64,  0xec,  0x3,  0x34,  0xf8,  0x74,  0x6b,  0x45,  0xf6,  0xdf,  0x2a,  0x8d,  0xa2,  0xb3
    };
    bn_null(d);
    bn_null(r);
    bn_null(s);
    ec_null(q);

    bn_new(d);
    bn_new(r);
    bn_new(s);
    ec_new(q);

    // 生成公私钥
    cp_ecdsa_gen(d, q);

    // hash==1：将哈希值作为输入
    if(cp_ecdsa_sig(r, s, hash, sizeof(hash), 1, d) != RLC_OK){
        printf("签名过程出错！\n");
        core_clean();
        return 1;
    }
    if(cp_ecdsa_ver(r, s, hash, sizeof(hash), 1, q) == 1){
        printf("verify success!\n");
    }else{
        printf("verify failed！\n");
    }

    // hash==0：将消息作为输入
    if(cp_ecdsa_sig(r, s, m, sizeof(m), 0, d) != RLC_OK){
        printf("签名过程出错！\n");
        core_clean();
        return 1;
    }
    if(cp_ecdsa_ver(r, s, m, sizeof(m), 0, q) == 1){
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

int main() {
    // 为参数分配空间
    if (core_init() != RLC_OK) {
        printf("参数init失败！\n");
        core_clean();
        return 1;
    }

    // 为参数设置具体的值
    ep_param_set(NIST_P256);

    // 打印设置的曲线
    ep_param_print();

    // 
    ecdsa_sign();
    
    core_clean();
    return 0;
}