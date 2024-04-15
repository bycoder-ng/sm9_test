#include <stdio.h>
#include "relic.h"

static int ecs_sm2(void) {
    // 为参数分配空间
    if (core_init() != RLC_OK) {
        printf("参数init失败！\n");
        core_clean();
        return 1;
    }
    // 为参数设置具体的值
    if(ec_param_set_any() != RLC_OK){
        printf("参数set失败！\n");
        core_clean();
        return 1;
    }
    int code = RLC_ERR;
    bn_t ms, d, r, s;
    ec_t Ppub, WA, q;
    uint8_t m[5] = { 0, 1, 2, 3, 4 }, h[RLC_MD_LEN];
    uint8_t HA[256] = {0x00, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0xa0};
    int HA_len = 32;
    bn_null(ms);
    bn_null(d);
    bn_null(r);
    bn_null(s);
    ec_null(Ppub);
    ec_null(WA);
    ec_null(q);


    bn_new(ms);
    bn_new(d);
    bn_new(r);
    bn_new(s);
    ec_new(Ppub);
    ec_new(WA);
    ec_new(q);

    // 生成公私钥
    cp_ecs_sm2_master_gen(ms, Ppub);
    cp_ecs_sm2_user_gen(d, HA, HA_len, 0, WA, ms);
    cp_ecs_sm2_user_check(d, HA, HA_len, 0, Ppub, WA);

    // 签名
    if(cp_ecs_sm2_sig(r, s, m, sizeof(m), 0, d) != RLC_OK){
        printf("签名过程出错！\n");
        core_clean();
        return 1;
    }

    if(cp_ecs_sm2_ver(r, s, m, sizeof(m), 0, HA, HA_len, 0, Ppub, WA) == 1){
        printf("verify success!\n");
    }else{
        printf("verify failed！\n");
    }

    cp_ecs_sm2_user_gen_pub(q, HA, HA_len, 0, Ppub, WA);

    if(cp_ecs_sm2_ver_q(r, s, m, sizeof(m), 0, q) == 1){
        printf("verify success!\n");
    }else{
        printf("verify failed！\n");
    }
end:
    bn_free(ms);
    bn_free(d);
    bn_free(r);
    bn_free(s);
    ec_free(Ppub);
    ec_free(WA);
    ec_free(q);

    return 0;
}

int main() {
    ecs_sm2();
    return 0;
}
