#include <stdio.h>
#include "relic.h"

#define MAX_size 3000

int ecs_sm2_enc(){
    uint8_t plaintext[]={0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01};
    uint8_t HA[256]={0xCC,0x2D,0xC2,0x92,0x53,0xD9,0xC7,0x73,
                 0x85,0x78,0x18,0x13,0x98,0x5D,0x42,0x1A,
                 0x6C,0x6F,0x9C,0xCB,0xCE,0x61,0xFA,0xD3,
                 0x7E,0xC7,0x9D,0x8B,0x6E,0xFC,0x8F,0x71};

    uint8_t c3[]={0x07, 0x05, 0xDE, 0x4A, 0xD1, 0xF6, 0x09, 0x68, 0xDE, 0x48, 0x99, 0x36, 0xBF, 0xD3, 0xBE, 0x7E, 0xB4, 0x85, 0x50, 0x84, 0xBF, 0x08, 0xE7, 0x39, 0x78, 0x07, 0x01, 0xFA, 0xB2, 0x36, 0xAC, 0x2D};
    uint8_t buffer[SM2_MAX_PLAINTEXT_SIZE];
    size_t plainlen=0;
    SM2_CIPHERTEXT cipher;
    int code = RLC_ERR;
    bn_t ms, d, r, s;
    ec_t Ppub, WA, q;
    int HA_len = 32,j=0;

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

    printf("sm2无证书密钥生成:\n");
    if(cp_ecs_sm2_master_gen(ms, Ppub)!=RLC_OK)goto err;++j;
    printf("ms\n");
    bn_print(ms);
    printf("Ppub:\n");
    ec_print(Ppub);


    format_bytes(stderr, 0, 4, "HA", HA, 32);
    if(cp_ecs_sm2_user_gen(d, HA, HA_len, 1, WA, ms)!=RLC_OK)goto err; ++j; //0传入需哈希的数据 ,1传入哈希值
    printf("dA:\n");
    bn_print(d);
    printf("wA:\n");
    ec_print(WA);

    printf("用户密钥检测:\n");
    if(cp_ecs_sm2_user_check(d, HA, HA_len, 1, Ppub, WA)!=RLC_OK) goto err; ++j;
     
     // 加密
    if(cp_ecs_sm2_user_gen_pub(q, HA, HA_len, 1, Ppub, WA)!=RLC_OK) goto err; ++j;
    format_bytes(stderr, 0, 4, "plaintext", plaintext, sizeof(plaintext));
    
    if(cp_ecs_sm2_enc(q,plaintext,sizeof(plaintext),&cipher)!=RLC_OK){
        printf("加密失败!\n");
        goto err;
    }else {
        j++;
        printf("加密成功!\n");
        //判断和标准hash是否相同
        if(memcmp(cipher.hash,c3,sizeof(c3))!=0) goto err; j++;
        format_bytes(stderr, 0, 4, "XCoordinate", cipher.point.x, 32);
	    format_bytes(stderr, 0, 4, "YCoordinate", cipher.point.y, 32);
	    format_bytes(stderr, 0, 4, "HASH", cipher.hash, 32);
	    format_bytes(stderr, 0, 4, "CipherText", cipher.ciphertext, cipher.ciphertext_size);
    }
    
    //解密
    if(cp_ecs_sm2_dec(d,&cipher,buffer,&plainlen)!=RLC_OK)goto err;j++;
    printf("解密成功!\n");;
    format_bytes(stderr, 0, 4, "decrypted text", buffer, plainlen);
    
    end:
        bn_free(ms);
        bn_free(d);
        bn_free(r);
        bn_free(s);
        ec_free(Ppub);
        ec_free(WA);
        ec_free(q);
        return 0;
    err:
        bn_free(ms);
        bn_free(d);
        bn_free(r);
        bn_free(s);
        ec_free(Ppub);
        ec_free(WA);
        ec_free(q);
        printf("%s test %d failed\n", __FUNCTION__, j);
        return 1;
}

static int ecs_sm2_sign(void) {
    int code = RLC_ERR;
    bn_t ms, d, r, s,tmpx,tmpy;
    ec_t Ppub, WA, q;
    uint8_t e_s[256];
    uint8_t m[] = {0x6D,0x65,0x73,0x73,0x61,0x67,0x65,0x20,0x64,0x69,0x67,0x65,0x73,0x74};
    uint8_t HA[256]={0xCC,0x2D,0xC2,0x92,0x53,0xD9,0xC7,0x73,
                 0x85,0x78,0x18,0x13,0x98,0x5D,0x42,0x1A,
                 0x6C,0x6F,0x9C,0xCB,0xCE,0x61,0xFA,0xD3,
                 0x7E,0xC7,0x9D,0x8B,0x6E,0xFC,0x8F,0x71};
    uint8_t r_stand[]={0x73, 0xCB, 0xEB, 0x43, 0xEB, 0xBD, 0x6A, 0xA5, 0xB7, 0x47, 0xFA, 0xA5, 0x37, 0x19, 0x4C, 0xE9, 0x79, 0x75, 0x4A, 0x40, 0x1A, 0xB5, 0xB0, 0xDA, 0x37, 0xB5, 0x5F, 0x72, 0x86, 0x2F, 0x1D, 0xFF};
    uint8_t h[RLC_MD_LEN];
    uint8_t r_tmp[32];
    uint8_t e_tmp[MAX_size]; // 存储HA||Xwa||Ywa||M
    int HA_len = 32,j=0;
    bn_null(ms);
    bn_null(d);
    bn_null(r);
    bn_null(s);
    bn_null(tmpx);
    bn_null(tmpy);
    ec_null(Ppub);
    ec_null(WA);
    ec_null(q);

    bn_new(ms);
    bn_new(d);
    bn_new(r);
    bn_new(s);
    bn_null(tmpx);
    bn_null(tmpy);
    ec_new(Ppub);
    ec_new(WA);
    ec_new(q);


    printf("sm2无证书密钥生成:\n");
    if(cp_ecs_sm2_master_gen(ms, Ppub)!=RLC_OK)goto err;j++;
    printf("ms\n");
    bn_print(ms);
    printf("Ppub:\n");
    ec_print(Ppub);

    format_bytes(stderr, 0, 4, "HA", HA, 32);
    if(cp_ecs_sm2_user_gen(d, HA, HA_len, 1, WA, ms)!=RLC_OK)goto err;j++; //0传入需哈希的数据 ,1传入哈希值
    printf("dA:\n");
    bn_print(d);
    printf("wA:\n");
    ec_print(WA);

    printf("用户密钥检测:\n");
    if(cp_ecs_sm2_user_check(d, HA, HA_len, 1, Ppub, WA)!=RLC_OK)goto err;j++;

    // 计算e=hash256(HA||Xwa||Ywa||M);
    memcpy(e_tmp, HA, 32);
    ec_get_x(tmpx, WA);
    ec_get_y(tmpy, WA);
    bn_write_bin(e_tmp+32, 32, tmpx);
    bn_write_bin(e_tmp+64, 32, tmpy);
    memcpy(e_tmp+96,m,sizeof(m));
    sm3_digest(e_tmp,96+sizeof(m),e_s);
    format_bytes(stderr, 0, 4, "e", e_s, 32);
    
    // 签名
     printf("签名生成:\n");
    if(cp_ecs_sm2_sig(r, s, e_s, 32, 1, d) != RLC_OK){
        printf("签名过程出错！\n");
        goto err;
    }else{
        j++;
        bn_write_bin(r_tmp,32,r);
        if(memcmp(r_stand,r_tmp,sizeof(r_stand))!=0) goto err;j++;
        printf("r:\n");
        bn_print(r);
        printf("s:\n");
        bn_print(s);
    }
    
     

    if(cp_ecs_sm2_ver(r, s, e_s, 32, 1, HA, HA_len, 1, Ppub, WA) == 1){
        printf("verify success!\n");
        j++;
    }else{
        printf("verify failed！\n");
        goto err;
    }
    if(cp_ecs_sm2_user_gen_pub(q, HA, HA_len, 1, Ppub, WA)!=RLC_OK) goto err; j++;

    if(cp_ecs_sm2_ver_q(r, s, e_s, 32, 1, q) == 1){
        printf("verify success!\n");
        j++;
    }else{
        printf("verify failed！\n");
        goto err;
    }

end:
    bn_free(ms);
    bn_free(d);
    bn_free(r);
    bn_free(s);
    bn_free(tmpx);
    bn_free(tmpy);
    ec_free(Ppub);
    ec_free(WA);
    ec_free(q);

    return 0;
err:
    bn_free(ms);
    bn_free(d);
    bn_free(r);
    bn_free(s);
    bn_free(tmpx);
    bn_free(tmpy);
    ec_free(Ppub);
    ec_free(WA);
    ec_free(q);

    return 1;
}



int main() {
    // 为参数分配空间
    if (core_init() != RLC_OK) {
        printf("参数init失败！\n");
        core_clean();
        return 1;
    }
    ep_t g;      // 基点
    bn_t n;      // 曲线阶
    fp_t a, b;  // 曲线系数
    // 为参数设置具体的值
    ep_param_set(SM2_P256);
    ep_param_print();
    
     // 为a和b分配内存
    fp_new(a);
    fp_new(b);

    // 获取系数a和b
    fp_copy(a, ep_curve_get_a());
    fp_copy(b, ep_curve_get_b());

    // 获取基点g
    ep_curve_get_gen(&g);

    // 获取曲线阶n
    bn_new(n);
    ep_curve_get_ord(&n);

    // 打印参数
    printf("Curve coefficients:\n");
    printf("a:\n");
    fp_print(a);
    printf("b:\n");
    fp_print(b);

    printf("Base point:\n");
    ep_print(g);

    printf("Order of the group:\n");
    bn_print(n);

    // 清理资源
    fp_free(a);
    fp_free(b);
    bn_free(n);
    ecs_sm2_sign();
    // ecs_sm2_enc();
    core_clean();
    return 0;
}