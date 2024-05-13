#include "relic.h"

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
    // keyA，keyB用来协同签名
    sm9_cosign_master_key_extract_key(&sign_master, (char *)id, idlen, &keyA, &keyB);
    // sign_key中的Ppub用来验签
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
    // A1：计算r1,w1，并发送w1给B
    sm9_cosign_A1(&keyA, g, r1, w1);
    // B1：计算s_t和h并发送给A
    sm9_cosign_B1(&keyB, g, data, datalen, w1, s_t, signature.h);
    // A2：计算S，并输出（h，S）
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

    core_clean();

    return 0;
}
