#include <stdio.h>
#include "relic.h"

// 生成hd和W=[hd]G
int cp_sm2_cosign_init_sec_key(bn_t hd, ep_t W){
    bn_t n;
    bn_null(n);
    bn_new(n);
    ep_curve_get_ord(n);

    bn_rand_mod(hd, n);
    ep_mul_gen(W, hd); 
    bn_free(n);
}

// 计算 PA = [hdA]WS - G
int cp_sm2_cosign_gen_pub_key(ep_t PA, bn_t hdA, ep_t WS){
    ep_t g;
    ep_null(g);
    ep_new(g);

    ep_curve_get_gen(g);

    ep_mul(PA, WS, hdA);
    ep_sub(PA, PA, g);
    ep_norm(PA, PA);
    bn_free(n);
}

// 协同签名
int cp_sm2_cosign_A1(ep_t QA, bn_t kA, const ep_t PA){
    ep_t g;
    bn_t n;
    int result = RLC_OK;

    ep_null(g);
    bn_null(n);

    RLC_TRY {
        ep_new(g);
        bn_new(n);

        ep_curve_get_gen(g);
        ep_curve_get_ord(n);

        // random kA
        bn_rand_mod(kA, n);

        // QA = [kA](PA+G)
        ep_add(QA, PA, g);
        ep_mul(QA, QA, kA);
        ep_norm(QA, QA);
        
    }
    RLC_CATCH_ANY {
        result = RLC_ERR;
    }
    RLC_FINALLY {
        ep_free(g);
        bn_free(n);
    }
    return result;
}

int cp_sm2_cosign_B1(bn_t r, bn_t s1,  uint8_t *msg, int len, int hash, bn_t hdS, ep_t WS, ep_t QA){
    bn_t n, kS, x, e;
    ec_t p;
    uint8_t h[RLC_MD_LEN];
    int result = RLC_OK;

    bn_null(n);
    bn_null(kS);
    bn_null(x);
    bn_null(e);
    ec_null(p);

    RLC_TRY {
        bn_new(n);
        bn_new(kS);
        bn_new(x);
        bn_new(e);

        ec_new(p);

        ec_curve_get_ord(n);
        do
        {
            // 1. e = Hash(M)
            if (!hash) {
                md_map(h, msg, len);
                msg = h;
                len = RLC_MD_LEN;
            }
            if (8 * len > bn_bits(n)) {
                len = RLC_CEIL(bn_bits(n), 8);
                bn_read_bin(e, msg, len);
                bn_rsh(e, e, 8 * len - bn_bits(n));
            } else {
                bn_read_bin(e, msg, len);
            }

            // 2. (x1, y1) = [kS]WS+QA, r = (e + x1) mod n
            do {
                bn_rand_mod(kS, n);
                ec_mul(p, WS, kS);  // p = [kS]WS
                ec_add(p, p, QA);   // p = [kS]WS + QA
                ec_norm(p, p);
                ec_get_x(x, p);
                bn_add(r, x, e);
                bn_mod(r, r, n);
            } while (bn_is_zero(r));

            // 3. s1 = (hdS^-1 * r + kS)
            bn_mod_inv(s1, hdS, n);  // s1 = hdS^-1
            bn_mul(s1, s1, r);       // s1 = hdS^-1 * r
            bn_mod(s1, s1, n);
            bn_add(s1, s1, kS);      // s1 = (hdS^-1 * r + kS)
            bn_mod(s1, s1, n);
        } while (bn_is_zero(s1));
    }
    RLC_CATCH_ANY {
        result = RLC_ERR;
    }
    RLC_FINALLY {
        bn_free(n);
        bn_free(kS);
        bn_free(x);
        bn_free(e);
        ec_free(p);
    }
    return result;
}

int cp_sm2_cosign_A2(bn_t s, const bn_t r, bn_t hdA, bn_t kA, bn_t s1){
    bn_t n;
    int result = RLC_OK;

    bn_null(n);

    RLC_TRY {
        bn_new(n);

        ep_curve_get_ord(n);
        
        // s = (hdA^-1 * s1 + kA - r) mod n
        bn_mod_inv(s, hdA, n);
        bn_mul(s, s, s1);
        bn_mod(s, s, n);
        bn_add(s, s, kA);
        bn_mod(s, s, n);
        bn_sub(s, s, r);
        bn_mod(s, s, n);
    }
    RLC_CATCH_ANY {
        result = RLC_ERR;
    }
    RLC_FINALLY {
        bn_free(n);
    }
    return result;
}