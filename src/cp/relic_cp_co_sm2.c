#include <stdio.h>
#include "relic.h"
#include "gmssl/sm2.h"

// 生成hd和W=[hd]G
int cp_sm2_cosign_init_sec_key(bn_t hd, ep_t W, const bn_t hd_in, const ep_t W_in){
    bn_t n;
    bn_null(n);
    bn_new(n);
    ep_curve_get_ord(n);

    hd_in ? bn_copy(hd, hd_in) : bn_rand_mod(hd, n);
    W_in ? ep_copy(W, W_in) : ep_mul_gen(W, hd); 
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

static int all_zero(const uint8_t *buf, size_t len)
{
	size_t i;
	for (i = 0; i < len; i++) {
		if (buf[i]) {
			return 0;
		}
	}
	return 1;
}

// 生成kA和WA，并发送WA给服务器
int sm2_codec_key_generate_A1(bn_t kA, ep_t WA, bn_t kA_in, ep_t WA_in)
{
	bn_t n;
    bn_null(n);
    bn_new(n);

    ec_curve_get_ord(n);
    kA_in ? bn_copy(kA, kA_in) : bn_rand_mod(kA, n);
    // if (kA_in)
    // {
    //     printf("%s: using ka\n", __func__);
    //     bn_copy(kA, kA_in);
    // }else{
    //     bn_rand_mod(kA, n);
    // }

    // if (WA_in)
    // {
    //     printf("%s: using wa\n", __func__);
    //     ep_copy(WA, WA_in);
    // }else{
    //     ec_mul_gen(WA, kA);
    // }
    
    // printf("%s: KA\n", __func__);
    // bn_print(kA);
    WA_in ? ep_copy(WA, WA_in) : ec_mul_gen(WA, kA);
    // printf("%s: WA_in\n", __func__);
    // ep_print(WA);
	return 1;
}

// 服务器保存eS, 和公钥PA
// 并发送c、WS、PA给用户A
int sm2_codec_key_generate_B1(uint8_t c[32], ep_t WS, ep_t PA, bn_t eS, const ep_t WA,
    const bn_t kS_in, const bn_t dA_in, const ep_t WS_in, const ep_t PA_in)
{
    uint8_t eA_buf[32];
    uint8_t xy_buf[64];
    uint8_t kdf_buf[32];
	bn_t n, kS, dA, eA;
    ep_t kSWA;
    bn_null(n);
    bn_new(n);
    bn_null(kS);
    bn_new(kS);
    bn_null(dA);
    bn_new(dA);
    bn_null(eA);
    bn_new(eA);
    ep_null(kSWA);
    ep_new(kSWA);

    ec_curve_get_ord(n);
    
    // s1. 产生随机数kS，dA，eS
    kS_in ? bn_copy(kS, kS_in) : bn_rand_mod(kS, n);
    dA_in ? bn_copy(dA, dA_in) : bn_rand_mod(dA, n);
    bn_rand_mod(eS, n);

    // s2. 计算 WS = [kS]G
    WS_in ? ep_copy(WS, WS_in) : ec_mul_gen(WS, kS);

    // s3. 计算eA=dA-eS
    bn_sub(eA, dA, eS);
    bn_mod(eA, eA, n);

    // s4. 计算 (x,y) = [kS]WA
    ep_mul(kSWA, WA, kS);

    // s5. c = eA^kdf(x||y,|n|)
    bn_write_bin(eA_buf, 32, eA);
    sm2_jacobian_point_to_bytes(kSWA, xy_buf);
    sm2_kdf(xy_buf, 64, 32, kdf_buf);
    gmssl_memxor(c, kdf_buf, eA_buf, 32);

    // s6. PA = [dA]G
    PA_in ? ep_copy(PA, PA_in) : ec_mul_gen(PA, dA);
	return 1;
}

// 用户A保存eA=dA-eS，和公钥PA
int sm2_codec_key_generate_A2(bn_t eA, const ep_t PA, const bn_t kA, const uint8_t c[32], const ep_t WS)
{
    uint8_t xy_buf[64];
    uint8_t eA_buf[32];
    uint8_t kdf_buf[32];
	bn_t n;
    ep_t kAWS;
    bn_null(n);
    bn_new(n);
    ep_null(kAWS);
    ep_new(kAWS);

    // 
    ec_curve_get_ord(n);
    
    // a4. 计算(x, y) = [kA]WS
    ep_mul(kAWS, WS, kA);

    // a5. 计算eA = c^kdf(x||y, |n|)
    sm2_jacobian_point_to_bytes(kAWS, xy_buf);
    sm2_kdf(xy_buf, 64, 32, kdf_buf);
    gmssl_memxor(eA_buf, kdf_buf, c, 32);
    bn_read_bin(eA, eA_buf, 32);

	return 1;
}

int sm2_do_codecrypt_A1(ep_t C1, const SM2_CIPHERTEXT *in){
    sm2_jacobian_point_from_bytes(C1, (uint8_t *)&in->point);
    if (!ep_on_curve(C1)) {
    	error_print();
    	return -1;
    }
    return 1;
}

int sm2_do_codecrypt_B1(ep_t CS1, const bn_t eS, const ep_t C1){
    ep_mul(CS1, C1, eS);
    return 1;
}

int sm2_do_codecrypt_A2(uint8_t *out, size_t *outlen, const bn_t eA, const ep_t CS1, const ep_t C1, const SM2_CIPHERTEXT *in){
    int ret = -1;
    SM3_CTX sm3_ctx;
	uint8_t hash[32];
    uint8_t xy_buf[64];
    ep_t xy;
    ep_null(xy);
    ep_new(xy);

    // a2. 计算(x,y)=[eA]C1 + CS1 
    ep_mul(xy, C1, eA);
    ep_add(xy, xy, CS1);
    ep_norm(xy, xy);
    sm2_jacobian_point_to_bytes(xy, xy_buf);

    // M=C2^kdf(x||y, klen)
    sm2_kdf(xy_buf, 64, in->ciphertext_size, out);
    if (all_zero(out, in->ciphertext_size)) {
		error_print();
		goto end;
	}

    gmssl_memxor(out, out, in->ciphertext, in->ciphertext_size);
	*outlen = in->ciphertext_size;

    // u = Hash(x2 || M || y2)
	sm3_init(&sm3_ctx);
	sm3_update(&sm3_ctx, xy_buf, 32);
	sm3_update(&sm3_ctx, out, in->ciphertext_size);
	sm3_update(&sm3_ctx, xy_buf + 32, 32);
	sm3_finish(&sm3_ctx, hash);

	// check if u == C3
	if (memcmp(in->hash, hash, sizeof(hash)) != 0) {
		error_print();
		goto end;
	}
    ret = 1;
end:
    ep_free(xy);
	return ret;
}