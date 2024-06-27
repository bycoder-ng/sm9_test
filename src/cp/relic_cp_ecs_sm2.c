/**
 * @file
 *
 * Implementation of the SM2 protocol.
 *
 * @ingroup cp
 */
#include <stdio.h>
#include "relic.h"

#define TEST_ECS 1

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/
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

int cp_ecs_sm2_master_gen(bn_t d, ec_t q) {
    bn_t n;
    int result = RLC_OK;

    bn_null(n);

    RLC_TRY {
                        bn_new(n);
                        ec_curve_get_ord(n);
                        bn_rand_mod(d, n);
                        #if TEST_ECS
                            uint8_t ms_s[]="6BDD93B210F79415FE0F6388C1C932C208319FF7D7E99C972B3535C9F19A9FF9";
                            bn_read_str(d,ms_s,strlen(ms_s),16);
                        #endif
                        ec_mul_gen(q, d);
                    }
    RLC_CATCH_ANY {
            result = RLC_ERR;
        }
        RLC_FINALLY {
            bn_free(n);
        }

    return result;
}

// hahs == 0, HA=(ENTLA || IDA || a || b || xG || yG || xPub || yPub)
// hash == 1, HA=H256(ENTLA || IDA || a || b || xG || yG || xPub || yPub)
int cp_ecs_sm2_user_gen(bn_t dA, uint8_t *HA, int HA_len, int hash, ec_t WA, bn_t ms) {
    bn_t n;
    bn_t dA1, w, tA, lamb, tmpx, tmpy;
    ec_t UA;
    uint8_t h[32];
    uint8_t lamb_bin[32];
    uint8_t tmp2[96];
    #if TEST_ECS
        uint8_t dA1_stand[]="04914C20251A59A2C311102944C600430A02285A0433144228142A1848004C00";
        uint8_t w_stand[]="6CB28D99385C175C94F94E934817663FC176D925DD72B727260DBAAE1FB2F96F";
    #endif

    int result = RLC_OK;

    bn_null(n);
    bn_null(dA1);
    bn_null(w);
    bn_null(tA);
    bn_null(lamb);
    bn_null(tmpx);
    bn_null(tmpy);
    ec_null(UA);
    RLC_TRY {
                        bn_new(n);
                        bn_new(dA1);
                        bn_new(dA);
                        bn_new(w);
                        bn_new(tA);
                        bn_new(lamb);
                        bn_new(tmpx);
                        bn_new(tmpy);

                        ec_new(UA);

                        ec_curve_get_ord(n);

                        do {
                            // A1: 产生随机数 dA1
                            bn_rand_mod(dA1, n);
                            #if TEST_ECS
                                bn_read_str(dA1,dA1_stand,strlen(dA1_stand),16);
                                printf("dA1:\n");
                                bn_print(dA1);
                            #endif
                            // A2: 计算UA=[dA1]G
                            ec_mul_gen(UA, dA1);

                            // KGC1: 计算 HA=H256(ENTLA || IDA || a || b || xG || yG || xPub || yPub)
                            // md_map(HA, tmp1, 256);
                            if (!hash) {
                                    // md_map(h, HA, HA_len);
                                    sm3_digest(HA,HA_len,h);
                                    HA = h;
                                    HA_len = RLC_MD_LEN;
                            }
                            if (8 * HA_len > bn_bits(n)) {
                                HA_len = RLC_CEIL(bn_bits(n), 8);
                                bn_read_bin(lamb, HA, HA_len);
                                bn_rsh(lamb, lamb, 8 * HA_len - bn_bits(n));
                            } else {
                                bn_read_bin(lamb, HA, HA_len);
                            }

                            // KGC2: 产生随机数 w
                            bn_rand_mod(w, n);
                            #if TEST_ECS
                                bn_read_str(w,w_stand,strlen(w_stand),16);
                                printf("w:\n");
                                bn_print(w);
                            #endif
                            // KGC3: 计算 WA=[w]G+UA
                            ec_mul_gen(WA, w);
                            ec_add(WA, WA, UA);
                            ep_norm(WA,WA);
                            // kGC4: 计算 lamb = H256(xWA || yWA || HA)
                            ec_get_x(tmpx, WA);
                            ec_get_y(tmpy, WA);
                            bn_write_bin(tmp2, 32, tmpx);
                            bn_write_bin(tmp2+32, 32, tmpy);
                            memcpy(tmp2+64, HA, 32);
                            // md_map(lamb_bin, tmp2, 96);
                            sm3_digest(tmp2,96,lamb_bin);
                            
                            

                            // KGC5: 计算 tA = (w + lamb*ms)
                            bn_read_bin(lamb, lamb_bin, 32);
                            bn_mul(tA, lamb, ms);
                            bn_mod(tA, tA, n);
                            bn_add(tA, tA, w);
                            bn_mod(tA, tA, n);

                            // A3: 计算 dA = (tA + dA1)
                            bn_add(dA, tA, dA1);
                            bn_mod(dA, dA, n);
                        } while (bn_is_zero(dA) || bn_cmp(dA, n) >= 0);
                    }
    RLC_CATCH_ANY {
            result = RLC_ERR;
        }
        RLC_FINALLY {
            bn_free(n);
        }

    return result;
}

// q = WA + [lamb]Ppub
// 如果 hash == 0, msg = xWA || yWA || HA
// 如果 hash == 1, msg = hash(xWA || yWA || HA)
int cp_ecs_sm2_user_gen_pub(ec_t q, uint8_t *HA, int HA_len, int hash, ec_t Ppub, ec_t WA) {
    bn_t n;
    bn_t dA1, w, tA, lamb, tmpx, tmpy;
    uint8_t h[RLC_MD_LEN];
    int result = RLC_OK;
    uint8_t lamb_bin[32];
    uint8_t tmp2[96];
    
    bn_null(n);
    bn_null(w);
    bn_null(tA);
    bn_null(lamb);
    bn_null(tmpx);
    bn_null(tmpy);

    RLC_TRY {
                        bn_new(n);
                        bn_new(dA1);
                        bn_new(w);
                        bn_new(tA);
                        bn_new(lamb);
                        bn_new(tmpx);
                        bn_new(tmpy);

                        ec_curve_get_ord(n);

                        // 计算用户公钥
                        if (!hash) {
                                // md_map(h, HA, HA_len);
                                sm3_digest(HA,HA_len,h);
                                HA = h;
                                HA_len = RLC_MD_LEN;
                        }
                        // 2. 计算 lamb = H256(xWA || yWA || HA)
                        ec_get_x(tmpx, WA);
                        ec_get_y(tmpy, WA);
                        bn_write_bin(tmp2, 32, tmpx);
                        bn_write_bin(tmp2+32, 32, tmpy);
                        memcpy(tmp2+64, HA, HA_len);
                        // md_map(lamb_bin, tmp2, 96);
                        sm3_digest(tmp2,96,lamb_bin);
                        bn_read_bin(lamb, lamb_bin, 32);

                        // 3. 计算 PA = WA + [lamb]Ppub
                        ec_mul(q, Ppub, lamb);
                        ec_add(q, q, WA);
    }
    RLC_CATCH_ANY {
            result = RLC_ERR;
        }
        RLC_FINALLY {
            bn_free(n);
        }
    return result;
}


int cp_ecs_sm2_user_check(bn_t dA, uint8_t *HA, int HA_len, int hash, ec_t Ppub, ec_t WA) {
    bn_t n;
    bn_t dA1, w, tA, lamb, tmpx, tmpy;
    ec_t PA1, PA;
    uint8_t h[32];
    uint8_t lamb_bin[32];
    uint8_t tmp2[96];
    int result = RLC_OK;

    bn_null(n);
    bn_null(dA1);
    bn_null(w);
    bn_null(tA);
    bn_null(lamb);
    bn_null(tmpx);
    bn_null(tmpy);

    ec_null(PA);
    ec_null(PA1);
    RLC_TRY {
                        bn_new(n);
                        bn_new(dA1);
                        bn_new(w);
                        bn_new(tA);
                        bn_new(lamb);
                        bn_new(tmpx);
                        bn_new(tmpy);

                        ec_new(PA);
                        ec_new(PA1);

                        ec_curve_get_ord(n);

                        // 计算用户公钥
                        // 1. 计算 HA=H256(ENTLA || IDA || a || b || xG || yG || xPub || yPub)
                        // md_map(HA, tmp1, 256);
                        if (!hash) {
                                // md_map(h, HA, HA_len);
                                sm3_digest(HA,HA_len,h);
                                HA = h;
                                HA_len = RLC_MD_LEN;
                        }
                        
                        // 2. 计算 lamb = H256(xWA || yWA || HA)
                        ec_get_x(tmpx, WA);
                        ec_get_y(tmpy, WA);
                        bn_write_bin(tmp2, 32, tmpx);
                        bn_write_bin(tmp2+32, 32, tmpy);
                        memcpy(tmp2+64, HA, HA_len);
                        // md_map(lamb_bin, tmp2, 96);
                        sm3_digest(tmp2,96,lamb_bin);
            
                        // 3. 计算 PA1 = WA + [lamb]Ppub
                        bn_read_bin(lamb, lamb_bin, 32);
                        ec_mul(PA1, Ppub, lamb);
                        ec_add(PA1, PA1, WA);
                        ep_norm(PA1,PA1);
                        // 4. 计算 PA = [dA]G
                        ec_mul_gen(PA, dA);
                        if (ec_cmp(PA, PA1) == RLC_EQ){
                            printf("check passed!\n");
                        }else{
                            printf("check errored!\n");
                        }
                    }
    RLC_CATCH_ANY {
            result = RLC_ERR;
        }
        RLC_FINALLY {
            bn_free(n);
        }

    return result;
}

// e = hash(m)
int cp_ecs_sm2_sig_with_hash(bn_t r, bn_t s, bn_t e, bn_t d) {
    bn_t n, k, x;
    bn_t tmp;
    ec_t p;
    int result = RLC_OK;

    bn_null(n);
    bn_null(k);
    bn_null(x);
    bn_null(tmp);
    ec_null(p);

    RLC_TRY {
                        bn_new(n);
                        bn_new(k);
                        bn_new(x);
                        bn_new(tmp);
                        ec_new(p);

                        ec_curve_get_ord(n);
                        do {
                            // 1. e = Hash(M)

                            // 2. (x1, y1) = [k]G, r = (e + x1) mod n
                            do {
                                bn_rand_mod(k, n);
                                #if TEST_ECS
                                    uint8_t k_stand[]="34914C20251A59A2C311102944C600430A02285A0433144228142A1848004C14";
                                    bn_read_str(k,k_stand,strlen(k_stand),16);
                                    printf("k\n");
                                    bn_print(k);
                                #endif
                                ec_mul_gen(p, k);  // p = [k]G
                                ec_get_x(x, p);
                                bn_add(r, x, e);
                                bn_mod(r, r, n);
                            } while (bn_is_zero(r));

                            // 3. s = ((1+d)^-1 * (k-rd)) mod n
                            bn_add_dig(s, d, 1);  // s = (1+d)
                            bn_mod_inv(s, s, n);  // s = (1+d)^-1
                            bn_mul(tmp, r, d);            // tmp = rd
                            bn_mod(tmp, tmp, n);
                            bn_sub(tmp, k, tmp);  // tmp = k-rd
                            bn_mod(tmp, tmp, n);
                            bn_mul(s, s, tmp);            // s = ((1+d)^-1 * (k-rd)) mod n
                            bn_mod(s, s, n);

                        } while (bn_is_zero(s));
                    }
    RLC_CATCH_ANY {
            result = RLC_ERR;
        }
        RLC_FINALLY {
            bn_free(n);
            bn_free(k);
            bn_free(x);
            bn_free(tmp);
            ec_free(p);
        }
    return result;
}

int cp_ecs_sm2_sig(bn_t r, bn_t s, uint8_t *msg, int len, int hash, bn_t d) {
    bn_t n, k, x, e;
    bn_t tmp;
    ec_t p;
    uint8_t h[RLC_MD_LEN];
    int result = RLC_OK;

    bn_null(n);
    bn_null(k);
    bn_null(x);
    bn_null(e);
    bn_null(tmp);
    ec_null(p);

    RLC_TRY {
                        bn_new(n);
                        bn_new(k);
                        bn_new(x);
                        bn_new(e);
                        bn_new(tmp);
                        ec_new(p);

                        ec_curve_get_ord(n);
                        // 1. e = Hash(M)
                        if (!hash) {
                            // md_map(h, msg, len);
                            sm3_digest(msg,len,h);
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
                        cp_ecs_sm2_sig_with_hash(r, s, e, d);
                    }
    RLC_CATCH_ANY {
            result = RLC_ERR;
        }
        RLC_FINALLY {
            bn_free(n);
            bn_free(k);
            bn_free(x);
            bn_free(e);
            bn_free(tmp);
            ec_free(p);
        }
    return result;
}

// Ppub=[ms]G是主密钥，WA是声明公钥
// 返回1表示验证成功
int cp_ecs_sm2_ver(bn_t r, bn_t s, uint8_t *msg, int msg_len, int msg_hash, uint8_t *HA, int HA_len, int HA_hash, ec_t Ppub, ec_t WA) {
    bn_t n, t, e, R, lamb, tmpx, tmpy;
    ec_t p;
    ec_t q;
    // uint8_t tmp1[256] = {0x00, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0xa0};
    uint8_t tmp2[96], lamb_bin[32];
    uint8_t h[RLC_MD_LEN];
    int cmp, result = 0;

    bn_null(n);
    bn_null(t);
    bn_null(e);
    bn_null(R);
    bn_null(lamb);
    bn_null(tmpx);
    bn_null(tmpy);

    ec_null(p);

    RLC_TRY {
                        bn_new(n);
                        bn_new(e);
                        bn_new(R);
                        bn_new(t);
                        bn_new(lamb);
                        bn_new(tmpx);
                        bn_new(tmpy);

                        ec_new(p);

                        ec_curve_get_ord(n);

                        // 计算用户公钥
                        // 1. 计算 HA=H256(ENTLA || IDA || a || b || xG || yG || xPub || yPub)
                        // md_map(HA, tmp1, 256);
                        if (!HA_hash) {
                                // md_map(h, HA, HA_len);
                                sm3_digest(HA,HA_len,h);
                                HA = h;
                                HA_len = RLC_MD_LEN;
                        }
                        // 2. 计算 lamb = H256(xWA || yWA || HA)
                        ec_get_x(tmpx, WA);
                        ec_get_y(tmpy, WA);

                        bn_write_bin(tmp2, 32, tmpx);
                        bn_write_bin(tmp2+32, 32, tmpy);
                        memcpy(tmp2+64, HA, HA_len);
                        // md_map(lamb_bin, tmp2, 96);
                        sm3_digest(tmp2,96,lamb_bin);
                        bn_read_bin(lamb, lamb_bin, 32);

                        // 3. 计算 PA = WA + [lamb]Ppub
                        ec_mul(q, Ppub, lamb);
                        ec_add(q, q, WA);

                        // 标准验签
                        if (bn_sign(r) == RLC_POS && bn_sign(s) == RLC_POS &&
                            !bn_is_zero(r) && !bn_is_zero(s) && ec_on_curve(q)) {
                            // 1. 检验r,s\in[1, n-1]是否成立
                            if (bn_cmp(r, n) == RLC_LT && bn_cmp(s, n) == RLC_LT) {
//                                bn_mod_inv(k, s, n);

                                // 2. 计算e=Hash(M)
                                if (!msg_hash) {
                                    // md_map(h, msg, msg_len);
                                    sm3_digest(msg,msg_len,h);
                                    msg = h;
                                    msg_len = RLC_MD_LEN;
                                }
                                if (8 * msg_len > bn_bits(n)) {
                                    msg_len = RLC_CEIL(bn_bits(n), 8);
                                    bn_read_bin(e, msg, msg_len);
                                    bn_rsh(e, e, 8 * msg_len - bn_bits(n));
                                } else {
                                    bn_read_bin(e, msg, msg_len);
                                }

                                // 3. R = (e + x) mod n, (x,y) = [t]P+[s]G, t = r + s
                                bn_add(t, r, s);
                                bn_mod(t, t, n);
                                ec_mul_sim_gen(p, s, q, t);
                                ec_get_x(R, p);
                                bn_mod(R, R, n);
                                bn_add(R, R, e);  // R = (e + x)
                                bn_mod(R, R, n);

                                // 4. 比较R和r是否相等
                                cmp = dv_cmp_const(R->dp, r->dp, RLC_MIN(R->used, r->used));
                                
                                result = (cmp == RLC_NE ? 0 : 1);

                                if (R->used != r->used) {
                                    result = 0;
                                }

                                if (ec_is_infty(p)) {
                                    result = 0;
                                }
                            }
                        }
                    }
    RLC_CATCH_ANY {
            RLC_THROW(ERR_CAUGHT);
        }
        RLC_FINALLY {
            bn_free(n);
            bn_free(e);
            bn_free(v);
            bn_free(k);
            ec_free(p);
        }
    return result;
}

// 预先计算好公钥的作为参数，直接进行验证签名操作
int cp_ecs_sm2_ver_q(bn_t r, bn_t s, uint8_t *msg, int msg_len, int msg_hash, ec_t q) {
    bn_t n, t, e, R, lamb, tmpx, tmpy;
    ec_t p;
    uint8_t tmp2[96], lamb_bin[32];
    uint8_t h[RLC_MD_LEN];
    int cmp, result = 0;

    bn_null(n);
    bn_null(t);
    bn_null(e);
    bn_null(R);
    bn_null(lamb);
    bn_null(tmpx);
    bn_null(tmpy);

    ec_null(p);

    RLC_TRY {
                        bn_new(n);
                        bn_new(e);
                        bn_new(R);
                        bn_new(t);
                        bn_new(lamb);
                        bn_new(tmpx);
                        bn_new(tmpy);

                        ec_new(p);

                        ec_curve_get_ord(n);

                        // 标准验签
                        if (bn_sign(r) == RLC_POS && bn_sign(s) == RLC_POS &&
                            !bn_is_zero(r) && !bn_is_zero(s) && ec_on_curve(q)) {
                            // 1. 检验r,s\in[1, n-1]是否成立
                            if (bn_cmp(r, n) == RLC_LT && bn_cmp(s, n) == RLC_LT) {
                                // 2. 计算e=Hash(M)
                                if (!msg_hash) {
                                    // md_map(h, msg, msg_len);
                                    sm3_digest(msg,msg_len,h);
                                    msg = h;
                                    msg_len = RLC_MD_LEN;
                                }
                                if (8 * msg_len > bn_bits(n)) {
                                    msg_len = RLC_CEIL(bn_bits(n), 8);
                                    bn_read_bin(e, msg, msg_len);
                                    bn_rsh(e, e, 8 * msg_len - bn_bits(n));
                                } else {
                                    bn_read_bin(e, msg, msg_len);
                                }

                                // 3. R = (e + x) mod n, (x,y) = [t]P+[s]G, t = r + s
                                bn_add(t, r, s);
                                bn_mod(t, t, n);
                                ec_mul_sim_gen(p, s, q, t);
                                ec_get_x(R, p);
                                bn_mod(R, R, n);
                                bn_add(R, R, e);  // R = (e + x)
                                bn_mod(R, R, n);

                                // 4. 比较R和r是否相等
                                cmp = dv_cmp_const(R->dp, r->dp, RLC_MIN(R->used, r->used));
                                result = (cmp == RLC_NE ? 0 : 1);

                                if (R->used != r->used) {
                                    result = 0;
                                }

                                if (ec_is_infty(p)) {
                                    result = 0;
                                }
                            }
                        }
                    }
    RLC_CATCH_ANY {
            RLC_THROW(ERR_CAUGHT);
        }
        RLC_FINALLY {
            bn_free(n);
            bn_free(e);
            bn_free(v);
            bn_free(k);
            ec_free(p);
        }
    return result;
}


int cp_ecs_sm2_enc(ec_t PA,uint8_t* in,unsigned int inlen,SM2_CIPHERTEXT *out){
    uint8_t x2y2[64];
    SM3_CTX sm3_ctx;
    int ret=RLC_ERR;
	if (!(SM2_MIN_PLAINTEXT_SIZE <= inlen && inlen <= SM2_MAX_PLAINTEXT_SIZE)) {
		error_print();
		goto end;
	}

	// sm2_jacobian_point_from_bytes(P, (uint8_t *)&key->public_key);

	// S = h * P, check S != O
	// for sm2 curve, h == 1 and S == P
	// SM2_POINT can not present point at infinity, do do nothing here

    bn_t k, n;
    ep_t C1, kP;
    bn_null(k);
    bn_new(k);
    bn_null(n);
    bn_new(n);
    ep_null(C1);
    ep_new(C1);
    ep_null(kP);
    ep_new(kP);
    ec_curve_get_ord(n);
retry:
	// rand k in [1, n - 1]
	do {
		bn_rand_mod(k, n);
        #if TEST_ECS
            uint8_t k_s[]="4C62EEFD6ECFC2B95B92FD6C3D9575148AFA17425546D49018E5388D49DD7B4F";
            bn_read_str(k,k_s,strlen(k_s),16);
            printf("k:\n");
            bn_print(k);
        #endif
	} while (bn_is_zero(k));	//sm2_bn_print(stderr, 0, 4, "k", k);

	// output C1 = k * G = (x1, y1)
	// sm2_jacobian_point_mul_generator(C1, k);
	// sm2_jacobian_point_to_bytes(C1, (uint8_t *)&out->point);
    ep_mul_gen(C1, k);
    sm2_jacobian_point_to_bytes(C1, (uint8_t *)&out->point);
    // ep_write_bin((uint8_t *)&out->point, 64, C1, 0);
    
	// k * P = (x2, y2)
	// sm2_jacobian_point_mul(kP, k, P);
	// sm2_jacobian_point_to_bytes(kP, x2y2);
    ep_mul(kP,PA, k);
    sm2_jacobian_point_to_bytes(kP, x2y2);
    // ep_write_bin(x2y2, 64, kP, 0);

	// t = KDF(x2 || y2, inlen)
	sm2_kdf(x2y2, 64, inlen, out->ciphertext);

	// if t is all zero, retry
	if (all_zero(out->ciphertext, inlen)) {
		goto retry;
	}

	// output C2 = M xor t
	gmssl_memxor(out->ciphertext, out->ciphertext, in, inlen);
	out->ciphertext_size = (uint32_t)inlen;

	// output C3 = Hash(x2 || m || y2)
	sm3_init(&sm3_ctx);
	sm3_update(&sm3_ctx, x2y2, 32);
	sm3_update(&sm3_ctx, in, inlen);
	sm3_update(&sm3_ctx, x2y2 + 32, 32);
	sm3_finish(&sm3_ctx, out->hash);
    ret=RLC_OK;

end:
    bn_free(k);
    bn_free(n);
    ep_free(C1);
    ep_free(kP);

	return ret;
}

int cp_ecs_sm2_dec(bn_t key, const SM2_CIPHERTEXT *in, uint8_t *out, size_t *outlen)
{
	int ret = RLC_ERR;
	// SM2_BN d;
	// SM2_JACOBIAN_POINT _C1, *C1 = &_C1;
	uint8_t x2y2[64];
	SM3_CTX sm3_ctx;
	uint8_t hash[32];

    ep_t C1;

    ep_null(C1);
    ep_new(C1);

	// check C1 is on sm2 curve
	// sm2_jacobian_point_from_bytes(C1, (uint8_t *)&in->point);
	// if (!sm2_jacobian_point_is_on_curve(C1)) {
	// 	error_print();
	// 	return -1;
	// }
    // ep_read_bin(C1, (uint8_t *)&in->point, 64);
	
    sm2_jacobian_point_from_bytes(C1, (uint8_t *)&in->point);
    if (!ep_on_curve(C1)) {
    	error_print();
    	goto end;
    }

	// check if S = h * C1 is point at infinity
	// this will not happen, as SM2_POINT can not present point at infinity

	// d * C1 = (x2, y2)
    ep_mul(C1, C1, key);
	// sm2_bn_from_bytes(d, key->private_key);
	// sm2_jacobian_point_mul(C1, d, C1);

	// t = KDF(x2 || y2, klen) and check t is not all zeros
	sm2_jacobian_point_to_bytes(C1, x2y2);

	sm2_kdf(x2y2, 64, in->ciphertext_size, out);
	if (all_zero(out, in->ciphertext_size)) {
		error_print();
		goto end;
	}

	// M = C2 xor t
	gmssl_memxor(out, out, in->ciphertext, in->ciphertext_size);
	*outlen = in->ciphertext_size;

	// u = Hash(x2 || M || y2)
	sm3_init(&sm3_ctx);
	sm3_update(&sm3_ctx, x2y2, 32);
	sm3_update(&sm3_ctx, out, in->ciphertext_size);
	sm3_update(&sm3_ctx, x2y2 + 32, 32);
	sm3_finish(&sm3_ctx, hash);

	// check if u == C3
	if (memcmp(in->hash, hash, sizeof(hash)) != 0) {
		error_print();
		goto end;
	}
	ret = RLC_OK;

end:
    ep_free(C1);
	return ret;
}

