/**
 * @file
 *
 * Mask white-box implementation of the SM2 protocol.
 *
 * @ingroup wb
 */

#include "relic.h"
/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

int wb_mask_ecdsa_genT(ec_t T1[256], bn_t T2[256], bn_t T3[256], ec_t g1, bn_t k[256], bn_t u, bn_t d_inv) {
    int result = RLC_OK;
    bn_t n;
    bn_null(n);
    bn_new(n);
    ep_curve_get_ord(n);
    RLC_TRY {
                        for (int i = 0; i < 256; ++i) {
                            // gen T1
                            ec_mul_gen(T1[i], k[i]);

                            // gen T2
                            bn_mul(T2[i], k[i], u);
                            bn_mod(T2[i], T2[i], n);

                            // gen T3
                            bn_mul(T3[i], k[i], d_inv);
                            bn_mod(T3[i], T3[i], n);
                        }
                        // g1 = [u^-1]G
                        bn_mod_inv(u, u, n);
                        ec_mul_gen(g1, u);
    }
    RLC_CATCH_ANY {
            result = RLC_ERR;
        }
        RLC_FINALLY {
        }

    return result;
}

// e = hash(m)
int wb_mask_ecdsa_sig_with_hash(bn_t r, bn_t s, bn_t e, ec_t T1[256], bn_t T2[256], bn_t T3[256]) {
    bn_t n;
    bn_t s1, s2;
    ec_t kG;
    int result = RLC_OK;
    uint8_t e_bin[32];

    bn_null(n);
    bn_null(k);
    bn_null(s1);
    bn_null(s2);
    ec_null(kG);

    RLC_TRY {
                        bn_new(n);
                        bn_new(s1);
                        bn_new(s2);
                        ec_new(kG);

                        bn_set_dig(s1, 0);
                        bn_set_dig(s2, 0);

                        ec_curve_get_ord(n);

                        // 1. write e in bytes
                        bn_write_bin(e_bin, 32, e);

                        // 2. (x1, y1) = [k]G, r = x1 mod n
                        ec_set_infty(kG);
                        for (int i = 0; i < 32; ++i) {
                            for (int j = 0; j < 8; ++j) {
                                if ((e_bin[i] >> j) & 1){
                                    ec_add(kG, kG, T1[i*8+j]);
                                    bn_add(s1, s1, T2[i*8+j]);
                                    bn_mod(s1, s1, n);
                                    bn_add(s2, s2, T3[i*8+j]);
                                    bn_mod(s2, s2, n);
                                }
                            }
                        }
                        ec_norm(kG, kG);
                        ec_get_x(r, kG);
                        bn_mod(r, r, n);

                        // 3. s = s1^-1*e + s2^-1*r
                        bn_mod_inv(s1, s1, n);
                        bn_mul(s1, s1, e);
                        bn_mod(s1, s1, n);
                        bn_mod_inv(s2, s2, n);
                        bn_mul(s2, s2, r);
                        bn_mod(s2, s2, n);
                        bn_add(s, s1, s2);
                        bn_mod(s, s, n);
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

int wb_mask_ecdsa_sig(bn_t r, bn_t s, uint8_t *msg, int len, int hash, ec_t T1[256], bn_t T2[256], bn_t T3[256]) {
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
                        wb_mask_ecdsa_sig_with_hash(r, s, e, T1, T2, T3);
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

int wb_mask_ecdsa_ver(bn_t r, bn_t s, uint8_t *msg, int len, int hash, ec_t q, ec_t g1) {
    bn_t n, k, e, v;
    ec_t p;
    uint8_t h[RLC_MD_LEN];
    int cmp, result = 0;

    bn_null(n);
    bn_null(k);
    bn_null(e);
    bn_null(v);
    ec_null(p);

    RLC_TRY {
                        bn_new(n);
                        bn_new(e);
                        bn_new(v);
                        bn_new(k);
                        ec_new(p);

                        ec_curve_get_ord(n);

                        if (bn_sign(r) == RLC_POS && bn_sign(s) == RLC_POS &&
                            !bn_is_zero(r) && !bn_is_zero(s) && ec_on_curve(q) && ec_on_curve(g1)) {
                            if (bn_cmp(r, n) == RLC_LT && bn_cmp(s, n) == RLC_LT) {
                                bn_mod_inv(k, s, n);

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

                                bn_mul(e, e, k);
                                bn_mod(e, e, n);
                                bn_mul(v, r, k);
                                bn_mod(v, v, n);

                                // p = [e]G + [v]q
                                // ec_mul_sim_gen(p, e, q, v);
                                // p = [e]G' + [v]q
                                ec_mul_sim(p, g1, e, q, v);

                                ec_get_x(v, p);

                                bn_mod(v, v, n);

                                cmp = dv_cmp_const(v->dp, r->dp, RLC_MIN(v->used, r->used));
                                result = (cmp == RLC_NE ? 0 : 1);

                                if (v->used != r->used) {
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
