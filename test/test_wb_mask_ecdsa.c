/**
 * @file
 *
 * Mask white-box implementation of the SM2 protocol.
 *
 * @ingroup wb
 */

#include "relic.h"
#include "debug.h"
#include <pthread.h>
#include <omp.h>

int main(void) {
    // 为参数分配空间
    if (core_init() != RLC_OK) {
        printf("参数init失败！\n");
        core_clean();
        return 1;
    }

    // 为参数设置具体的值
    ep_param_set(NIST_P256);

    int code = RLC_ERR;
    bn_t d, r, s, u, d_inv, n;
    ec_t q, g1;
    uint8_t m[5] = { 0, 1, 2, 3, 4 }, h[RLC_MD_LEN];
    ec_t T1[256];
    bn_t T2[256], T3[256], k[256];
    uint8_t hash[32] = {
            0xbd,  0xff,  0xd7,  0xef,  0x85,  0x4a,  0xcc,  0x2a,  0xf8,  0x1b,  0xe6,  0x51,  0xc4,  0xec,  0xb0,  0x4e,
            0x61,  0x13,  0x64,  0xec,  0x3,  0x34,  0xf8,  0x74,  0x6b,  0x45,  0xf6,  0xdf,  0x2a,  0x8d,  0xa2,  0xb3
    };

    bn_null(d);
    bn_null(r);
    bn_null(s);
    bn_null(u);
    bn_null(d_inv);
    bn_null(n);
    ec_null(q);
    ec_null(g1);

    bn_new(d);
    bn_new(r);
    bn_new(s);
    bn_new(u);
    bn_new(d_inv);
    bn_new(n);
    ec_new(q);
    ec_new(g1);

    for (int i = 0; i < 256; ++i) {
        ec_null(T1[i]);
        bn_null(T2[i]);
        bn_null(T3[i]);
        ec_new(T1[i]);
        bn_new(T2[i]);
        bn_new(T3[i]);
    }

    ep_curve_get_ord(n);

    // 生成公私钥
    cp_ecdsa_gen(d, q);

    // 计算d_inv
    bn_mod_inv(d_inv, d, n);

    // 生成k[256]和u
    for (int i = 0; i < 256; ++i) {
        bn_rand_mod(k[i], n);
    }
    bn_rand_mod(u, n);

    // 生成T1，T2，T3，g1=[u^-1]G
    wb_mask_ecdsa_genT(T1, T2, T3, g1, k, u, d_inv);
    PERFORMANCE_TEST_1("wb_mask_ecdsa_genT", wb_mask_ecdsa_genT(T1, T2, T3, g1, k, u, d_inv), 100);
    
    // 多线程测试
#if 0
    size_t count = 6000;
    size_t threads[] = {1, 2, 4, 8};
    size_t len_threads = 4;
    bn_t rs[count], ss[count], e;
    for (size_t i = 0; i < count; i++)
    {
        bn_null(rs[i]);
        bn_null(ss[i]);
        bn_new(rs[i]);
        bn_new(ss[i]);
    }
    bn_null(e);
    bn_new(e);
    bn_read_bin(e, hash, sizeof(hash));

    double begin, end;
    for (size_t num_thread = 0; num_thread < len_threads; num_thread++)
    {
        begin = omp_get_wtime();
        #pragma omp parallel for num_threads(threads[num_thread])
        for (size_t i = 0; i < count; i++)
        {
            wb_mask_ecdsa_sig_with_hash(rs[i], ss[i], e, T1, T2, T3);
        }
        end = omp_get_wtime();
        // printf("begin: %.2f, end: %.2f\n", begin, end);
        printf("wb_mask_ecdsa_sig_with_hash threads num %d: run %d times in %.2f s, per second run %.2f times, each takes %.2f s\n", \
            threads[num_thread], count, 1.0*(end-begin), 1.0*count/(end-begin), 1.0*(end-begin)/count);
    }
#endif

    // 签名
    if(wb_mask_ecdsa_sig(r, s, hash, sizeof(hash), 1, T1, T2, T3) != RLC_OK){
        printf("签名过程出错！\n");
        core_clean();
        return 1;
    }
    
    if(wb_mask_ecdsa_ver(r, s, hash, sizeof(hash), 1, q, g1) == 1){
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