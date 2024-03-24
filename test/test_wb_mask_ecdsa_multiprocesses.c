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
#include "sm9.h"
#include <time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/
#define MAX_COUNT 10000
ec_t T1[256];
bn_t T2[256], T3[256];
bn_t r_arr[MAX_COUNT], s_arr[MAX_COUNT], e_t;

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
                        // PERFORMANCE_TEST_1("wb_mask_ecdsa_sig_with_hash", wb_mask_ecdsa_sig_with_hash(r, s, e, T1, T2, T3), 3000);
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


void run_sign(int pid, size_t start, size_t end)
{
    // printf("pid %d run [%d, %d]\n", pid, start, end);
#if 1
    for (size_t i = start; i < end; i++)
    {
        wb_mask_ecdsa_sig_with_hash(r_arr[i], s_arr[i], e_t, T1, T2, T3);
    }
#endif
    // 打印调试信息
    // printf("process-%d do %d jobs\n", pid, end-start);
    exit(100+pid);
}

// num_run: 运行总次数
// num_processes：进程数
// run：测试的函数，其中接受参数pid，start，end分别为子进程标识pid，测试范围[start, end)
int test_processes_new(int num_run, int num_processes, void (*run)(int, size_t, size_t)){

    // 计算每个线程需要完成的工作量
    size_t process_do_num = num_run / num_processes + 1;

    int status, i;
    pid_t pid[num_processes], retpid;

    struct timeval t0, t1;

    gettimeofday(&t0, NULL);

    for (i = 0; i < num_processes; i++)
    {
        if ((pid[i] = fork()) == 0)
        {
            // 计算每个子进程分配到的任务区间
            size_t start = i * process_do_num;
            size_t end = start + process_do_num;
            if(end > num_run) {
                end = num_run;
            }
            run(i, start, end);
        }
    }

    // 进程同步
    i = 0;
    while ((retpid = waitpid(pid[i++], &status, 0)) > 0)
    {
        if (WIFEXITED(status)){
            // 打印调试信息
            // printf("child %d terminated normally with exit status=%d\n", retpid, WEXITSTATUS(status));
        }else{
            printf("child %d terminated abnormally\n", retpid);
        }
    }
    gettimeofday(&t1, NULL);
    float total_time = t1.tv_sec - t0.tv_sec + 1E-6 * (t1.tv_usec - t0.tv_usec);
    printf("%d processes do %d jobs in %.2f seconds, per second do %.2f times\n", num_processes, num_run, total_time, num_run/total_time);
    return 0;
}

// int main(int argc, char *argv[]) {
//     if (core_init() != RLC_OK) {
//         core_clean();
//         return 1;
//     }

//     if (pc_param_set_any() != RLC_OK) {
//         RLC_THROW(ERR_NO_CURVE);
//         core_clean();
//         return 0;
//     }

//     sm9_init();

//     init_pairing_input();  

//     printf("test_multiprocess_pairing: \n");
//     int num_run = 2000;
//     test_processes_new(num_run, 1, run_pairing);
//     test_processes_new(num_run, 2, run_pairing);
//     test_processes_new(num_run, 4, run_pairing);
//     test_processes_new(num_run, 8, run_pairing);
//     test_processes_new(num_run, 12,run_pairing);

//     core_clean();

//     return 0;
// }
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
    bn_t k[256];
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
    // PERFORMANCE_TEST_1("wb_mask_ecdsa_genT", wb_mask_ecdsa_genT(T1, T2, T3, g1, k, u, d_inv), 100);
    
    // 多进程测试
#if 1
    for (size_t i = 0; i < MAX_COUNT; i++)
    {
        bn_null(r_arr[i]);
        bn_null(s_arr[i]);
        bn_new(r_arr[i]);
        bn_new(s_arr[i]);
    }
    bn_null(e_t);
    bn_new(e_t);
    bn_read_bin(e_t, hash, sizeof(hash));
    
    int num_run = 10000;
    test_processes_new(num_run, 1, run_sign);
    test_processes_new(num_run, 2, run_sign);
    test_processes_new(num_run, 4, run_sign);
    test_processes_new(num_run, 8, run_sign);
    test_processes_new(num_run, 12,run_sign);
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