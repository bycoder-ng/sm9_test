#include <stdio.h>
#include "relic.h"
#include <omp.h>

static int bench_ecs_sm2_gen_multithreads(int thread_num) {
    int code = RLC_ERR;
    bn_t ms, d, r, s;
    ec_t Ppub, WA;
    uint8_t m[5] = { 0, 1, 2, 3, 4 }, h[RLC_MD_LEN];
    uint8_t HA[32] = {0x00, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0xa0};
    bn_null(ms);
    bn_null(d);
    bn_null(r);
    bn_null(s);
    ec_null(Ppub);
    ec_null(WA);

    bn_new(ms);
    bn_new(d);
    bn_new(r);
    bn_new(s);
    ec_new(Ppub);
    ec_new(WA);

#if 1
    // 多线程测试
    double begin,end;
    size_t count = 10000;

    // 签名性能测试
    begin = omp_get_wtime();
    // 生成公私钥
    cp_ecs_sm2_master_gen(ms, Ppub);

#pragma omp parallel for num_threads(thread_num)
    for(int i = 0; i < count;i++){
        cp_ecs_sm2_user_gen(d, HA, 32, 0, WA, ms);
    }
    end = omp_get_wtime();
    printf("gen - %d threads: run %d times, , total time: %f s, per second run %f tims\n", \
			thread_num, count, (end-begin), count/(end-begin));
#endif
           

    end:
    bn_free(d);
    bn_free(r);
    bn_free(s);
    ec_free(q);
    return 0;
}

static int bench_ecs_sm2_sign_multithreads(int thread_num) {
    int code = RLC_ERR;
    size_t count = 5000;
    bn_t d, r[count], s[count], e;
    ec_t q;
    uint8_t m[5] = { 0, 1, 2, 3, 4 }, h[RLC_MD_LEN];

    bn_null(d);
    bn_null(r);
    bn_null(s);
    ec_null(q);

    bn_new(d);
//
//    bn_new(r);
//    bn_new(s);
    bn_new(e);
    ec_new(q);


    // 生成公私钥
    cp_sm2_gen(d, q);
    bn_rand_mod(e, d);
    // 签名

#if 1
    // 多线程测试
    double begin,end;
    
    for (int i = 0; i < count; ++i) {
        bn_new(r[i]);
        bn_new(s[i]);
    }
    // 签名性能测试
    begin = omp_get_wtime();
#pragma omp parallel for num_threads(thread_num)
    for(int i = 0; i < count;i++){
        cp_sm2_sig(r[i], s[i], m, sizeof(m), 1, d);
    }
    end = omp_get_wtime();
    printf("sign - %d threads: run %d times, , total time: %f s, per second run %f tims\n", \
			thread_num, count, (end-begin), count/(end-begin));
#endif

    end:
    bn_free(d);
    bn_free(r);
    bn_free(s);
    ec_free(q);
    return 0;
}
static int bench_ecs_sm2_very_multithreads(int thread_num) {

    int code = RLC_ERR;
    bn_t ms, d, r, s;
    ec_t Ppub, WA;
    uint8_t m[5] = { 0, 1, 2, 3, 4 }, h[RLC_MD_LEN];
    uint8_t HA[32] = {0x00, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0xa0};
    bn_null(ms);
    bn_null(d);
    bn_null(r);
    bn_null(s);
    ec_null(Ppub);
    ec_null(WA);

    bn_new(ms);
    bn_new(d);
    bn_new(r);
    bn_new(s);
    ec_new(Ppub);
    ec_new(WA);

    // 生成公私钥
    cp_ecs_sm2_master_gen(ms, Ppub);
    cp_ecs_sm2_user_gen(d, HA, 32, 0, WA, ms);
    cp_ecs_sm2_sig(r, s, m, sizeof(m), 0, d);
#if 1
    // 多线程测试
    double begin,end;
    size_t count = 1000;

    // 签名性能测试
    begin = omp_get_wtime();
#pragma omp parallel for num_threads(thread_num)
    for(int i = 0; i < count;i++){
        cp_ecs_sm2_ver(r, s, m, sizeof(m), 0, HA, 32, 0, Ppub, WA);
    }
    end = omp_get_wtime();
    printf("very - %d threads: run %d times, , total time: %f s, per second run %f tims\n", \
			thread_num, count, (end-begin), count/(end-begin));
#endif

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
    if(ec_param_set_any() != RLC_OK){
        printf("参数set失败！\n");
        core_clean();
        return 1;
    }

    //    bench_ecs_sm2_gen_multithreads(1);
//    bench_ecs_sm2_gen_multithreads(2);
//    bench_ecs_sm2_gen_multithreads(4);
//    bench_ecs_sm2_gen_multithreads(8);
//    bench_ecs_sm2_gen_multithreads(12);
//    bench_ecs_sm2_gen_multithreads(16);
    bench_ecs_sm2_sign_multithreads(4);
    bench_ecs_sm2_sign_multithreads(2);
    bench_ecs_sm2_sign_multithreads(4);
    bench_ecs_sm2_sign_multithreads(8);
    bench_ecs_sm2_sign_multithreads(12);
    bench_ecs_sm2_sign_multithreads(16);
    bench_ecs_sm2_very_multithreads(1);
    bench_ecs_sm2_very_multithreads(2);
    bench_ecs_sm2_very_multithreads(4);
    bench_ecs_sm2_very_multithreads(8);
    bench_ecs_sm2_very_multithreads(12);
    bench_ecs_sm2_very_multithreads(16);
    return 0;
}
