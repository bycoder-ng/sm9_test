/*
 *  Copyright 2014-2022 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */
/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2009 RELIC Authors
 *
 * This file is part of RELIC. RELIC is legal property of its developers,
 * whose names are not listed here. Please refer to the COPYRIGHT file
 * for contact information.
 *
 * RELIC is free software; you can redistribute it and/or modify it under the
 * terms of the version 2.1 (or later) of the GNU Lesser General Public License
 * as published by the Free Software Foundation; or version 2.0 of the Apache
 * License as published by the Apache Software Foundation. See the LICENSE files
 * for more details.
 *
 * RELIC is distributed in the hope that it will be useful, but WITHOUT ANY
 * WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
 * A PARTICULAR PURPOSE. See the LICENSE files for more details.
 *
 * You should have received a copy of the GNU Lesser General Public or the
 * Apache License along with RELIC. If not, see <https://www.gnu.org/licenses/>
 * or <https://www.apache.org/licenses/>.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "relic.h"
#include "gmssl/error.h"
#include "debug.h"
#include <malloc.h>
#include <sys/times.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <sys/types.h>
#include <sys/wait.h>

#define MAX_COUNT 10000
fp12_t T11[256], T12[256];
ep_t T2[256], dsA1, dsA2;
SM9_SIGNATURE signature[MAX_COUNT];
SM9_SIGN_CTX ctx;

void run_sign(int pid, size_t start, size_t end)
{
    uint8_t data[20] = {0x43, 0x68, 0x69, 0x6E, 0x65, 0x73, 0x65, 0x20, 0x49, 0x42, 0x53, 0x20, 0x73, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64};
    int data_len = 20;
    // printf("pid %d run [%d, %d]\n", pid, start, end);
#if 1
    for (size_t i = start; i < end; i++)
    {
        wb_dobule_sm9_do_sign(T11, T12, T2, dsA1, dsA2, &ctx.sm3_ctx, data, data_len, &signature[i]);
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
    printf(" wb_sm9_do_sign %d processes do %d jobs in %.2f seconds, per second do %.2f times\n", num_processes, num_run, total_time, num_run/total_time);
    return 0;
}

int test_wb_sm9_sign_and_ver(){
    const char *id = "Alice";
    // data = "Chinese IBS standard"
    uint8_t data[20] = {0x43, 0x68, 0x69, 0x6E, 0x65, 0x73, 0x65, 0x20, 0x49, 0x42, 0x53, 0x20, 0x73, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64};
    int idlen = 5;
    int datalen = 20;
    int j = 1;

    SM9_SIGN_KEY sign_key;
    SM9_SIGN_MASTER_KEY sign_master;

    sm9_sign_user_key_init(&sign_key);
    sm9_sign_master_key_init(&sign_master);
    
	for (size_t i = 0; i < MAX_COUNT; i++)
    {
        bn_null(signature[i].h);
        bn_new(signature[i].h);
        ep_null(signature[i].S);
        ep_new(signature[i].S);
    }
    
    //const char *id = "Alice";

    uint8_t sig[104];
    size_t siglen;

    // 根据ks生成用户的签名密钥
    sm9_sign_master_key_extract_key(&sign_master, (char *)id, idlen, &sign_key);
    
    // 生成查找表
    for (size_t i = 0; i < 256; i++)
    {
        fp12_null(T11[i])
        fp12_new(T11[i]);
        fp12_null(T11[i])
        fp12_new(T12[i]);
        ep_null(T2[i]);
        ep_new(T2[i]);
    }
    ep_null(dsA1);
    ep_new(dsA1);
    ep_null(dsA2);
    ep_new(dsA2);
    // PERFORMANCE_TEST_2("wb_sm9_genT", wb_sm9_genT(T1,T2,T3,T4,&sign_key));
    wb_double_sm9_genT(T11, T12, T2, dsA1, dsA2, &sign_key);

    sm9_sign_init(&ctx);                  // sm3.update(0x02)
    // sm9_sign_update(&ctx, data, datalen);  // sm3.update(M)
    // wb_sm9_sign_finish(&ctx, T1, T2, T4, sig, &siglen);

    printf("test_multiprocess_wb_sm9: \n");
    int num_run = 2000;
    test_processes_new(num_run, 1, run_sign);
    test_processes_new(num_run, 2, run_sign);
    test_processes_new(num_run, 4, run_sign);
    test_processes_new(num_run, 8, run_sign);
    test_processes_new(num_run, 12,run_sign);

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

#include <stdint.h>
#include <getopt.h>
int main(int argc, char *argv[]) {

    if (core_init() != RLC_OK) {
        core_clean();
        return 1;
    }

    if (pc_param_set_any() != RLC_OK) {
        RLC_THROW(ERR_NO_CURVE);
        core_clean();
        return 0;
    }

    test_wb_sm9_sign_and_ver();

    core_clean();

    return 0;
}

