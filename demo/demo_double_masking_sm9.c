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


int demo_double_masking_sm9_sign_and_ver(){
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

    SM9_SIGN_CTX ctx;
    //const char *id = "Alice";

    uint8_t sig[104];
    size_t siglen;

    // 根据ks生成用户的签名密钥
    sm9_sign_master_key_extract_key(&sign_master, (char *)id, idlen, &sign_key);
    
    // 生成查找表
    fp12_t T11[256], T12[256], T3[256];
    ep_t T2[256], T4[256], dsA1, dsA2;
    for (size_t i = 0; i < 256; i++)
    {
        fp12_null(T11[i])
        fp12_new(T11[i]);
        fp12_null(T12[i])
        fp12_new(T12[i]);
        fp12_null(T3[i])
        fp12_new(T3[i]);
        ep_null(T2[i]);
        ep_new(T2[i]);
        ep_null(T4[i]);
        ep_new(T4[i]);
    }

    ep_null(dsA1);
    ep_new(dsA1);
    ep_null(dsA2);
    ep_new(dsA2);
    
    wb_double_sm9_genT(T11, T12, T2, dsA1, dsA2, &sign_key);

#if 1
    SM9_SIGN_CTX ctx2;
    sm9_sign_init(&ctx2);                  // sm3.update(0x02)
    sm9_sign_update(&ctx2,data, datalen);  // sm3.update(M)
    sm9_sign_finish(&ctx2, &sign_key, NULL, sig, &siglen);
    format_bytes(stdout, 0, 0, "signature", sig, siglen);
#endif

    sm9_sign_init(&ctx);                  // sm3.update(0x02)
    sm9_sign_update(&ctx, data, datalen);  // sm3.update(M)
    wb_double_sm9_sign_finish(&ctx, T11, T12, T2, dsA1, dsA2, sig, &siglen);
    // wb_sm9_sign_finish(&ctx, T1, T2, T4, sig, &siglen);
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

    // 参数设置
    ep_param_set(SM9_P256);
    ep2_curve_set_twist(RLC_EP_MTYPE);

    demo_double_masking_sm9_sign_and_ver();

    core_clean();

    return 0;
}

