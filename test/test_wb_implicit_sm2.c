/**
 * @file
 *
 * Implementation of the SM2 protocol.
 *
 * @ingroup cp
 */

#include "relic.h"

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/
#define PRINT_LOG 0
#define TRUE 1
#define FALSE 0
#define mat_size 4

void GFLinearSolver(bn_t coeff[mat_size][mat_size + 1], const bn_t p){
    bn_t inv, tmp;

    bn_null(inv);
    bn_null(tmp);

    bn_new(inv);
    bn_new(tmp);

    bn_mod_inv(inv, coeff[mat_size - 1][mat_size - 1], p);
    bn_mul(coeff[mat_size - 1][mat_size], coeff[mat_size - 1][mat_size], inv);
    bn_mod(coeff[mat_size - 1][mat_size], coeff[mat_size - 1][mat_size], p);
    for (int i = mat_size - 2; i >= 0; --i){
        for (int j = i + 1; j < mat_size; ++j)
            // mpz_submul(coeff[i][mat_size], coeff[i][j], coeff[j][mat_size]);
        {
            bn_mul(tmp, coeff[i][j], coeff[j][mat_size]);
            bn_mod(tmp, tmp, p);
            bn_sub(coeff[i][mat_size], coeff[i][mat_size], tmp);
            bn_mod(coeff[i][mat_size], coeff[i][mat_size], p);
        }
        bn_mod_inv(inv, coeff[i][i], p);
        bn_mul(coeff[i][mat_size], coeff[i][mat_size], inv);
        bn_mod(coeff[i][mat_size], coeff[i][mat_size], p);
    }

    bn_free(inv);
    bn_free(tmp);
}

void GaussElim(bn_t coeff[mat_size][mat_size + 1], const bn_t p){
    bn_t tmp, scale, inv;

    bn_null(tmp);
    bn_null(scale);
    bn_null(inv);

    bn_new(tmp);
    bn_new(scale);
    bn_new(inv);

    int target = 0;
    for (int k = 0; k < mat_size - 1; ++k){
        for (int i = k + 1; i < mat_size; ++i){
            target = k;
            while (target < mat_size){
                if (bn_cmp_dig(coeff[target][k], 0))
                    break;
                target++;
            }
            if (target == mat_size)
                break;
            if (target != k)
                for (int i = 0; i < mat_size+1; ++i)
                {
                   // mpz_swap(coeff[k][i], coeff[target][i]);
                    bn_copy(tmp, coeff[k][i]);
                    bn_copy(coeff[k][i], coeff[target][i]);
                    bn_copy(coeff[target][i], tmp);
                }

            bn_mod_inv(inv, coeff[k][k], p);
            bn_mul(scale, coeff[i][k], inv);
            bn_mod(scale, scale, p);
            for (int j = k + 1; j < mat_size + 1; ++j){
                // mpz_submul(coeff[i][j], scale, coeff[k][j]);
                bn_mul(tmp, scale, coeff[k][j]);
                bn_mod(tmp, tmp, p);
                bn_sub(coeff[i][j], coeff[i][j], tmp);
                bn_mod(coeff[i][j], coeff[i][j], p);
            }
        }
    }
    GFLinearSolver(coeff, p);
}

void CoeffCal(bn_t coeff[mat_size][mat_size+1], const uint8_t *coeff_sr, const bn_t *var_in, int len_in, int len_out, int coeff_amount, bn_t modulus, int init_pos, int opt, int base, int hdeg, int len_mnml_base){

    bn_t scale, tmp;
    bn_t mnml_base[51];

    bn_null(scale);
    bn_null(tmp);

    bn_new(scale);
    bn_new(tmp);

    for (int i = 0; i < 51; ++i) {
        bn_null(mnml_base[i]);
        bn_new(mnml_base[i]);
    }

    // 如果阶等于1
    if(hdeg == 1){
        for (int eq_num = 0; eq_num < len_out; ++eq_num){  // eq_num和len_out相等，即方程数量和输出变量相同
            int count = 0;
            int start_pos = init_pos + eq_num * coeff_amount;  // 系数开始位置

            // 常数项
            // 阶为0的常数项
            bn_read_bin(scale, coeff_sr + (start_pos + count) * 32, 32);
            bn_mod(coeff[eq_num][mat_size], scale, modulus);
            count ++;
            // 阶为1的常数项
            for (int i = 0; i < len_in; ++i){
                bn_read_bin(scale, coeff_sr + (start_pos + count) * 32, 32);
                bn_mul(tmp, var_in[i], scale);
                bn_mod(tmp, tmp, modulus);
                bn_add(coeff[eq_num][mat_size], coeff[eq_num][mat_size], tmp);
                bn_mod(coeff[eq_num][mat_size], coeff[eq_num][mat_size], modulus);
                count ++;
            }
            bn_neg(coeff[eq_num][mat_size], coeff[eq_num][mat_size]);
            // 计算输出变量的系数
            for (int l = 0; l < len_out; ++l){
                bn_read_bin(scale, coeff_sr + (start_pos + count) * 32, 32);
                bn_mod(coeff[eq_num][l], scale, modulus);
                count ++;
            }
        }
        return;
    }

    // 如果阶大于1
    bn_set_dig(mnml_base[0], 1);
    for (int i = 0; i < len_in; ++i)
        bn_copy(mnml_base[i + 1], var_in[i]);
    // 指的是mnml_base中的位置
    int left = 1;
    int right = len_in;
    // 记录下一个可存放的位置
    int idx = right + 1;
    int iterator[len_in];

    for (int i = 0; i < len_in; ++i)
        iterator[i] = 1;

    // 生成由输入变量组成，阶为deg的单项式
    for (int deg = 2; deg < hdeg; ++deg){
        for (int i = 0; i < len_in - opt; ++i){
            // 将var_in[i]乘上mnml_base[left:right]
            for (int j = left; j <= right; ++j){
                bn_mul(mnml_base[idx], var_in[i], mnml_base[j]);
                bn_mod(mnml_base[idx], mnml_base[idx], modulus);
                idx++;
            }
            left += iterator[i];
            unsigned int res = 0;
            for(int j = i; j < len_in; j++)
                res += iterator[j];
            iterator[i] = res;
        }
        iterator[len_in - 1] = 1 - opt;
        left = right + 1;
        right = idx - 1;
    }

    for (int eq_num = 0; eq_num < len_out; ++eq_num){  // eq_num和len_out相等，即方程数量和输出变量相同
        int count = 0;
        int start_pos = init_pos + eq_num * coeff_amount;  // 系数开始位置
        int left_tmp = left;
        int right_tmp = right;
        //常数项： 计算阶为0~deg-1，由输入变量构造的单项式的总和
        for (int i = 0; i < len_mnml_base; ++i){
            // 32表示数据块数量，1表示小端存储，数据块大小，0表示小端方式，0表示忽略0位低位字节，起始字节位置
            bn_read_bin(scale, coeff_sr + (start_pos + count) * 32, 32);
            // a = a + b*c
            // mpz_addmul(coeff[eq_num][mat_size], mnml_base[i] ,scale);
            bn_mul(tmp, mnml_base[i], scale);
            bn_mod(tmp, tmp, modulus);
            bn_add(coeff[eq_num][mat_size], coeff[eq_num][mat_size], tmp);
            bn_mod(coeff[eq_num][mat_size], coeff[eq_num][mat_size], modulus);
            count ++;
        }
        // printf("CoeffCal5\n");
        // 常数项：计算hdeg阶常数项的值
        for (int i = 0; i < len_in; ++i){
            for (int j = left_tmp; j <= right_tmp; ++j){
                bn_read_bin(scale, coeff_sr + (start_pos + count) * 32, 32);
                bn_mul(scale, scale, var_in[i]);
                bn_mod(scale, scale, modulus);
                // mpz_addmul(coeff[eq_num][mat_size], mnml_base[j], scale);
                bn_mul(tmp, mnml_base[j], scale);
                bn_mod(tmp, tmp, modulus);
                bn_add(coeff[eq_num][mat_size], coeff[eq_num][mat_size], tmp);
                bn_mod(coeff[eq_num][mat_size], coeff[eq_num][mat_size], modulus);
                count ++;
            }
            // 导致left_tmp大于right_tmp，最后一次循环是空循环，因此不是len_in-op也没有关系
            left_tmp += iterator[i];
        }
        // 取负数
        bn_neg(coeff[eq_num][mat_size], coeff[eq_num][mat_size]);
        // 计算输出变量的系数
        for (int l = 0; l < len_out; ++l){
            for (int i = 0; i < len_mnml_base; ++i){
                bn_read_bin(scale, coeff_sr + (start_pos + count) * 32, 32);
                // mpz_addmul(coeff[eq_num][l], mnml_base[i], scale);
                bn_mul(tmp, mnml_base[i], scale);
                bn_mod(tmp, tmp, modulus);
                bn_add(coeff[eq_num][l], coeff[eq_num][l], tmp);
                bn_mod(coeff[eq_num][l], coeff[eq_num][l], modulus);
                count ++;
            }
        }
    }

    // free
    bn_free(scale);
    bn_free(tmp);
    for (int i = 0; i < 51; ++i) {
        bn_free(mnml_base[i]);
    }
}

void SM2_256_sign(bn_t r, bn_t s, uint8_t msg[], int len_msg, int hash){
    // printf("hello1\n");
    const char *n_str = "8542D69E4C044F18E8B92435BF6FF7DD297720630485628D5AE74EE7C32E79B7";
    const char *p_str = "8542D69E4C044F18E8B92435BF6FF7DE457283915C45517D722EDB8B08F1DFC3";
    const char *a_str = "787968B4FA32C3FD2417842E73BBFEFF2F3C848B6831D7E0EC65228B3937E498";
    const char *G_x_str = "421DEBD61B62EAB6746434EBC3CC315E32220B3BADD50BDC4C4E6C147FEDD43D";
    const char *G_y_str = "0680512BCBB42C07D47349D2153B70C4E5D7FDFCBFA36EA1A85841B9E46E09A2";
    const char *pk_x_str = "0AE4C7798AA0F119471BEE11825BE46202BB79E2A5844495E97C04FF4DF2548A";
    const char *pk_y_str = "7C0240F88F1CD4E16352A73C17B7F16F07353E53A176D684A9FE0C6BB798E857";
    const char *one = "1";

    bn_t hash_val, temp, temp2, n, p;
    bn_t hash_val_const;

    ec_t G, pk;

    ec_null(G);
    ec_null(pk);
    ec_new(G);
    ec_new(pk);

    bn_null(hash_val);
    bn_null(temp);
    bn_null(temp2);
    bn_null(hash_val_const);
    bn_null(n);
    bn_null(p);

    bn_new(hash_val);
    bn_new(temp);
    bn_new(temp2);
    bn_null(hash_val_const);
    bn_new(n);
    bn_new(p);

    // point_init_set_str(G, G_x_str, G_y_str, 16);
    // point_init_set_str(pk, pk_x_str, pk_y_str, 16);
    fp_read_str(G->x, G_x_str, strlen(G_x_str), 16);
    fp_read_str(G->y, G_y_str, strlen(G_y_str), 16);
    fp_read_str(G->z, one, strlen(one), 16);
    fp_read_str(pk->x, pk_x_str, strlen(pk_x_str), 16);
    fp_read_str(pk->y, pk_y_str, strlen(pk_y_str), 16);
    fp_read_str(pk->z, one, strlen(one), 16);

    bn_read_str(n, n_str, strlen(n_str), 16);

//    mpz_init(hash_val);
//    mpz_init(hash_val_const);
    // 从字节数组读取到mpz_t
//    mpz_import(hash_val, 32, 1, 1, 1, 0, hash);
    bn_read_bin(hash_val, msg, len_msg);
    bn_copy(hash_val_const, hash_val);
//    mpz_inits(temp, temp2, Q_y_neg, lambda, denominator, inv, scale, inv_s, scalar, NULL);
//
//    for(int i = 0; i < 51; i++)
//        mpz_init(mnml_base[i]);  // 变量含义？
//    point_init(tmp);
//    point_init(PP);
//    point_init(V1);
//    point_init(V2);

//    mpz_init_set_str(n, n_str, 16);
//    mpz_init_set_str(p, p_str, 16);
//    mpz_init_set_str(a, a_str, 16);

    // gmp_printf("modulus = %Zd\n", p);
    // mpz_sub_ui(a, p, 3);
    // 行列式系数
    bn_t coeff[mat_size][mat_size + 1];
    for(int i = 0; i < mat_size; i++)
        for (int j = 0; j < mat_size + 1; j++)
        {
            bn_null(coeff[i][j]);
            bn_new(coeff[i][j]);
        }

    // FP上的变量
    bn_t var_in_P[5];
    // FN上的变量
    bn_t var_in_N[3];
    for(int i = 0; i < 5; i++) {
        bn_null(var_in_P[i]);
        bn_new(var_in_P[i]);

    }
    for(int i = 0; i < 3; i++) {
        bn_null(var_in_P[i]);
        bn_new(var_in_P[i]);
    }
    bn_copy(var_in_P[0], hash_val);  // var[0] = hash_val

    // 初始化coeff、var_in_P、var_in_N 为 0
    for(int i = 0; i < mat_size; i++) for (int j = 0; j < mat_size + 1; j++) bn_set_dig(coeff[i][j], 0);
    for(int i = 2; i < 5; i++) bn_set_dig(var_in_P[i], 0);
    for(int i = 0; i < 3; i++) bn_set_dig(var_in_N[i], 0);
    // 验证是否满足
    bn_set_dig(var_in_P[0], bn_get_bit(hash_val, 0));
    for (int round = 0; round < 256; round++){
        // printf("hello3\n");
        for (int j = 0; j < mat_size; ++j)
            for (int k = 0; k < mat_size + 1; ++k)
                bn_set_dig(coeff[j][k], 0);
        if(round == 0) {
            // var_in：var_in_P
            // len_in: 2，输入变量个数
            // len_out: 4，输出变量个数
            // coeff_amount: 27，系数个数
            // modulus：模数
            // init_pos: 0，系数位置
            // opt：1
            // base: 62，只是将62进制的1进行赋值，base的值实际并未影响结果
            // hdeg: 3，最高阶数
            // len_mnml_base: 5
            // printf("hello4\n");
            CoeffCal(coeff, coeffs_p, var_in_P, 1, 4, 6, p, 0, 1, 62, 1, 1);
            // printf("hello5\n");
            // printCoeffCal(coeff, 4, 5);
        }
        else if(round < 255) {
            bn_set_dig(var_in_P[4], bn_get_bit(hash_val, round));
            CoeffCal(coeff, coeffs_p, var_in_P, 5, 4, 130, p, 24 + 520 * (round - 1), 1, 62, 3, 20);
        }
        else if(round == 255){
            bn_set_dig(var_in_P[4], bn_get_bit(hash_val, round));
            // 132104 = 24 + 520*254
            CoeffCal(coeff, coeffs_p, var_in_P, 5, 3, 110, p, 132104, 1, 62, 3, 20);
        }
        GaussElim(coeff, p);

        // 输出每一轮的输出值到var_in_P
        for(int i = 0; i < 4; i++)
            bn_copy(var_in_P[i], coeff[i][mat_size]);

        // 输出中间值
        if(PRINT_LOG && (round == 255 || round == 0)){
            printf("output variables obtained in round %d (input Bit_in: %d)\n", round, mpz_tstbit(hash_val, round));
            if(round == 0){
                printf(" - x: ");
                bn_print(var_in_P[0]);
                printf(" - y: ", var_in_P[1]);
                bn_print(var_in_P[1]);
                printf(" - ka: ", var_in_P[2]);
                bn_print(var_in_P[2]);
                printf(" - m: ", var_in_P[3]);
                bn_print(var_in_P[3]);
            }
            if(round == 255){
                printf(" - x: ");
                bn_print(var_in_P[0]);
                printf(" - ka: ", var_in_P[1]);
                bn_print(var_in_P[1]);
                printf(" - m: ", var_in_P[2]);
                bn_print(var_in_P[2]);
            }
        }
    }
    int I[3] = {0};
    for(int J = 0; J < 125; J++){
        int X = list_overflows[J];
        for(int i = 0; i < 3; i++){
            I[i] = X%5;
            X /= 5;
        }
        for (int i = 0; i < mat_size; i++)
            for (int j = 0; j < mat_size + 1; j++)
                bn_set_dig(coeff[i][j], 0);
        // 消除偏差
        for (int i = 0; i < 3; i++){
            bn_mul_dig(temp, p, I[i]);
            bn_add(var_in_N[i], var_in_P[i], temp);
        }


//            gmp_printf("J=%d, (%d, %d, %d)\n", J, I[0], I[1], I[2]);
//            gmp_printf(" - x: %Zd\n", var_in_N[0]);
//            gmp_printf(" - ka: %Zd\n", var_in_N[1]);
//            gmp_printf(" - m: %Zd\n", var_in_N[2]);
//        }

        // var_in：var_in_P
        // len_in: 2，输入变量个数
        // len_out: 4，输出变量个数
        // coeff_amount: 27，系数个数
        // modulus：模数
        // init_pos: 0，系数位置
        // opt：1
        // base: 62，只是将62进制的1进行赋值，base的值实际并未影响结果
        // hdeg: 3，最高阶数
        // len_mnml_base: 5
        CoeffCal(coeff, coeffs_n, var_in_N, 3, 2, 6, n, 0, 0, 62, 1, 1);

        GaussElim(coeff, n);
//        if(PRINT_LOG){
//            gmp_printf("printCoeffCal:\n");
//            printCoeffCal(coeff, 4, 5);
//            gmp_printf(" - r: %Zd\n - s: %Zd\n\n", coeff[0][mat_size], coeff[1][mat_size]);
//        }

        if (cp_sm2_ver(coeff[0][mat_size], coeff[1][mat_size], msg, len_msg, 0, pk) == TRUE){
#ifdef PRINT_GUESSES
            printf("(%d,%d,%d),\n", I[0],I[1],I[2]);
#endif
//            unsigned char sig[64];
//            mpz_export(sig, NULL, 1, 32, 1, 0, coeff[0][mat_size]);
//            mpz_export(sig + 32, NULL, 1, 32, 1, 0, coeff[1][mat_size]);
//            for(int i = 0; i < 64; i++){ sig_input[i] = sig[i];}
            bn_copy(r, coeff[0][mat_size]);
            bn_copy(s, coeff[1][mat_size]);
            return;
        }
    }
    // }
}

int cp_sm2_gen(bn_t d, ec_t q) {
    bn_t n;
    int result = RLC_OK;

    bn_null(n);

    RLC_TRY {
                        bn_new(n);
                        ec_curve_get_ord(n);
                        bn_rand_mod(d, n);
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

// e = hash(m)
int cp_sm2_sig_with_hash(bn_t r, bn_t s, bn_t e, bn_t d) {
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

int cp_sm2_sig(bn_t r, bn_t s, uint8_t *msg, int len, int hash, bn_t d) {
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
                        cp_sm2_sig_with_hash(r, s, e, d);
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

int cp_sm2_ver(bn_t r, bn_t s, uint8_t *msg, int len, int hash, ec_t q) {
    bn_t n, t, e, R;
    ec_t p;
    uint8_t h[RLC_MD_LEN];
    int cmp, result = 0;

    bn_null(n);
    bn_null(t);
    bn_null(e);
    bn_null(R);
    ec_null(p);

    RLC_TRY {
                        bn_new(n);
                        bn_new(e);
                        bn_new(R);
                        bn_new(t);
                        ec_new(p);

                        ec_curve_get_ord(n);

                        if (bn_sign(r) == RLC_POS && bn_sign(s) == RLC_POS &&
                            !bn_is_zero(r) && !bn_is_zero(s) && ec_on_curve(q)) {
                            // 1. 检验r,s\in[1, n-1]是否成立
                            if (bn_cmp(r, n) == RLC_LT && bn_cmp(s, n) == RLC_LT) {
//                                bn_mod_inv(k, s, n);

                                // 2. 计算e=Hash(M)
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
