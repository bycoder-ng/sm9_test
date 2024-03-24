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

void GFLinearSolver(bn_t linear_eqs[mat_size][mat_size + 1], const bn_t p){
    bn_t inv, tmp;

    bn_null(inv);
    bn_null(tmp);

    bn_new(inv);
    bn_new(tmp);
    if(bn_cmp_dig(linear_eqs[mat_size - 1][mat_size - 1], 0) == 0){
        bn_set_dig(inv, 0);
    }else{
        bn_mod_inv(inv, linear_eqs[mat_size - 1][mat_size - 1], p);
    }
    bn_mul(linear_eqs[mat_size - 1][mat_size], linear_eqs[mat_size - 1][mat_size], inv);
    bn_mod(linear_eqs[mat_size - 1][mat_size], linear_eqs[mat_size - 1][mat_size], p);
    for (int i = mat_size - 2; i >= 0; --i){
        for (int j = i + 1; j < mat_size; ++j)
            // mpz_submul(linear_eqs[i][mat_size], linear_eqs[i][j], linear_eqs[j][mat_size]);
        {
            bn_mul(tmp, linear_eqs[i][j], linear_eqs[j][mat_size]);
            bn_mod(tmp, tmp, p);
            bn_sub(linear_eqs[i][mat_size], linear_eqs[i][mat_size], tmp);
            bn_mod(linear_eqs[i][mat_size], linear_eqs[i][mat_size], p);
        }
        if(bn_cmp_dig(linear_eqs[i][i], 0) == 0){
            bn_set_dig(inv, 0);
        }else{
            bn_mod_inv(inv, linear_eqs[i][i], p);
        }

        bn_mul(linear_eqs[i][mat_size], linear_eqs[i][mat_size], inv);
        bn_mod(linear_eqs[i][mat_size], linear_eqs[i][mat_size], p);
    }

    bn_free(inv);
    bn_free(tmp);
}

void wb_implicit_sm2_solv(bn_t linear_eqs[mat_size][mat_size + 1], const bn_t p){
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
                if (bn_cmp_dig(linear_eqs[target][k], 0))
                    break;
                target++;
            }
            if (target == mat_size)
                break;
            if (target != k)
                for (int i = 0; i < mat_size+1; ++i)
                {
                   // mpz_swap(linear_eqs[k][i], linear_eqs[target][i]);
                    bn_copy(tmp, linear_eqs[k][i]);
                    bn_copy(linear_eqs[k][i], linear_eqs[target][i]);
                    bn_copy(linear_eqs[target][i], tmp);
                }

            if(bn_cmp_dig(linear_eqs[k][k], 0) == 0){
                printf("00000000\n");
            }
            bn_mod_inv(inv, linear_eqs[k][k], p);
            bn_mul(scale, linear_eqs[i][k], inv);
            bn_mod(scale, scale, p);
            for (int j = k + 1; j < mat_size + 1; ++j){
                // mpz_submul(linear_eqs[i][j], scale, linear_eqs[k][j]);
                bn_mul(tmp, scale, linear_eqs[k][j]);
                bn_mod(tmp, tmp, p);
                bn_sub(linear_eqs[i][j], linear_eqs[i][j], tmp);
                bn_mod(linear_eqs[i][j], linear_eqs[i][j], p);
            }
        }
    }
    GFLinearSolver(linear_eqs, p);
}

typedef struct {
    uint8_t *coeffs;
    bn_t *vars;
    int len_vars_in;
    int len_vars_out;
    int coeffs_num;
    bn_st *modulus;
    int init_pos;
    int opt_bit;
    int degree;
    // 低一阶的单项式个数
    int len_monomials_low;
} implcit_params_st;

typedef implcit_params_st implcit_params_t[1];

void wb_implicit_sm2_genlinear(bn_t linear_eqs[mat_size][mat_size+1], implcit_params_t params){
    const uint8_t *coeff_sr = params->coeffs;
    const bn_t *var_in = params->vars;
    int len_in = params->len_vars_in;
    int len_out = params->len_vars_out;
    int coeff_amount = params->coeffs_num;
    bn_st *modulus = params->modulus;
    int init_pos = params->init_pos;
    int opt = params->opt_bit;
    int hdeg = params->degree;
    int len_mnml_base = params->len_monomials_low;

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
            bn_mod(linear_eqs[eq_num][mat_size], scale, modulus);
            count ++;
            // 阶为1的常数项
            for (int i = 0; i < len_in; ++i){
                bn_read_bin(scale, coeff_sr + (start_pos + count) * 32, 32);
                bn_mul(tmp, var_in[i], scale);
                bn_mod(tmp, tmp, modulus);
                bn_add(linear_eqs[eq_num][mat_size], linear_eqs[eq_num][mat_size], tmp);
                bn_mod(linear_eqs[eq_num][mat_size], linear_eqs[eq_num][mat_size], modulus);
                count ++;
            }
            bn_neg(linear_eqs[eq_num][mat_size], linear_eqs[eq_num][mat_size]);
            // 计算输出变量的系数
            for (int l = 0; l < len_out; ++l){
                bn_read_bin(scale, coeff_sr + (start_pos + count) * 32, 32);
                bn_mod(linear_eqs[eq_num][l], scale, modulus);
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
            // mpz_addmul(linear_eqs[eq_num][mat_size], mnml_base[i] ,scale);
            bn_mul(tmp, mnml_base[i], scale);
            bn_mod(tmp, tmp, modulus);
            bn_add(linear_eqs[eq_num][mat_size], linear_eqs[eq_num][mat_size], tmp);
            bn_mod(linear_eqs[eq_num][mat_size], linear_eqs[eq_num][mat_size], modulus);
            count ++;
        }
        // 常数项：计算hdeg阶常数项的值
        for (int i = 0; i < len_in; ++i){
            for (int j = left_tmp; j <= right_tmp; ++j){
                bn_read_bin(scale, coeff_sr + (start_pos + count) * 32, 32);
                bn_mul(scale, scale, var_in[i]);
                bn_mod(scale, scale, modulus);
                // mpz_addmul(linear_eqs[eq_num][mat_size], mnml_base[j], scale);
                bn_mul(tmp, mnml_base[j], scale);
                bn_mod(tmp, tmp, modulus);
                bn_add(linear_eqs[eq_num][mat_size], linear_eqs[eq_num][mat_size], tmp);
                bn_mod(linear_eqs[eq_num][mat_size], linear_eqs[eq_num][mat_size], modulus);
                count ++;
            }
            // 导致left_tmp大于right_tmp，最后一次循环是空循环，因此不是len_in-op也没有关系
            left_tmp += iterator[i];
        }
        // 取负数
        bn_neg(linear_eqs[eq_num][mat_size], linear_eqs[eq_num][mat_size]);
        // 计算输出变量的系数
        for (int l = 0; l < len_out; ++l){
            for (int i = 0; i < len_mnml_base; ++i){
                bn_read_bin(scale, coeff_sr + (start_pos + count) * 32, 32);
                // mpz_addmul(linear_eqs[eq_num][l], mnml_base[i], scale);
                bn_mul(tmp, mnml_base[i], scale);
                bn_mod(tmp, tmp, modulus);
                bn_add(linear_eqs[eq_num][l], linear_eqs[eq_num][l], tmp);
                bn_mod(linear_eqs[eq_num][l], linear_eqs[eq_num][l], modulus);
                count ++;
            }
        }
    }
    // 释放空间
    bn_free(scale);
    bn_free(tmp);
    for (int i = 0; i < 51; ++i) {
        bn_free(mnml_base[i]);
    }
}

static void bn_debug(char *prefix , bn_st *a )
{
    {
        printf((char const   */* __restrict  */)"%s: ", prefix);
        bn_print((bn_st */* const  */)a);
        return;
    }
}

int wb_implicit_sm2_sign(bn_t r, bn_t s, uint8_t msg[], int len_msg, int hash, ec_t q){
    const char *n_str = "8542D69E4C044F18E8B92435BF6FF7DD297720630485628D5AE74EE7C32E79B7";
    const char *p_str = "8542D69E4C044F18E8B92435BF6FF7DE457283915C45517D722EDB8B08F1DFC3";

    bn_t hash_val, temp, temp2, n, p;
    bn_t hash_val_const;
    // 行列式系数
    bn_t linear_eqs[mat_size][mat_size + 1];
    implcit_params_t params;


    bn_null(hash_val);
    bn_null(temp);
    bn_null(temp2);
    bn_null(hash_val_const);
    bn_null(n);
    bn_null(p);

    bn_new(hash_val);
    bn_new(temp);
    bn_new(temp2);
    bn_new(hash_val_const);
    bn_new(n);
    bn_new(p);

    for(int i = 0; i < mat_size; i++)
        for (int j = 0; j < mat_size + 1; j++)
        {
            bn_null(linear_eqs[i][j]);
            bn_new(linear_eqs[i][j]);
        }
    
    bn_read_str(n, n_str, strlen(n_str), 16);
    bn_read_str(p, p_str, strlen(p_str), 16);

    if (PRINT_LOG)
    {
        bn_debug("n: ", n);
        bn_debug("p: ", p);
    }

    bn_read_bin(hash_val, msg, len_msg);
    bn_copy(hash_val_const, hash_val);

    // FP上的变量
    bn_t vars_in_fp[5];
    // FN上的变量
    bn_t vars_in_fn[3];
    for(int i = 0; i < 5; i++) {
        bn_null(vars_in_fp[i]);
        bn_new(vars_in_fp[i]);
    }
    for(int i = 0; i < 3; i++) {
        bn_null(vars_in_fp[i]);
        bn_new(vars_in_fp[i]);
    }
    bn_copy(vars_in_fp[0], hash_val);  // var[0] = hash_val

    // 初始化coeff、var_in_P、var_in_N 为 0
    for(int i = 0; i < mat_size; i++) for (int j = 0; j < mat_size + 1; j++) bn_set_dig(linear_eqs[i][j], 0);
    for(int i = 2; i < 5; i++) bn_set_dig(vars_in_fp[i], 0);
    for(int i = 0; i < 3; i++) bn_set_dig(vars_in_fn[i], 0);
    // 验证是否满足
    bn_set_dig(vars_in_fp[0], bn_get_bit(hash_val, 0));
    for (int round = 0; round < 256; round++){
        for (int j = 0; j < mat_size; ++j)
            for (int k = 0; k < mat_size + 1; ++k)
                bn_set_dig(linear_eqs[j][k], 0);
        if(round == 0) {
            params->coeffs = coeffs_p;
            params->vars = vars_in_fp;
            params->len_vars_in = 1;
            params->len_vars_out = 4;
            params->coeffs_num = 6;
            params->modulus = p;
            params->init_pos = 0;
            params->opt_bit = 1;
            params->degree = 1;
            params->len_monomials_low = 1;
            // wb_implicit_sm2_genlinear(linear_eqs, coeffs_p, vars_in_fp, 1, 4, 6, p, 0, 1, 1, 1);
            wb_implicit_sm2_genlinear(linear_eqs, params);
        }
        else if(round < 255) {
            bn_set_dig(vars_in_fp[4], bn_get_bit(hash_val, round));
            params->coeffs = coeffs_p;
            params->vars = vars_in_fp;
            params->len_vars_in = 5;
            params->len_vars_out = 4;
            params->coeffs_num = 130;
            params->modulus = p;
            params->init_pos=24 + 520 * (round - 1);
            params->opt_bit = 1;
            params->degree = 3;
            params->len_monomials_low = 20;
            wb_implicit_sm2_genlinear(linear_eqs, params);
        }
        else if(round == 255){
            bn_set_dig(vars_in_fp[4], bn_get_bit(hash_val, round));
            params->coeffs = coeffs_p;
            params->vars = vars_in_fp;
            params->len_vars_in = 5;
            params->len_vars_out = 3;
            params->coeffs_num = 110;
            params->modulus = p;
            // 132104 = 24 + 520*254
            params->init_pos=132104;
            params->opt_bit = 1;
            params->degree = 3;
            params->len_monomials_low = 20;
            wb_implicit_sm2_genlinear(linear_eqs, params);
        }


        wb_implicit_sm2_solv(linear_eqs, p);


        // 输出每一轮的输出值到var_in_P
        for(int i = 0; i < 4; i++)
            bn_copy(vars_in_fp[i], linear_eqs[i][mat_size]);

        // 输出中间值
        if(PRINT_LOG && (round == 255 || round == 0)){
            printf("output variables obtained in round %d (input Bit_in: %d)\n", round, bn_get_bit(hash_val, round));
            if(round == 0){
                printf(" - x: ");
                bn_print(vars_in_fp[0]);
                printf(" - y: ", vars_in_fp[1]);
                bn_print(vars_in_fp[1]);
                printf(" - ka: ", vars_in_fp[2]);
                bn_print(vars_in_fp[2]);
                printf(" - m: ", vars_in_fp[3]);
                bn_print(vars_in_fp[3]);
            }
            if(round == 255){
                printf(" - x: ");
                bn_print(vars_in_fp[0]);
                printf(" - ka: ", vars_in_fp[1]);
                bn_print(vars_in_fp[1]);
                printf(" - m: ", vars_in_fp[2]);
                bn_print(vars_in_fp[2]);
            }
        }
    }
    int overflows[3] = {0};
    for(int J = 0; J < 125; J++){
        int X = list_overflows[J];
        for(int i = 0; i < 3; i++){
            overflows[i] = X%5;
            X /= 5;
        }
        for (int i = 0; i < mat_size; i++)
            for (int j = 0; j < mat_size + 1; j++)
                bn_set_dig(linear_eqs[i][j], 0);
        // 消除偏差
        for (int i = 0; i < 3; i++){
            bn_mul_dig(temp, p, overflows[i]);
            bn_add(vars_in_fn[i], vars_in_fp[i], temp);
        }
        if (PRINT_LOG)
        {
            printf("J=%d, (%d, %d, %d)\n", J, overflows[0], overflows[1], overflows[2]);
            bn_debug(" - x: ", vars_in_fn[0]);
            bn_debug(" - ka: ", vars_in_fn[1]);
            bn_debug(" - m: ", vars_in_fn[2]);
        }
        params->coeffs = coeffs_n;
        params->vars = vars_in_fn;
        params->len_vars_in = 3;
        params->len_vars_out = 2;
        params->coeffs_num = 6;
        params->modulus = n;
        params->init_pos=0;
        params->opt_bit = 0;
        params->degree = 1;
        params->len_monomials_low = 1;

        wb_implicit_sm2_genlinear(linear_eqs, params);
        // wb_implicit_sm2_genlinear(linear_eqs, coeffs_n, vars_in_fn, 3, 2, 6, n, 0, 0, 1, 1);

        wb_implicit_sm2_solv(linear_eqs, n);

        if(PRINT_LOG){
           bn_debug(" - r: ", linear_eqs[0][mat_size]);
           bn_debug(" - s: ", linear_eqs[1][mat_size]);
       }
        
        if (cp_sm2_ver(linear_eqs[0][mat_size], linear_eqs[1][mat_size], msg, len_msg, hash, q) == TRUE){
#ifdef PRINT_GUESSES
            printf("(%d,%d,%d),\n", overflows[0],overflows[1],overflows[2]);
#endif
            bn_copy(r, linear_eqs[0][mat_size]);
            bn_copy(s, linear_eqs[1][mat_size]);
            return RLC_OK;
        }
    }

    return RLC_ERR;
}

#include "debug.h"
int main(void) {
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

    int code = RLC_ERR;
    char d_str[] = "128B2FA8BD433C6C068C8D803DFF79792A519A55171B1B650C23661D15897263";

    bn_t d, r, s;
    ec_t q;
    uint8_t hash[32] = {
            0xbd,  0xff,  0xd7,  0xef,  0x85,  0x4a,  0xcc,  0x2a,  0xf8,  0x1b,  0xe6,  0x51,  0xc4,  0xec,  0xb0,  0x4e,
            0x61,  0x13,  0x64,  0xec,  0x3,  0x34,  0xf8,  0x74,  0x6b,  0x45,  0xf6,  0xdf,  0x2a,  0x8d,  0xa2,  0xb3
    };
    bn_null(d);
    bn_null(r);
    bn_null(s);
    ec_null(q);

    bn_new(d);
    bn_new(r);
    bn_new(s);
    ec_new(q);

    // 生成公私钥
    // cp_sm2_gen(d, q);
    bn_read_str(d, d_str, strlen(d_str), 16);
    ec_mul_gen(q, d);
    
    // 签名
    if(wb_implicit_sm2_sign(r, s, hash, sizeof(hash), 1, q) != RLC_OK){
        printf("sign failed! \n");
        core_clean();
        return 1;
    }
   PERFORMANCE_TEST_1("wb_implicit_sm2_sign", wb_implicit_sm2_sign(r, s, hash, sizeof(hash), 1, q), 1);
    if(cp_sm2_ver(r, s, hash, sizeof(hash), 1, q) == 1){
        printf("verify success!\n");
    }else{
        printf("verify failed!\n");
    }

    end:
    bn_free(d);
    bn_free(r);
    bn_free(s);
    ec_free(q);
    return 0;
}
