#include <gmp.h>

typedef char bool;
#define PRINT_LOG 0
#define TRUE 1
#define FALSE 0
#define mat_size 4
typedef struct point {
    mpz_t x, y;
} __Point;
typedef __Point Point[1];
mpz_t n, p, a;
mpz_t Q_y_neg, lambda, denominator;
mpz_t inv, scale, inv_s, scale, scalar;
mpz_t mnml_base[51];
Point tmp, G, pk, PP, V1, V2;
void point_init(Point P) { mpz_inits(P->x, P->y, NULL); }
void point_init_set_str(Point P,
                        const char *x_str,
                        const char *y_str,
                        int base) {
    mpz_init_set_str(P->x, x_str, base);
    mpz_init_set_str(P->y, y_str, base);
}
void point_init_infinity(Point P) {
    mpz_init_set_ui(P->x, 0);
    mpz_init_set_ui(P->y, 0);
}
int point_is_infinity(const Point P) {
    return (mpz_cmp_ui(P->x, 0) == 0) && (mpz_cmp_ui(P->y, 0) == 0);
}
int point_equal(const Point P, const Point Q) {
    return (mpz_cmp(P->x, Q->x) == 0) && (mpz_cmp(P->y, Q->y) == 0);
}
int point_is_inverse(const Point P, const Point Q) {
    int comp = mpz_cmp(P->x, Q->x) == 0;
    if (comp != 1) {
        return comp;
    }
    mpz_neg(Q_y_neg, Q->y);
    comp = mpz_cmp(P->y, Q_y_neg) == 0;
    return comp;
}
void point_set(Point R, const Point P) {
    mpz_set(R->x, P->x);
    mpz_set(R->y, P->y);
}
void point_add(Point R, const Point P, const Point Q) {
    if (point_is_infinity(P)) {
        point_set(R, Q);
        return;
    } else if (point_is_infinity(Q)) {
        point_set(R, P);
        return;
    }
    if (point_is_inverse(P, Q)) {
        point_init_infinity(R);
        return;
    }
    if (P == Q || point_equal(P, Q)) {
        mpz_powm_ui(lambda, P->x, 2, p);
        mpz_mul_ui(lambda, lambda, 3);
        mpz_add(lambda, lambda, a);
        mpz_mul_ui(denominator, P->y, 2);
        mpz_invert(denominator, denominator, p);
    } else {
        mpz_sub(lambda, Q->y, P->y);
        mpz_sub(denominator, Q->x, P->x);
        mpz_invert(denominator, denominator, p);
    }
    mpz_mul(lambda, lambda, denominator);
    mpz_mod(lambda, lambda, p);
    mpz_powm_ui(R->x, lambda, 2, p);
    mpz_sub(R->x, R->x, P->x);
    mpz_sub(R->x, R->x, Q->x);
    mpz_mod(R->x, R->x, p);
    mpz_sub(R->y, P->x, R->x);
    mpz_mul(R->y, lambda, R->y);
    mpz_mod(R->y, R->y, p);
    mpz_sub(R->y, R->y, P->y);
    mpz_mod(R->y, R->y, p);
}
void point_scalar(Point R, const Point P, const mpz_t scalar) {
    const mp_bitcnt_t num_bits = 256;
    for (mp_bitcnt_t i = num_bits - 1; i >= 0 && i < num_bits; i--) {
        point_add(tmp, R, R);
        if (mpz_tstbit(scalar, i) == 1) {
            point_add(R, tmp, P);
        } else {
            point_set(R, tmp);
        }
    }
}
void GFLinearSolver(mpz_t coeff[mat_size][mat_size + 1], const mpz_t p){
    mpz_invert(inv, coeff[mat_size - 1][mat_size - 1], p);
    mpz_mul(coeff[mat_size - 1][mat_size], coeff[mat_size - 1][mat_size], inv);
    mpz_mod(coeff[mat_size - 1][mat_size], coeff[mat_size - 1][mat_size], p);
    for (int i = mat_size - 2; i >= 0; --i){
        for (int j = i + 1; j < mat_size; ++j)
            mpz_submul(coeff[i][mat_size], coeff[i][j], coeff[j][mat_size]);
        mpz_invert(inv, coeff[i][i], p);
        mpz_mul(coeff[i][mat_size], coeff[i][mat_size], inv);
        mpz_mod(coeff[i][mat_size], coeff[i][mat_size], p);
    }
}
void GaussElim(mpz_t coeff[mat_size][mat_size + 1], const mpz_t p){
    int target = 0;
    for (int k = 0; k < mat_size - 1; ++k){
        for (int i = k + 1; i < mat_size; ++i){
            target = k;
            while (target < mat_size){
                if (mpz_cmp_ui(coeff[target][k], 0))
                    break;
                target++;
            }
            if (target == mat_size)
                break;
            if (target != k)
                for (int i = 0; i < mat_size+1; ++i)
                    mpz_swap(coeff[k][i], coeff[target][i]);
            mpz_invert(inv, coeff[k][k], p);
            mpz_mul(scale, coeff[i][k], inv);
            mpz_mod(scale, scale, p);
            for (int j = k + 1; j < mat_size + 1; ++j){
                mpz_submul(coeff[i][j], scale, coeff[k][j]);
                mpz_mod(coeff[i][j], coeff[i][j], p);
            }
        }
    }
    GFLinearSolver(coeff, p);
}

void printCoeffCal(mpz_t coeff[mat_size][mat_size+1], size_t row, size_t col){
    for (size_t i = 0; i < row; i++)
    {
        for (size_t j = 0; j < col; j++)
        {
            gmp_printf("%Zd ", coeff[i][j]);
        }
        printf("\n");
    }
}

// var_in的最后一个元素放的是bit
// var_in 从0开始存放
void CoeffCal(mpz_t coeff[mat_size][mat_size + 1], const unsigned char *coeff_sr, const mpz_t *var_in, int len_in, int len_out, int coeff_amount, mpz_t modulus, int init_pos, int opt, int base, int hdeg, int len_mnml_base){
    // 如果为一阶方程组
    if(hdeg == 1){
        for (int eq_num = 0; eq_num < len_out; ++eq_num){  // eq_num和len_out相等，即方程数量和输出变量相同
            int count = 0;
            int start_pos = init_pos + eq_num * coeff_amount;  // 系数开始位置
            int left_tmp = 0;
            int right_tmp = len_in;

            // 常数项
            // 阶为0的常数项
            mpz_import(scale, 32, 1, sizeof(coeff_sr[0]), 0, 0, coeff_sr + (start_pos + count) * 32);
            mpz_mod(coeff[eq_num][mat_size], scale, modulus);
            count ++;
            // 阶为1的常数项
            for (int i = 0; i < len_in; ++i){
                mpz_import(scale, 32, 1, sizeof(coeff_sr[0]), 0, 0, coeff_sr + (start_pos + count) * 32);
                mpz_addmul(coeff[eq_num][mat_size], var_in[i], scale);
                mpz_mod(coeff[eq_num][mat_size], coeff[eq_num][mat_size], modulus);
                count ++;
            }
            mpz_neg(coeff[eq_num][mat_size], coeff[eq_num][mat_size]);
            // 计算输出变量的系数
            for (int l = 0; l < len_out; ++l){
                mpz_import(scale, 32, 1, sizeof(coeff_sr[0]), 0, 0, coeff_sr + (start_pos + count) * 32);
                mpz_mod(coeff[eq_num][l], scale, modulus);
                count ++;
            }
        }
        return;
    }

    // 如果阶大于1
    mpz_set_str(mnml_base[0], "1", base);
    for (int i = 0; i < len_in; ++i)
        mpz_set(mnml_base[i + 1], var_in[i]);
    // 指的是mnml_base中的位置
    int left = 1;
    int right = len_in;
    // 记录下一个可存放的位置
    int idx = right + 1;
    int iterator[len_in];

    for (int i = 0; i < len_in; ++i)
        iterator[i] = 1;
    // printf("CoeffCal2\n");

    // 生成由输入变量组成，阶为deg的单项式
    for (int deg = 2; deg < hdeg; ++deg){
        for (int i = 0; i < len_in - opt; ++i){
            // 将var_in[i]乘上mnml_base[left:right]
            for (int j = left; j <= right; ++j){
                mpz_mul(mnml_base[idx], var_in[i], mnml_base[j]);
                mpz_mod(mnml_base[idx], mnml_base[idx], modulus);
                idx++;
            }
            left += iterator[i];
            unsigned int res = 0;
            // i=0，iterator[0] = 3
            // j=1, iter
            for(int j = i; j < len_in; j++)
                res += iterator[j];
            iterator[i] = res;
        }
        iterator[len_in - 1] = 1 - opt;
        left = right + 1;
        right = idx - 1;
    }
    // printf("CoeffCal3\n");

    for (int eq_num = 0; eq_num < len_out; ++eq_num){  // eq_num和len_out相等，即方程数量和输出变量相同
        int count = 0;
        int start_pos = init_pos + eq_num * coeff_amount;  // 系数开始位置
        int left_tmp = left;
        int right_tmp = right;
        // printf("CoeffCal4\n");
        //常数项： 计算阶为0~deg-1，由输入变量构造的单项式的总和
        for (int i = 0; i < len_mnml_base; ++i){
            // 32表示数据块数量，1表示小端存储，数据块大小，0表示小端方式，0表示忽略0位低位字节，起始字节位置
            mpz_import(scale, 32, 1, sizeof(coeff_sr[0]), 0, 0, coeff_sr + (start_pos + count) * 32);
            // a = a + b*c
            mpz_addmul(coeff[eq_num][mat_size], mnml_base[i] ,scale);
            // printf("CoeffCal41\n");
            // gmp_printf("coeff = %Zd, modulus = %Zd\n", coeff[eq_num][mat_size], modulus);
            mpz_mod(coeff[eq_num][mat_size], coeff[eq_num][mat_size], modulus);
            // printf("CoeffCal42\n");
            count ++;
        }
        // printf("CoeffCal5\n");
        // 常数项：计算hdeg阶常数项的值
        for (int i = 0; i < len_in; ++i){
            for (int j = left_tmp; j <= right_tmp; ++j){
                mpz_import(scale, 32, 1, sizeof(coeff_sr[0]), 0, 0, coeff_sr + (start_pos + count) * 32);
                mpz_mul(scale, scale, var_in[i]);
                mpz_mod(scale, scale, modulus);
                mpz_addmul(coeff[eq_num][mat_size], mnml_base[j], scale);
                mpz_mod(coeff[eq_num][mat_size], coeff[eq_num][mat_size], modulus);
                count ++;
            }
            // 导致left_tmp大于right_tmp，最后一次循环是空循环，因此不是len_in-op也没有关系
            left_tmp += iterator[i];
        }
        // printf("CoeffCal6\n");
        // 取负数
        mpz_neg(coeff[eq_num][mat_size], coeff[eq_num][mat_size]);
        // 计算输出变量的系数
        for (int l = 0; l < len_out; ++l){
            for (int i = 0; i < len_mnml_base; ++i){
                mpz_import(scale, 32, 1, sizeof(coeff_sr[0]), 0, 0, coeff_sr + (start_pos + count) * 32);
                mpz_addmul(coeff[eq_num][l], mnml_base[i], scale);
                mpz_mod(coeff[eq_num][l], coeff[eq_num][l], modulus);
                count ++;
            }
        }
    }
}

// message表示哈希值
bool ECDSA_256_verify(const mpz_t r, const mpz_t s, const mpz_t message){
    if (mpz_cmp_ui(r, 0) <= 0 || mpz_cmp(r, n) >= 0 || mpz_cmp_ui(s, 0) <= 0 || mpz_cmp(s, n) >= 0){
        return FALSE;
    }
    mpz_invert(inv_s, s, n);
    mpz_set_ui(V1->x, 0);
    mpz_set_ui(V1->y, 0);
    mpz_set_ui(V2->x, 0);
    mpz_set_ui(V2->y, 0);
    mpz_mul(scalar, message, inv_s);
    mpz_mod(scalar, scalar, n);
    point_scalar(V1, G, scalar);
    mpz_mul(scalar, r, inv_s);
    mpz_mod(scalar, scalar, n);
    point_scalar(V2, pk, scalar);
    point_add(PP, V1, V2);
    if (point_is_infinity(PP)){
        return FALSE;
    }
    else{
        mpz_mod(PP->x, PP->x, n);
        if (mpz_cmp(PP->x, r) == 0){
            return TRUE;
        }
        else{
            return FALSE;
        }
    }
}

// message表示哈希值
bool SM2_256_verify(const mpz_t r, const mpz_t s, const mpz_t message){
    if (mpz_cmp_ui(r, 0) <= 0 || mpz_cmp(r, n) >= 0 || mpz_cmp_ui(s, 0) <= 0 || mpz_cmp(s, n) >= 0){
        return FALSE;
    }
    mpz_set_ui(V1->x, 0);
    mpz_set_ui(V1->y, 0);
    mpz_set_ui(V2->x, 0);
    mpz_set_ui(V2->y, 0);
    mpz_add(scalar, r, s);
    mpz_mod(scalar, scalar, n);
    point_scalar(V1, G, s);
    point_scalar(V2, pk, scalar);
    point_add(PP, V1, V2);
    if (point_is_infinity(PP)){
        return FALSE;
    }
    else{
        mpz_add(PP->x, PP->x, message);
        mpz_mod(PP->x, PP->x, n);
        if (mpz_cmp(PP->x, r) == 0){
            return TRUE;
        }
        else{
            // printf("failed: 2\n");
            return FALSE;
        }
    }
}

void SM2_256_sign(unsigned char sig_input[64], const unsigned char hash_input[32]){
    // printf("hello1\n");
    const char *n_str = "8542D69E4C044F18E8B92435BF6FF7DD297720630485628D5AE74EE7C32E79B7";
    const char *p_str = "8542D69E4C044F18E8B92435BF6FF7DE457283915C45517D722EDB8B08F1DFC3";
    const char *a_str = "787968B4FA32C3FD2417842E73BBFEFF2F3C848B6831D7E0EC65228B3937E498";
    const char *G_x_str = "421DEBD61B62EAB6746434EBC3CC315E32220B3BADD50BDC4C4E6C147FEDD43D";
    const char *G_y_str = "0680512BCBB42C07D47349D2153B70C4E5D7FDFCBFA36EA1A85841B9E46E09A2";
    const char *pk_x_str = "0AE4C7798AA0F119471BEE11825BE46202BB79E2A5844495E97C04FF4DF2548A";
    const char *pk_y_str = "7C0240F88F1CD4E16352A73C17B7F16F07353E53A176D684A9FE0C6BB798E857";
    unsigned char hash[32]; for(int i = 0; i < 32; i++){ hash[i] = hash_input[i];}
    point_init_set_str(G, G_x_str, G_y_str, 16);
    point_init_set_str(pk, pk_x_str, pk_y_str, 16);
    mpz_t hash_val, temp, temp2;
    mpz_t hash_val_const;
    mpz_init(hash_val);
    mpz_init(hash_val_const);
    // 从字节数组读取到mpz_t
    mpz_import(hash_val, 32, 1, 1, 1, 0, hash);
    mpz_set(hash_val_const, hash_val);
    mpz_inits(temp, temp2, Q_y_neg, lambda, denominator, inv, scale, inv_s, scalar, NULL);
    for(int i = 0; i < 51; i++)
        mpz_init(mnml_base[i]);  // 变量含义？
    point_init(tmp);
    point_init(PP);
    point_init(V1);
    point_init(V2);
    mpz_init_set_str(n, n_str, 16);
    mpz_init_set_str(p, p_str, 16);
    mpz_init_set_str(a, a_str, 16);
    // gmp_printf("modulus = %Zd\n", p);
    // mpz_sub_ui(a, p, 3);
    // 行列式系数
    mpz_t coeff[mat_size][mat_size + 1];
    for(int i = 0; i < mat_size; i++)
        for (int j = 0; j < mat_size + 1; j++)
            mpz_init(coeff[i][j]);
    // FP上的变量
    mpz_t var_in_P[5];
    // FN上的变量
    mpz_t var_in_N[3];
    for(int i = 0; i < 5; i++) mpz_init(var_in_P[i]);
    for(int i = 0; i < 3; i++) mpz_init(var_in_N[i]);
    mpz_set(var_in_P[0], hash_val);  // var[0] = hash_val
    // while(1){
    // printf("hello2\n");
    // 初始化coeff、var_in_P、var_in_N 为 0
    for(int i = 0; i < mat_size; i++) for (int j = 0; j < mat_size + 1; j++) mpz_set_ui(coeff[i][j], 0);
    for(int i = 2; i < 5; i++) mpz_set_ui(var_in_P[i], 0);
    for(int i = 0; i < 3; i++) mpz_set_ui(var_in_N[i], 0);
    mpz_set_ui(var_in_P[0], mpz_tstbit(hash_val, 0));
    for (int round = 0; round < 256; round++){
        // printf("hello3\n");
        for (int j = 0; j < mat_size; ++j)
            for (int k = 0; k < mat_size + 1; ++k)
                mpz_set_ui(coeff[j][k], 0);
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
            mpz_set_ui(var_in_P[4], mpz_tstbit(hash_val, round));
            CoeffCal(coeff, coeffs_p, var_in_P, 5, 4, 130, p, 24 + 520 * (round - 1), 1, 62, 3, 20);
        }
        else if(round == 255){
            mpz_set_ui(var_in_P[4], mpz_tstbit(hash_val, round));
            // 132104 = 24 + 520*254
            CoeffCal(coeff, coeffs_p, var_in_P, 5, 3, 110, p, 132104, 1, 62, 3, 20);
        }
        GaussElim(coeff, p);

        // 输出每一轮的输出值到var_in_P
        for(int i = 0; i < 4; i++)
            mpz_set(var_in_P[i], coeff[i][mat_size]);

        // 输出中间值
        if(PRINT_LOG && (round == 255 || round == 0)){
            gmp_printf("output variables obtained in round %d (input Bit_in: %d)\n", round, mpz_tstbit(hash_val, round));
            if(round == 0){
                gmp_printf(" - x: %Zd\n", var_in_P[0]);
                gmp_printf(" - y: %Zd\n", var_in_P[1]);
                gmp_printf(" - ka: %Zd\n", var_in_P[2]);
                gmp_printf(" - m: %Zd\n", var_in_P[3]);
            }
            if(round == 255){
                gmp_printf(" - x: %Zd\n", var_in_P[0]);
                gmp_printf(" - ka: %Zd\n", var_in_P[1]);
                gmp_printf(" - m: %Zd\n", var_in_P[2]);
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
                mpz_set_ui(coeff[i][j], 0);
        // 消除偏差
        for (int i = 0; i < 3; i++){
            mpz_mul_ui(temp, p, I[i]);
            mpz_add(var_in_N[i], var_in_P[i], temp);
        }

        if(PRINT_LOG){
            gmp_printf("J=%d, (%d, %d, %d)\n", J, I[0], I[1], I[2]);
            gmp_printf(" - x: %Zd\n", var_in_N[0]);
            gmp_printf(" - ka: %Zd\n", var_in_N[1]);
            gmp_printf(" - m: %Zd\n", var_in_N[2]);
        }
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
        if(PRINT_LOG){
            gmp_printf("printCoeffCal:\n");
            printCoeffCal(coeff, 4, 5);
            gmp_printf(" - r: %Zd\n - s: %Zd\n\n", coeff[0][mat_size], coeff[1][mat_size]);
        }

        if (SM2_256_verify(coeff[0][mat_size], coeff[1][mat_size], hash_val_const) == TRUE){
#ifdef PRINT_GUESSES
            printf("(%d,%d,%d),\n", I[0],I[1],I[2]);
#endif
            unsigned char sig[64];
            mpz_export(sig, NULL, 1, 32, 1, 0, coeff[0][mat_size]);
            mpz_export(sig + 32, NULL, 1, 32, 1, 0, coeff[1][mat_size]);
            for(int i = 0; i < 64; i++){ sig_input[i] = sig[i];}
            return;
        }
    }
    // }
}
