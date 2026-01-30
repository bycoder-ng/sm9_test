#include "relic.h"
#include "relic_bench.h"

void part(){
    fp12_t r;
    ep2_t Q;
    ep_t P;
    BENCH_RUN("miller_loop_c") {
        ep2_rand(Q);
        ep_rand(P);
        BENCH_ADD(sm9_miller_loop_c(r,Q,P));
    }
    BENCH_END;

    BENCH_RUN("sm9_final_exp_c") {
        fp12_rand(r);
        BENCH_ADD(sm9_pp_pow_bn_t(r,r));
    }
    BENCH_END;

}


void pair(){
    fp12_t r;
    ep2_t Q;
    ep_t P;
    BENCH_RUN("sm9_pairing_c") {
        ep2_rand(Q);
        ep_rand(P);
        BENCH_ADD(sm9_pairing_c(r,Q,P));
    }
    BENCH_END;

}

int main(void){
    if (core_init() != RLC_OK) {
        core_clean();
        return 1;
    }
    if (pc_param_set_any() != RLC_OK) {
        RLC_THROW(ERR_NO_CURVE);
        core_clean();
        return 0;
    }

    printf("123\n");
    if (fp_prime_get_qnr()) {
        printf("123\n"); 
    }
	
    // if (fp_prime_get_qnr()) {
	// 	util_banner("Arithmetic:", 1);
	// 	arith2();
	// }
    // if (fp_prime_get_qnr()) {
	// 	util_banner("Arithmetic:", 1);
	// 	arith4();
	// }
	// if (fp_prime_get_qnr()) {
	// 	util_banner("Arithmetic:", 1);
	// 	arith12();
	// }
	// if (fp_prime_get_qnr()) {
	// 	util_banner("Arithmetic:", 1);
	// 	Arith_ep();
	// }
    if (fp_prime_get_qnr()) {
		util_banner("Arithmetic:", 1);
		part();
	}
    if (fp_prime_get_qnr()) {
		util_banner("Arithmetic:", 1);
		pair();
	}
    core_clean();
    return 0;
}