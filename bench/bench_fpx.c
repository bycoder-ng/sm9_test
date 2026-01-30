#include "relic.h"
#include "relic_bench.h"


static void arith12(void){
    fp12_t a, b, c;

	fp12_new(a);
	fp12_new(b);
	fp12_new(c);

    BENCH_RUN("sm9_fp12_mul(lazy)") {
		fp12_rand(a);
		fp12_rand(b);
		BENCH_ADD(sm9_fp12_mul_t(c, a, b));
	}
	BENCH_END;

    BENCH_RUN("sm9_fp12_sqr(lazy)") {
		fp12_rand(a);
		BENCH_ADD(sm9_fp12_sqr_t(c, a));
	}
	BENCH_END;


    BENCH_RUN("sm9_fp12_mul_sparse_c") {
		fp12_rand(a);
		fp12_rand(b);
		BENCH_ADD(sm9_fp12_mul_sparse_c(c,a,b));
	}
	BENCH_END;

    BENCH_RUN("sm9_fp12_sqr_cyc_t") {
		fp12_rand(a);
		BENCH_ADD(sm9_fp12_sqr_cyc_t(c,a));
	}
	BENCH_END;
}

static void Arith_ep(){
	ep2_t T,Q;
	ep_t P;
	fp_t nxy;
	fp12_t g_nums,g_den;

    
	BENCH_RUN("eval_g_line_and_ep2_dbl_projc_c") {
		ep2_rand(T);
		ep2_rand(Q);
		ep_rand(P);
		fp_rand(nxy);
		BENCH_ADD(eval_g_tangent_and_ep2_dbl_projc_c(g_nums,T,P,nxy));
	}
	BENCH_END;

	BENCH_RUN("eval_g_line_and_ep2_add_projc") {
		ep2_rand(T);
		ep2_rand(Q);
		ep_rand(P);
		fp_rand(nxy);
		BENCH_ADD(eval_g_line_and_ep2_add_projc_c(g_nums,T,Q,P,nxy));
	}
	BENCH_END;

}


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
	if (fp_prime_get_qnr()) {
		util_banner("Arithmetic:", 1);
		arith12();
	}
	if (fp_prime_get_qnr()) {
		util_banner("Arithmetic:", 1);
		Arith_ep();
	}
	// if (fp_prime_get_qnr()) {
	// 	util_banner("Arithmetic:", 1);
	// 	part();
	// }
    core_clean();
    return 0;
}