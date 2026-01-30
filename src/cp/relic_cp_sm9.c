/*
 * RELIC is an Efficient LIbrary for Cryptography
 * Copyright (c) 2012 RELIC Authors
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

#include "relic.h"
#include "../test/debug.h"

// for H1() and H2()
// h = (Ha mod (n-1)) + 1;  h in [1, n-1], n is the curve order, Ha is 40 bytes from hash
static const sm9_bn_t SM9_ONE = {1,0,0,0,0,0,0,0};
static const sm9_barrett_bn_t SM9_MU_N_MINUS_ONE = {0xdfc97c31, 0x74df4fd4, 0xc9c073b0, 0x9c95d85e, 0xdcd1312c, 0x55f73aeb, 0xeb5759a6, 0x67980e0b, 0x00000001};
static const sm9_bn_t SM9_N_MINUS_ONE = {0xd69ecf24, 0xe56ee19c, 0x18ea8bee, 0x49f2934b, 0xf58ec744, 0xd603ab4f, 0x02a3a6f1, 0xb6400000};
static fp_t SM9_ALPHA1, SM9_ALPHA2, SM9_ALPHA3, SM9_ALPHA4, SM9_ALPHA5;
static fp2_t SM9_BETA;

void sm9_init(){
	// beta   = 0x6c648de5dc0a3f2cf55acc93ee0baf159f9d411806dc5177f5b21fd3da24d011
	// alpha1 = 0x3f23ea58e5720bdb843c6cfa9c08674947c5c86e0ddd04eda91d8354377b698b
	// alpha2 = 0xf300000002a3a6f2780272354f8b78f4d5fc11967be65334
	// alpha3 = 0x6c648de5dc0a3f2cf55acc93ee0baf159f9d411806dc5177f5b21fd3da24d011
	// alpha4 = 0xf300000002a3a6f2780272354f8b78f4d5fc11967be65333
	// alpha5 = 0x2d40a38cf6983351711e5f99520347cc57d778a9f8ff4c8a4c949c7fa2a96686
	char beta[] = "6C648DE5DC0A3F2CF55ACC93EE0BAF159F9D411806DC5177F5B21FD3DA24D011";
	char alpha1[] = "3F23EA58E5720BDB843C6CFA9C08674947C5C86E0DDD04EDA91D8354377B698B";
	char alpha2[] = "F300000002A3A6F2780272354F8B78F4D5FC11967BE65334";
	char alpha3[] = "6C648DE5DC0A3F2CF55ACC93EE0BAF159F9D411806DC5177F5B21FD3DA24D011";
	char alpha4[] = "F300000002A3A6F2780272354F8B78F4D5FC11967BE65333";
	char alpha5[] = "2D40A38CF6983351711E5F99520347CC57D778A9F8FF4C8A4C949C7FA2A96686";

	fp2_null(SM9_BETA);
	fp_null(SM9_ALPHA1);
	fp_null(SM9_ALPHA2);
	fp_null(SM9_ALPHA3);
	fp_null(SM9_ALPHA4);
	fp_null(SM9_ALPHA5);

	fp2_new(SM9_BETA);
	fp_new(SM9_ALPHA1);
	fp_new(SM9_ALPHA2);
	fp_new(SM9_ALPHA3);
	fp_new(SM9_ALPHA4);
	fp_new(SM9_ALPHA5);

	fp_read_str(SM9_BETA[0], beta, strlen(beta), 16);
	fp_set_dig(SM9_BETA[1], 0);

	fp_read_str(SM9_ALPHA1, alpha1, strlen(alpha1), 16);
	fp_read_str(SM9_ALPHA2, alpha2, strlen(alpha2), 16);
	fp_read_str(SM9_ALPHA3, alpha3, strlen(alpha3), 16);
	fp_read_str(SM9_ALPHA4, alpha4, strlen(alpha4), 16);
	fp_read_str(SM9_ALPHA5, alpha5, strlen(alpha5), 16);
}

void sm9_clean(){
	fp2_free(SM9_BETA);
	fp_free(SM9_ALPHA1);
	fp_free(SM9_ALPHA2);
	fp_free(SM9_ALPHA3);
	fp_free(SM9_ALPHA4);
	fp_free(SM9_ALPHA5);
}

//default ks
void sm9_sign_master_key_init(SM9_SIGN_MASTER_KEY *key){
	bn_null(key->ks);
	bn_new(key->ks);
	ep2_null(key->Ppubs);
	ep2_new(key->Ppubs);
	char ks[] = "130E78459D78545CB54C587E02CF480CE0B66340F319F348A1D5B1F2DC5F4";
	bn_read_str(key->ks,ks,strlen(ks),16);
	ep2_mul_gen(key->Ppubs,key->ks);
	return;
}


void sm9_sign_master_key_free(SM9_SIGN_MASTER_KEY *key){
	bn_free(key->ks);
	ep2_free(key->Ppubs);
	return;
}

void sm9_sign_user_key_init(SM9_SIGN_KEY *key){
	ep_null(key->ds);
	ep_new(key->ds);
	ep2_null(key->Ppubs);
	ep2_new(key->Ppubs);
	return;
}

void sm9_sign_user_key_free(SM9_SIGN_KEY *key){
	ep_free(key->ds);
	ep2_free(key->Ppubs);
	return;
}

//default ke
void enc_master_key_init(SM9_ENC_MASTER_KEY *tem){
	bn_null(tem->ke);
	bn_new(tem->ke);
	ep_null(tem->Ppube);
	ep_new(tem->Ppube);
	//char ke[] = "2E65B0762D042F51F0D23542B13ED8CFA2E9A0E7206361E013A283905E31F";
	char ke[] = "1EDEE3778F441F8DEA3D9FA0ACC4E07EE36C93F9A08618AF4AD85CEDE1C22";
	bn_read_str(tem->ke,ke,strlen(ke),16);
	ep_mul_gen(tem->Ppube,tem->ke);
	return;
}

//set ke in binary array
void enc_master_key_set(SM9_ENC_MASTER_KEY *tem,uint8_t ke[],int kelen){

	bn_null(tem->ke);
	bn_new(tem->ke);
	ep_null(tem->Ppube);
	ep_new(tem->Ppube);
	bn_read_bin(tem->ke,ke,kelen);
	ep_mul_gen(tem->Ppube,tem->ke);
	return;
}

//read ke in a printable(char) array
void enc_master_key_read(SM9_ENC_MASTER_KEY *tem,char *ke,int kelen,int radix){
	bn_null(tem->ke);
	bn_new(tem->ke);
	ep_null(tem->Ppube);
	ep_new(tem->Ppube);
	bn_read_str(tem->ke,ke,kelen,radix);
	
	ep_mul_gen(tem->Ppube,tem->ke);
	return;
}

// random ke
void enc_master_key_gen(SM9_ENC_MASTER_KEY *tem){
	bn_null(tem->ke);
	bn_new(tem->ke);
	ep_null(tem->Ppube);
	ep_new(tem->Ppube);

	bn_t N;
    bn_null(N);
    bn_new(N);
    bn_read_str(N,SM9_N,strlen(SM9_N),16);
	bn_sub_dig(N,N,1);

	bn_rand(tem->ke,RLC_POS,256);
	while((bn_cmp_dig(tem->ke,1) == -1) || (bn_cmp(tem->ke,N) == 1)){
		bn_rand(tem->ke,RLC_POS,256);
	}
	ep_mul_gen(tem->Ppube,tem->ke);
	return;
}

void enc_master_key_free(SM9_ENC_MASTER_KEY *tem){
	bn_free(tem->ke);
	ep_free(tem->Ppube);
	return ;
}

void sm9_bn_to_bn(bn_t a, sm9_bn_t b){
	uint8_t tmp_buff[32];
	for (size_t i = 0; i < 8; i++)
	{
		for (size_t j = 0; j < 4; j++)
		{
			tmp_buff[31-(i*4+j)] = (b[i]>>(j*8))&0xff;
		}
	}
	bn_read_bin(a, tmp_buff, 32);
}

//ep_t *P
int sm9_point_to_uncompressed_octets(const ep_t P, uint8_t octets[65])
{
	// fp_t x;
	// fp_t y;
	// sm9_point_get_xy(P, x, y);
	octets[0] = 0x04;
	ep_write_bin(octets, 64, P, 0);
	// sm9_bn_to_bytes(x, octets + 1);
	// sm9_bn_to_bytes(y, octets + 32 + 1);
	return 1;
}

//ep_t *P
int sm9_point_from_uncompressed_octets(const ep_t P, const uint8_t octets[65])
{
	if (octets[0] != 0x04) {
		error_print();
		return -1;
	}
	memset(P, 0, sizeof(*P));
	ep_set_infty(P);
	ep_write_bin(octets, 64, P, 0);
	//sm9_bn_from_bytes(P->X, octets + 1);
	//sm9_bn_from_bytes(P->Y, octets + 32 + 1);
	//fp_set_dig(P->z , 1);
	//sm9_fp_set_one(P->Z);
	
	if(!ep_on_curve(P)){
		error_print();
		return -1;
	}
	/*if (!sm9_point_is_on_curve(P)) {
		error_print();
		return -1;
	}*/
	return 1;
}

// a*k = (a1, a2)*k = (a1*k, a2*k)
static void sm9_fp2_mul_fp(fp2_t r, const fp2_t a, const fp_t k)
{
	fp_mul(r[0], a[0], k);
	fp_mul(r[1], a[1], k);
}

static void sm9_fp2_conjugate(fp2_t r, const fp2_t a)
{
	fp_copy(r[0], a[0]);
	fp_neg(r[1], a[1]);
}

static void sm9_fp2_mul_u(fp2_t r, const fp2_t a, const fp2_t b)
{
	fp_t r0, r1, t;

	fp_null(r0);
	fp_null(r1);
	fp_null(t);

	fp_new(r0);
	fp_new(r1);
	fp_new(t);

	// r0 = -2 * (a0 * b1 + a1 * b0)
	fp_mul(r0, a[0], b[1]);
	fp_mul(t,  a[1], b[0]);
	fp_add(r0, r0, t);
	fp_dbl(r0, r0);
	fp_neg(r0, r0);

	// r1 = a0 * b0 - 2 * a1 * b1
	fp_mul(r1, a[0], b[0]);
	fp_mul(t, a[1], b[1]);
	fp_dbl(t, t);
	fp_sub(r1, r1, t);

	fp_copy(r[0], r0);
	fp_copy(r[1], r1);

	fp_free(r0);
	fp_free(r1);
	fp_free(t);
}

static void sm9_fp2_sqr_u(fp2_t r, const fp2_t a)
{
	fp_t r0, r1, t;

	fp_null(r0);
	fp_null(r1);
	fp_null(t);

	fp_new(r0);
	fp_new(r1);
	fp_new(t);

	// r0 = -4 * a0 * a1
	fp_mul(r0, a[0], a[1]);
	fp_dbl(r0, r0);
	fp_dbl(r0, r0);
	fp_neg(r0, r0);

	// r1 = a0^2 - 2 * a1^2
	fp_sqr(r1, a[0]);
	fp_sqr(t, a[1]);
	fp_dbl(t, t);
	fp_sub(r1, r1, t);

	fp_copy(r[0], r0);
	fp_copy(r[1], r1);

	fp_free(r0);
	fp_free(r1);
	fp_free(t);
}


static void sm9_fp4_mul_v(fp4_t r, const fp4_t a, const fp4_t b)
{
	fp2_t r0, r1, t;
	fp2_null(r0);
	fp2_null(r1);
	fp2_null(t);

	fp2_new(r0);
	fp2_new(r1);
	fp2_new(t);

	sm9_fp2_mul_u(r0, a[0], b[1]);
	sm9_fp2_mul_u(t, a[1], b[0]);
	fp2_add(r0, r0, t);

	fp2_mul(r1, a[0], b[0]);
	sm9_fp2_mul_u(t, a[1], b[1]);
	fp2_add(r1, r1, t);

	fp2_copy(r[0], r0);
	fp2_copy(r[1], r1);

	fp2_free(r0);
	fp2_free(r1);
	fp2_free(t);
}

static void sm9_fp4_mul_fp(fp4_t r, const fp4_t a, const fp_t k)
{
	sm9_fp2_mul_fp(r[0], a[0], k);
	sm9_fp2_mul_fp(r[1], a[1], k);
}

/* 
void sm9_fp2_u(sm9_fp2_t r, const sm9_fp2_t a){
	sm9_fp_copy(r[1], a[0]);
	sm9_fp_dbl(r[0], a[1]);
	sm9_fp_neg(r[0], r[0]);
}
即fp2_mul_nor(fp2_t c,fp2_t a)
*/

/* r = a*v, 即 r = a0v + a1*u  
void sm9_fp4_v(sm9_fp4_t r, const sm9_fp4_t a){
	sm9_fp2_copy(r[1], a[0]);
	sm9_fp2_u(r[0], a[1]);
}
即 fp4_mul_art(fp4_t r,fp4_t a)
*/

/* (a0+a1*v)*b*v = a1*b*u + a0*b*v */
void sm9_fp4_mul_fp2_v(fp4_t r, const fp4_t a, const fp2_t b){
	fp2_mul(r[0], a[1], b);
	fp2_mul_nor(r[0],r[0]);
	fp2_mul(r[1], a[0], b);
}

void sm9_fp4_mul_fp2(fp4_t r, const fp4_t a, const fp2_t b){
	fp2_mul(r[0], a[0], b);
	fp2_mul(r[1], a[1], b);
}

static void sm9_fp4_conjugate(fp4_t r, const fp4_t a)
{
	fp2_copy(r[0], a[0]);
	fp2_neg(r[1], a[1]);
}

static void sm9_fp12_mul_unr_t(dv12_t c, fp12_t a, fp12_t b) {
	dv4_t u0, u1, u2, u3, u4;
	fp4_t t0, t1;

	dv4_null(u0);
	dv4_null(u1);
	dv4_null(u2);
	dv4_null(u3);
	dv4_null(u4);
	fp4_null(t0);
	fp4_null(t1);

	RLC_TRY {
		dv4_new(u0);
		dv4_new(u1);
		dv4_new(u2);
		dv4_new(u3);
		dv4_new(u4);
		fp4_new(t0);
		fp4_new(t1);

		/* Karatsuba algorithm. */

		/* u0 = a_0 * b_0. */
		fp4_mul_unr(u0, a[0][0], b[0][0]);
		/* u1 = a_1 * b_1. */
		fp4_mul_unr(u1, a[0][2], b[0][2]);
		/* u2 = a_2 * b_2. */
		fp4_mul_unr(u2, a[1][1], b[1][1]);

		fp4_add(t0, a[0][2], a[1][1]);
		fp4_add(t1, b[0][2], b[1][1]);
		/* u3 = ( a1 + a2 )*( b1 + b2 ) */
		fp4_mul_unr(u3, t0, t1);

		/* u3 = (a1+a2)*(b1+b2) - a1*b1 - a2*b2 = a1*b2 + a2*b1 */
		fp2_subc_low(u3[0], u3[0], u1[0]);
		fp2_subc_low(u3[0], u3[0], u2[0]);
		fp2_subc_low(u3[1], u3[1], u1[1]);
		fp2_subc_low(u3[1], u3[1], u2[1]);

		/* c0 = ( a2*b1 + a1*b2 ) * v + a0*b0 */
		fp2_nord_low(u4[0], u3[1]);
		fp2_addc_low(c[0][0], u4[0], u0[0]);
		fp2_addc_low(c[0][1], u3[0], u0[1]);


		fp4_add(t0, a[0][0], a[0][2]);
		fp4_add(t1, b[0][0], b[0][2]);
		/* u4 = ( a0 + a1 ) * ( b0 + b1 ) */
		fp4_mul_unr(u4, t0, t1);

		/* u4 = ( a0 + a1 ) * ( b0 + b1 ) - a0*b0 - a1*b1 = a0*b1 + a1*b0 */
		for (int i = 0; i < 2; i++) {
			fp2_subc_low(u4[i], u4[i], u0[i]);
			fp2_subc_low(u4[i], u4[i], u1[i]);
		}
		/* c1 = a2*b2*v + a0*b1 + a1*b0 */
		fp2_nord_low(u3[0], u2[1]);
		fp2_addc_low(c[0][2], u4[0], u3[0]);
		fp2_addc_low(c[1][0], u4[1], u2[0]);



		fp4_add(t0, a[0][0], a[1][1]);
		fp4_add(t1, b[0][0], b[1][1]);
		/* u4 = (a0+a2)*(b0+b2) */
		fp4_mul_unr(u4, t0, t1);

		/* c2 = (a0+a2)*(b0+b2) - a0*b0 - a2*b2 + a1b1 = a0b2 + a2b0 + a1b1 */
		for (int i = 0; i < 2; i++) {
			fp2_subc_low(u4[i], u4[i], u0[i]);
			fp2_addc_low(u4[i],u4[i],u1[i]);
			fp2_subc_low(c[1][1+i], u4[i], u2[i]);
		}

	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		dv4_free(u0);
		dv4_free(u1);
		dv4_free(u2);
		dv4_free(u3);
		dv4_free(u4);
		fp4_free(t0);
		fp4_free(t1);
	}
}

void sm9_fp12_mul_t(fp12_t c, fp12_t a, fp12_t b) {
	dv12_t t;

	dv12_null(t);

	RLC_TRY {
		dv12_new(t);
		sm9_fp12_mul_unr_t(t, a, b);
		for (int i = 0; i < 3; i++) {
			fp2_rdcn_low(c[0][i], t[0][i]);
			fp2_rdcn_low(c[1][i], t[1][i]);
		}
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		dv12_free(t);
	}
}


/* f is normal fp12_t ,g is a sparse fp12_t, g = g0 + g2'w^2, g0 = g0' + g3'w^3，g0',g1',g3' all defined in fp2
Multiplicative twist curve 乘扭曲线下的稀疏乘法
*/
void sm9_fp12_mul_sparse(fp12_t h, const fp12_t f, const fp12_t g){
	fp4_t t0, t1, u0, u1, u2, t, h0, h1, h2;

	// 1. t0 = f0*g0
	fp4_mul(t0, f[0][0], g[0][0]);

	// 2. t1 = Fp4SparseMul(f2, g2')
	sm9_fp4_mul_fp2(t1, f[1][1], g[1][1]);

	// 3. u0 = Fp4SparseMul(f1+f2, g2')
	fp4_add(u0, f[0][2], f[1][1]);
	sm9_fp4_mul_fp2(u0, u0, g[1][1]);

	// 4. u1 = (f0+f2)*(g0+g2')
	fp4_copy(t, g[0][0]);
	fp2_add(t[0], t[0], g[1][1]);  // t = (g0+g2')
	fp4_add(u1, f[0][0], f[1][1]);  // u1 = (f0+f2)
	fp4_mul(u1, u1, t);

	// 5. u2 = (f0+f1)*g0
	fp4_add(u2, f[0][0], f[0][2]);
	fp4_mul(u2, u2, g[0][0]);

	// 6. h0 = t0 + (u0 - t1)v
	fp4_sub(t, u0, t1);
	fp4_mul_art(h[0][0], t);  // h0 = (u0 - t1)v
	fp4_add(h[0][0], t0, h[0][0]);

	// 7. h1 = u2 - t0 + t1v
	fp4_mul_art(h[0][2], t1);  // h1 = t1v
	fp4_add(h[0][2], h[0][2], u2);
	fp4_sub(h[0][2], h[0][2], t0);

	// 8. h2 = u1 - t0 - t1
	fp4_sub(h[1][1], u1, t0);
	fp4_sub(h[1][1], h[1][1], t1);
}

void sm9_fp12_mul_sparse_c(fp12_t h, const fp12_t f,const fp12_t g){
	fp4_t t0,t1,u0,u1,t;
	/* t0=f0*g0*/
	fp4_new(t0);
	fp4_new(t1);
	fp4_new(u0);
	fp4_new(u1);
    RLC_TRY {
		fp4_new(t0);
		fp4_new(t1);
		fp4_new(u0);
		fp4_new(u1);
		fp4_mul(t0,f[0][0],g[0][0]);
		/* t1=f2*~g2*/
		sm9_fp4_mul_fp2(t1,f[1][1],g[1][1]);
		/* u0=f1*~g2*/
		sm9_fp4_mul_fp2(u0,f[0][2],g[1][1]);
		/*t=f0+f2*/
		fp4_add(t,f[0][0],f[1][1]);
		/*c1=u0*v+t1*/
		fp2_norm_low(u1[0],u0[1]);
		fp2_add(h[0][0],t0[0],u1[0]);
		fp2_add(h[0][1],t0[1],u0[0]);
		/*u0=f1*g0*/
		fp4_mul(u0,f[0][2],g[0][0]);
		/*c1=u0+t1*v*/
		fp2_norm_low(u1[0],t1[1]);
		fp2_add(h[0][2],u0[0],u1[0]);
		fp2_add(h[1][0],u0[1],t1[0]);
		
		/*u1=g0+~g2*/
		fp2_add(u1[0],g[0][0],g[1][1]);
		fp2_copy(u1[1],g[0][1]);
		/*c2=u0*u1*/
		fp4_mul(h[1][1],t,u1);
		/*c2=c2-t0*/
		fp4_sub(h[1][1],h[1][1],t0);
		/*c2=c2-t0*/
		fp4_sub(h[1][1],h[1][1],t1);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		fp4_free(t0);
		fp4_free(t1);
		fp4_free(u0);
		fp4_free(u1);
	}
}
// r = (a0 + a1*w + a2*w^2)*b3'w^3，其中b3'是fp2上的元素，也就是b0中的高位fp2，即b3'*w^3 = b3'*v
void sm9_fp12_mul_sparse2(fp12_t r, fp12_t a, fp12_t b){
	sm9_fp4_mul_fp2_v(r[0][0], a[0][0], b[0][1]);
	sm9_fp4_mul_fp2_v(r[0][2], a[0][2], b[0][1]);
	sm9_fp4_mul_fp2_v(r[1][1], a[1][1], b[0][1]);
}

// as same as conjugate in Fp12
void sm9_fp12_inv_cyc_t(fp12_t c, fp12_t a) {
	fp2_copy(c[0][0],a[0][0]);
	fp2_copy(c[1][1],a[1][1]);
	fp2_copy(c[1][0],a[1][0]);

	fp2_neg(c[0][2],a[0][2]);
	fp2_neg(c[0][1],a[0][1]);
	fp2_neg(c[1][2],a[1][2]);
}

void sm9_fp12_inv_t(fp12_t r, fp12_t a){
	RLC_TRY {
	if (fp4_is_zero(a[1][1])) {
		fp4_t k, t;

		fp4_null(k);
		fp4_null(t);

		fp4_new(k);
		fp4_new(t);

		fp4_sqr(k, a[0][0]);
		fp4_mul(k, k, a[0][0]);
		fp4_sqr(t, a[0][2]);
		fp4_mul_art(t,t);
		fp4_mul(t, t, a[0][2]);
		fp4_add(k, k, t);
		fp4_inv(k, k);

		fp4_sqr(r[1][1], a[0][2]);
		fp4_mul(r[1][1], r[1][1], k);

		fp4_mul(r[0][2], a[0][0], a[0][2]);
		fp4_mul(r[0][2], r[0][2], k);
		fp4_neg(r[0][2], r[0][2]);

		fp4_sqr(r[0][0], a[0][0]);
		fp4_mul(r[0][0], r[0][0], k);

		fp4_free(k);
		fp4_free(t);
	} else {
		fp4_t t0, t1, t2, t3;

		fp4_null(t0);
		fp4_null(t1);
		fp4_null(t2);
		fp4_null(t3);

		fp4_new(t0);
		fp4_new(t1);
		fp4_new(t2);
		fp4_new(t3);

		fp4_sqr(t0, a[0][2]);
		fp4_mul(t1, a[0][0], a[1][1]);
		fp4_sub(t0, t0, t1);

		fp4_mul(t1, a[0][0], a[0][2]);
		fp4_sqr(t2, a[1][1]);
		fp4_mul_art(t2,t2);
		fp4_sub(t1, t1, t2);

		fp4_sqr(t2, a[0][0]);
		fp4_mul(t3, a[0][2], a[1][1]);
		fp4_mul_art(t3,t3);
		fp4_sub(t2, t2, t3);

		fp4_sqr(t3, t1);
		fp4_mul(r[0][0], t0, t2);
		fp4_sub(t3, t3, r[0][0]);
		fp4_inv(t3, t3);
		fp4_mul(t3, a[1][1], t3);

		fp4_mul(r[0][0], t2, t3);

		fp4_mul(r[0][2], t1, t3);
		fp4_neg(r[0][2], r[0][2]);

		fp4_mul(r[1][1], t0, t3);
	
		fp4_free(t0);
		fp4_free(t1);
		fp4_free(t2);
		fp4_free(t3);
	}
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		fp4_free(v0);
		fp4_free(v1);
		fp4_free(v2);
		fp4_free(t0);
	}

}


static void sm9_fp12_sqr_unr_t(dv12_t c, fp12_t a) {
	fp4_t t0, t1;
	dv4_t u0, u1, u2, u3, u4;

	fp4_null(t0);
	fp4_null(t1);
	dv4_null(u0);
	dv4_null(u1);
	dv4_null(u2);
	dv4_null(u3);
	dv4_null(u4);

	RLC_TRY {
		fp4_new(t0);
		fp4_new(t1);
		dv4_new(u0);
		dv4_new(u1);
		dv4_new(u2);
		dv4_new(u3);
		dv4_new(u4);

		/* a0 = (a00, a01). */
		/* a1 = (a02, a10). */
		/* a2 = (a11, a12). */

		/* (t0,t1) = a0^2 */
		fp2_copy(t0[0], a[0][0]);
		fp2_copy(t0[1], a[0][1]);
		fp4_sqr_unr(u0, t0);

		/* (t2,t3) = 2 * a1 * a2 */
		fp2_copy(t0[0], a[0][2]);
		fp2_copy(t0[1], a[1][0]);
		fp2_copy(t1[0], a[1][1]);
		fp2_copy(t1[1], a[1][2]);
		fp4_mul_unr(u1, t0, t1);
		fp2_addc_low(u1[0], u1[0], u1[0]);
		fp2_addc_low(u1[1], u1[1], u1[1]);

		/* (t4,t5) = a2^2. */
		fp4_sqr_unr(u2, t1);

		/* c2 = a0 + a2. */
		fp2_addm_low(t1[0], a[0][0], a[1][1]);
		fp2_addm_low(t1[1], a[0][1], a[1][2]);

		/* (t6,t7) = (a0 + a2 + a1)^2. */
		fp2_addm_low(t0[0], t1[0], a[0][2]);
		fp2_addm_low(t0[1], t1[1], a[1][0]);
		fp4_sqr_unr(u3, t0);

		/* c2 = (a0 + a2 - a1)^2. */
		fp2_subm_low(t0[0], t1[0], a[0][2]);
		fp2_subm_low(t0[1], t1[1], a[1][0]);
		fp4_sqr_unr(u4, t0);

		/* c2 = (c2 + (t6,t7))/2. */
#ifdef RLC_FP_ROOM
		fp2_addd_low(u4[0], u4[0], u3[0]);
		fp2_addd_low(u4[1], u4[1], u3[1]);
#else
		fp2_addc_low(u4[0], u4[0], u3[0]);
		fp2_addc_low(u4[1], u4[1], u3[1]);
#endif
		fp_hlvd_low(u4[0][0], u4[0][0]);
		fp_hlvd_low(u4[0][1], u4[0][1]);
		fp_hlvd_low(u4[1][0], u4[1][0]);
		fp_hlvd_low(u4[1][1], u4[1][1]);

		/* (t6,t7) = (t6,t7) - c2 - (t2,t3). */
		fp2_subc_low(u3[0], u3[0], u4[0]);
		fp2_subc_low(u3[1], u3[1], u4[1]);
		fp2_subc_low(u3[0], u3[0], u1[0]);
		fp2_subc_low(u3[1], u3[1], u1[1]);

		/* c2 = c2 - (t0,t1) - (t4,t5). */
		fp2_subc_low(u4[0], u4[0], u0[0]);
		fp2_subc_low(u4[1], u4[1], u0[1]);
		fp2_subc_low(c[1][1], u4[0], u2[0]);
		fp2_subc_low(c[1][2], u4[1], u2[1]);

		/* c1 = (t6,t7) + (t4,t5) * E. */
		fp2_nord_low(u4[1], u2[1]);
		fp2_addc_low(c[0][2], u3[0], u4[1]);
		fp2_addc_low(c[1][0], u3[1], u2[0]);

		/* c0 = (t0,t1) + (t2,t3) * E. */
		fp2_nord_low(u4[1], u1[1]);
		fp2_addc_low(c[0][0], u0[0], u4[1]);
		fp2_addc_low(c[0][1], u0[1], u1[0]);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		fp4_free(t0);
		fp4_free(t1);
		dv4_free(u0);
		dv4_free(u1);
		dv4_free(u2);
		dv4_free(u3);
		dv4_free(u4);
	}
}

void sm9_fp12_sqr_t(fp12_t c, const fp12_t a) {
	dv12_t t;

	dv12_null(t);

	RLC_TRY {
		dv12_new(t);
		sm9_fp12_sqr_unr_t(t, a);
		for (int i = 0; i < 3; i++) {
			fp2_rdcn_low(c[0][i], t[0][i]);
			fp2_rdcn_low(c[1][i], t[1][i]);
		}
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		dv12_free(t);
	}
}


void sm9_fp12_sqr_pck_t(fp12_t c, fp12_t a) {
	fp2_t t0, t1, t2;
	dv2_t u0, u1, u2, u3;

	fp2_null(t0);
	fp2_null(t1);
	fp2_null(t2);
	dv2_null(u0);
	dv2_null(u1);
	dv2_null(u2);
	dv2_null(u3);

	RLC_TRY {
		fp2_new(t0);
		fp2_new(t1);
		fp2_new(t2);
		dv2_new(u0);
		dv2_new(u1);
		dv2_new(u2);
		dv2_new(u3);

		fp2_sqrn_low(u0, a[1][1]);
		fp2_sqrn_low(u1, a[1][2]);
		fp2_addm_low(t0, a[1][1], a[1][2]);
		fp2_sqrn_low(u2, t0);

		fp2_addc_low(u3, u0, u1);
		fp2_subc_low(u3, u2, u3);
		fp2_rdcn_low(t0, u3);

		fp2_addm_low(t1, a[0][2], a[1][0]);
		fp2_sqrm_low(t2, t1);
		fp2_sqrn_low(u2, a[0][2]);

		fp2_norm_low(t1, t0);
		fp2_addm_low(t0, t1, a[0][2]);
		fp2_dblm_low(t0, t0);
		fp2_addm_low(c[0][2], t0, t1);

		fp2_norh_low(u3, u1);
		fp2_sqrn_low(u1, a[1][0]);
		fp2_addc_low(u3, u0, u3);
		fp2_rdcn_low(t0, u3);
		fp2_subm_low(t1, t0, a[1][0]);
		fp2_dblm_low(t1, t1);
		fp2_addm_low(c[1][0], t1, t0);

		fp2_addc_low(u0, u2, u1);
		fp2_rdcn_low(t0, u0);
		fp2_subm_low(t0, t2, t0);
		fp2_addm_low(t1, t0, a[1][2]);
		fp2_dblm_low(t1, t1);
		fp2_addm_low(c[1][2], t0, t1);

		fp2_norh_low(u3, u1);
		fp2_addc_low(u3, u2, u3);
		fp2_rdcn_low(t0, u3);
		fp2_subm_low(t1, t0, a[1][1]);
		fp2_dblm_low(t1, t1);
		fp2_addm_low(c[1][1], t1, t0);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		fp2_free(t0);
		fp2_free(t1);
		fp2_free(t2);
		dv2_free(u0);
		dv2_free(u1);
		dv2_free(u2);
		dv2_free(u3);
	}
}

void sm9_fp12_sqr_cyc_t(fp12_t c, fp12_t a) {
	fp2_t t0, t1, t2;
	dv2_t u0, u1, u2, u3;

	fp2_null(t0);
	fp2_null(t1);
	fp2_null(t2);
	dv2_null(u0);
	dv2_null(u1);
	dv2_null(u2);
	dv2_null(u3);

	RLC_TRY {
		fp2_new(t0);
		fp2_new(t1);
		fp2_new(t2);
		dv2_new(u0);
		dv2_new(u1);
		dv2_new(u2);
		dv2_new(u3);

		fp2_sqrn_low(u2, a[0][0]);
		fp2_sqrn_low(u3, a[0][1]);
		fp2_addm_low(t1, a[0][0], a[0][1]);

		fp2_norh_low(u0, u3);
		fp2_addc_low(u0, u0, u2);
		fp2_rdcn_low(t0, u0);

		fp2_sqrn_low(u1, t1);
		fp2_addc_low(u2, u2, u3);
		fp2_subc_low(u1, u1, u2);
		fp2_rdcn_low(t1, u1);

		fp2_subm_low(c[0][0], t0, a[0][0]);
		fp2_addm_low(c[0][0], c[0][0], c[0][0]);
		fp2_addm_low(c[0][0], t0, c[0][0]);

		fp2_addm_low(c[0][1], t1, a[0][1]);
		fp2_addm_low(c[0][1], c[0][1], c[0][1]);
		fp2_addm_low(c[0][1], t1, c[0][1]);

		fp2_sqrn_low(u0, a[1][1]);
		fp2_sqrn_low(u1, a[1][2]);
		fp2_addm_low(t0, a[1][1], a[1][2]);
		fp2_sqrn_low(u2, t0);

		fp2_addc_low(u3, u0, u1);
		fp2_subc_low(u3, u2, u3);
		fp2_rdcn_low(t0, u3);

		fp2_addm_low(t1, a[0][2], a[1][0]);
		fp2_sqrm_low(t2, t1);
		fp2_sqrn_low(u2, a[0][2]);

		fp2_norm_low(t1, t0);
		fp2_addm_low(t0, t1, a[0][2]);
		fp2_addm_low(t0, t0, t0);
		fp2_addm_low(c[0][2], t0, t1);

		fp2_norh_low(u3, u1);
		fp2_addc_low(u3, u0, u3);
		fp2_rdcn_low(t0, u3);
		fp2_subm_low(t1, t0, a[1][0]);

		fp2_sqrn_low(u1, a[1][0]);

		fp2_addm_low(t1, t1, t1);
		fp2_addm_low(c[1][0], t1, t0);

		fp2_norh_low(u3, u1);
		fp2_addc_low(u3, u2, u3);
		fp2_rdcn_low(t0, u3);
		fp2_subm_low(t1, t0, a[1][1]);
		fp2_addm_low(t1, t1, t1);
		fp2_addm_low(c[1][1], t1, t0);

		fp2_addc_low(u0, u2, u1);
		fp2_rdcn_low(t0, u0);
		fp2_subm_low(t0, t2, t0);
		fp2_addm_low(t1, t0, a[1][2]);
		fp2_dblm_low(t1, t1);
		fp2_addm_low(c[1][2], t0, t1);
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		fp2_free(t0);
		fp2_free(t1);
		fp2_free(t2);
		dv2_free(u0);
		dv2_free(u1);
		dv2_free(u2);
		dv2_free(u3);
	}
}

void sm9_fp12_back_cyc_sim_t(fp12_t c[], fp12_t a[], int n) {
    fp2_t *t = RLC_ALLOCA(fp2_t, n * 3);
    fp2_t
        *t0 = t + 0 * n,
        *t1 = t + 1 * n,
        *t2 = t + 2 * n;

	if (n == 0) {
		RLC_FREE(t);
		return;
	}

	RLC_TRY {
		if (t == NULL) {
			RLC_THROW(ERR_NO_MEMORY);
		}
		for (int i = 0; i < n; i++) {
			fp2_null(t0[i]);
			fp2_null(t1[i]);
			fp2_null(t2[i]);
			fp2_new(t0[i]);
			fp2_new(t1[i]);
			fp2_new(t2[i]);
		}

		for (int i = 0; i < n; i++) {
			/* t0 = g4^2. */
			fp2_sqr(t0[i], a[i][1][1]);
			/* t1 = 3 * g4^2 - 2 * g3. */
			fp2_sub(t1[i], t0[i], a[i][1][0]);
			fp2_dbl(t1[i], t1[i]);
			fp2_add(t1[i], t1[i], t0[i]);
			/* t0 = E * g5^2 + t1. */
			fp2_sqr(t2[i], a[i][1][2]);
			fp2_mul_nor(t0[i], t2[i]);
			fp2_add(t0[i], t0[i], t1[i]);
			/* t1 = (4 * g2). */
			fp2_dbl(t1[i], a[i][0][2]);
			fp2_dbl(t1[i], t1[i]);
		}

		/* t1 = 1 / t1. */
		fp2_inv_sim(t1, t1, n);

		for (int i = 0; i < n; i++) {
			/* t0 = g1. */
			fp2_mul(c[i][0][1], t0[i], t1[i]);

			/* t1 = g3 * g4. */
			fp2_mul(t1[i], a[i][1][0], a[i][1][1]);
			/* t2 = 2 * g1^2 - 3 * g3 * g4. */
			fp2_sqr(t2[i], c[i][0][1]);
			fp2_sub(t2[i], t2[i], t1[i]);
			fp2_dbl(t2[i], t2[i]);
			fp2_sub(t2[i], t2[i], t1[i]);
			/* t1 = g2 * g5. */
			fp2_mul(t1[i], a[i][0][2], a[i][1][2]);
			/* t2 = E * (2 * g1^2 + g2 * g5 - 3 * g3 * g4) + 1. */
			fp2_add(t2[i], t2[i], t1[i]);
			fp2_mul_nor(c[i][0][0], t2[i]);
			fp_add_dig(c[i][0][0][0], c[i][0][0][0], 1);

			fp2_copy(c[i][1][1], a[i][1][1]);
			fp2_copy(c[i][0][2], a[i][0][2]);
			fp2_copy(c[i][1][0], a[i][1][0]);
			fp2_copy(c[i][1][2], a[i][1][2]);
		}
	} RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		for (int i = 0; i < n; i++) {
			fp2_free(t0[i]);
			fp2_free(t1[i]);
			fp2_free(t2[i]);
		}
		RLC_FREE(t);
	}
}

void sm9_fp12_pow(fp12_t c, fp12_t a, bn_t b) {
	fp12_t t;

	if (bn_is_zero(b)) {
		fp12_set_dig(c, 1);
		return;
	}

	fp12_null(t);

	RLC_TRY {
		fp12_new(t);

		fp12_copy(t, a);

		for (int i = bn_bits(b) - 2; i >= 0; i--) {
			sm9_fp12_sqr_t(t, t);
			if (bn_get_bit(b, i)) {
				sm9_fp12_mul_t(t, t, a);
			}
		}

		if (bn_sign(b) == RLC_NEG) {
			sm9_fp12_inv_t(c, t);
		} else {
			fp12_copy(c, t);
		}
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		fp12_free(t);
	}
}

//modify from fp12_exp_cyc_sps
void sm9_fp12_pow_cyc_sps_t(fp12_t c, fp12_t a, const int *b, int len, int sign) {
	int i, j, k, w = len;
    fp12_t t, *u = RLC_ALLOCA(fp12_t, w);

	if (len == 0) {
		RLC_FREE(u);
		fp12_set_dig(c, 1);
		return;
	}

	fp12_null(t);

	RLC_TRY {
		if (u == NULL) {
			RLC_THROW(ERR_NO_MEMORY);
		}
		for (i = 0; i < w; i++) {
			fp12_null(u[i]);
			fp12_new(u[i]);
		}
		fp12_new(t);

		fp12_copy(t, a);
		if (b[0] == 0) {
			for (j = 0, i = 1; i < len; i++) {
				k = (b[i] < 0 ? -b[i] : b[i]);
				for (; j < k; j++) {
					sm9_fp12_sqr_pck_t(t, t);
				}
				if (b[i] < 0) {
					sm9_fp12_inv_cyc_t(u[i - 1], t);
				} else {
					fp12_copy(u[i - 1], t);
				}
			}

			sm9_fp12_back_cyc_sim_t(u, u, w - 1);

			fp12_copy(c, a);
			for (i = 0; i < w - 1; i++) {
				sm9_fp12_mul_t(c, c, u[i]);
			}
		} else {
			for (j = 0, i = 0; i < len; i++) {
				k = (b[i] < 0 ? -b[i] : b[i]);
				for (; j < k; j++) {
					sm9_fp12_sqr_pck_t(t, t);
				}
				if (b[i] < 0) {
					sm9_fp12_inv_cyc_t(u[i], t);
				} else {
					fp12_copy(u[i], t);
				}
			}

			sm9_fp12_back_cyc_sim_t(u, u, w);

			fp12_copy(c, u[0]);
			for (i = 1; i < w; i++) {
				sm9_fp12_mul_t(c, c, u[i]);
			}
		}

		if (sign == RLC_NEG) {
			sm9_fp12_inv_cyc_t(c, c);
		}
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		for (i = 0; i < w; i++) {
			fp12_free(u[i]);
		}
		fp12_free(t);
		RLC_FREE(u);
	}
}

void sm9_fp12_frb_t(fp12_t c, fp12_t a, int i) {

	fp12_copy(c, a);
	for (; i % 12 > 0; i--) {
		fp2_frb(c[0][0], c[0][0], 1);
		fp2_frb(c[1][1], c[1][1], 1);
		fp2_frb(c[1][0], c[1][0], 1);
		fp2_mul_frb(c[1][1], c[1][1], 1, 2);
		fp2_mul_frb(c[1][0], c[1][0], 1, 4);

		fp2_frb(c[0][2], c[0][2], 1);
		fp2_frb(c[0][1], c[0][1], 1);
		fp2_frb(c[1][2], c[1][2], 1);
		fp2_mul_frb(c[0][2], c[0][2], 1, 1);
		fp2_mul_frb(c[0][1], c[0][1], 1, 3);
		fp2_mul_frb(c[1][2], c[1][2], 1, 5);
	}
}

void sm9_fp12_conv_cyc_t(fp12_t c, fp12_t a) {
	fp12_t t;

	fp12_null(t);

	RLC_TRY {
		fp12_new(t);

		/* First, compute c = a^(p^6 - 1). */
		/* t = a^{-1}. */
		sm9_fp12_inv_t(t, a);
		/* c = a^(p^6). */
		sm9_fp12_inv_cyc_t(c, a);
		/* c = a^(p^6 - 1). */
		sm9_fp12_mul_t(c, c, t);

		/* Second, compute c^(p^2 + 1). */
		/* t = c^(p^2). */
		sm9_fp12_frb_t(t, c, 2);

		/* c = c^(p^2 + 1). */
		sm9_fp12_mul_t(c, c, t);
	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		fp12_free(t);
	}
}

#include <inttypes.h>
void sm9_ep2_pi1(ep2_t R, const ep2_t P)
{
 //const c = 0x3f23ea58e5720bdb843c6cfa9c08674947c5c86e0ddd04eda91d8354377b698bn;
 fp_t c = {0x1a98dfbd4575299f, 0x9ec8547b245c54fd, 0xf51f5eac13df846c, 0x9ef74015d5a16393};
 // fp_null(c);
 // fp_new(c);

 // char c_str[] = "3F23EA58E5720BDB843C6CFA9C08674947C5C86E0DDD04EDA91D8354377B698B";

 // fp_read_str(c, c_str, strlen(c_str), 16);
 // printf("c[0] = %"PRIx64"\n", c[0]);
 // printf("c[1] = %"PRIx64"\n", c[1]);
 // printf("c[2] = %"PRIx64"\n", c[2]);
 // printf("c[3] = %"PRIx64"\n", c[3]);
 // return 1;

 sm9_fp2_conjugate(R->x, P->x);  // X[0], -X[1]
 sm9_fp2_conjugate(R->y, P->y);
 sm9_fp2_conjugate(R->z, P->z);
 sm9_fp2_mul_fp(R->z, R->z, c);

 fp_free(c);
}

void sm9_ep2_pi2(ep2_t R, const ep2_t P)
{
 //c = 0xf300000002a3a6f2780272354f8b78f4d5fc11967be65334
 fp_t c = {0xb626197dce4736ca, 0x8296b3557ed0186, 0x9c705db2fd91512a, 0x1c753e748601c992};
 // fp_null(c);
 // fp_new(c);

 // char c_str[] = "F300000002A3A6F2780272354F8B78F4D5FC11967BE65334";

 // fp_read_str(c, c_str, strlen(c_str), 16);
 // printf("c[0] = %"PRIx64"\n", c[0]);
 // printf("c[1] = %"PRIx64"\n", c[1]);
 // printf("c[2] = %"PRIx64"\n", c[2]);
 // printf("c[3] = %"PRIx64"\n", c[3]);
 // return 1;

 fp2_copy(R->x, P->x);
 fp2_neg(R->y, P->y);
 sm9_fp2_mul_fp(R->z, P->z, c);

 fp_free(c);
}

void sm9_ep2_pi(ep2_t R, const ep2_t P){
	char pi_x[] = "B640000002A3A6F0E303AB4FF2EB2052A9F02115CAEF75E70F738991676AF24A";
	char pi_y[] = "49DB721A269967C4E0A8DEBC0783182F82555233139E9D63EFBD7B54092C756C";
	fp_t pix,piy;

	fp_read_str(pix, pi_x, strlen(pi_x), 16);
    fp_read_str(piy, pi_y, strlen(pi_y), 16);

	sm9_fp2_conjugate(R->x, P->x);  // X[0], -X[1]
 	sm9_fp2_conjugate(R->y, P->y);
	sm9_fp2_mul_fp(R->x,R->x,pix);
	sm9_fp2_mul_fp(R->y,R->y,piy);
}

void sm9_eval_g_line(fp12_t num, fp12_t den, ep2_t T, ep2_t P, ep_t Q){
	const fp_t *XP = P->x;
	const fp_t *YP = P->y;
	const fp_t *ZP = P->z;
	const fp_t *XT = T->x;
	const fp_t *YT = T->y;
	const fp_t *ZT = T->z;
	const uint64_t *xQ = Q->x;
	const uint64_t *yQ = Q->y;

	fp_t *a0 = num[0][0];
	fp_t *a1 = num[0][1];
	fp_t *a4 = num[1][1];
	fp_t *b1 = den[0][1];

	fp2_t T0, T1, T2, T3, T4;
	// fp2_t two_inv;
	bn_t three;

	fp2_null(T0);
	fp2_null(T1);
	fp2_null(T2);
	fp2_null(T3);
	fp2_null(T4);

	// fp2_null(two_inv);
	bn_null(three);

	fp2_new(T0);
	fp2_new(T1);
	fp2_new(T2);
	fp2_new(T3);
	fp2_new(T4);
	// fp2_new(two_inv);
	bn_new(three);

	fp12_set_dig(num, 0);
	fp12_set_dig(den, 0);
	// fp2_set_dig(two_inv, 2);
	// fp2_inv(two_inv, two_inv);
	bn_set_dig(three, 3);

	fp2_sqr(T0, ZP);
	fp2_mul(T1, T0, XT);
	fp2_mul(T0, T0, ZP);
	fp2_sqr(T2, ZT);
	fp2_mul(T3, T2, XP);
	fp2_mul(T2, T2, ZT);
	fp2_mul(T2, T2, YP);
	fp2_sub(T1, T1, T3);
	fp2_mul(T1, T1, ZT);
	fp2_mul(T1, T1, ZP);
	fp2_mul(T4, T1, T0);
	fp2_copy(b1, T4);

	fp2_mul(T1, T1, YP);
	fp2_mul(T3, T0, YT);
	fp2_sub(T3, T3, T2);
	fp2_mul(T0, T0, T3);
	sm9_fp2_mul_fp(T0, T0, xQ);
	fp2_copy(a4, T0);

	fp2_mul(T3, T3, XP);
	fp2_mul(T3, T3, ZP);
	fp2_sub(T1, T1, T3);
	fp2_copy(a0, T1);

	sm9_fp2_mul_fp(T2, T4, yQ);
	fp2_neg(T2, T2);
	fp2_copy(a1, T2);

	fp2_free(T0);
	fp2_free(T1);
	fp2_free(T2);
	fp2_free(T3);
	fp2_free(T4);
	// fp2_free(two_inv);
	bn_free(three);
}

static void sm9_eval_g_line_no_den(fp12_t num, fp12_t den, ep2_t T, ep2_t P, ep_t Q){
	const fp_t *XP = P->x;
	const fp_t *YP = P->y;
	const fp_t *ZP = P->z;
	const fp_t *XT = T->x;
	const fp_t *YT = T->y;
	const fp_t *ZT = T->z;
	const uint64_t *xQ = Q->x;
	const uint64_t *yQ = Q->y;

	fp_t *a0 = num[0][0];
	fp_t *a1 = num[0][1];
	fp_t *a4 = num[1][1];
	// fp_t *b1 = den[0][1];

	fp2_t T0, T1, T2, T3, T4;
	// fp2_t two_inv;
	bn_t three;

	fp2_null(T0);
	fp2_null(T1);
	fp2_null(T2);
	fp2_null(T3);
	fp2_null(T4);

	// fp2_null(two_inv);
	bn_null(three);

	fp2_new(T0);
	fp2_new(T1);
	fp2_new(T2);
	fp2_new(T3);
	fp2_new(T4);
	// fp2_new(two_inv);
	bn_new(three);

	fp12_set_dig(num, 0);
	fp12_set_dig(den, 0);
	// fp2_set_dig(two_inv, 2);
	// fp2_inv(two_inv, two_inv);
	bn_set_dig(three, 3);

	fp2_sqr(T0, ZP);
	fp2_mul(T1, T0, XT);
	fp2_mul(T0, T0, ZP);
	fp2_sqr(T2, ZT);
	fp2_mul(T3, T2, XP);
	fp2_mul(T2, T2, ZT);
	fp2_mul(T2, T2, YP);
	fp2_sub(T1, T1, T3);
	fp2_mul(T1, T1, ZT);
	fp2_mul(T1, T1, ZP);
	fp2_mul(T4, T1, T0);
	// fp2_copy(b1, T4);

	fp2_mul(T1, T1, YP);
	fp2_mul(T3, T0, YT);
	fp2_sub(T3, T3, T2);
	fp2_mul(T0, T0, T3);
	sm9_fp2_mul_fp(T0, T0, xQ);
	fp2_copy(a4, T0);

	fp2_mul(T3, T3, XP);
	fp2_mul(T3, T3, ZP);
	fp2_sub(T1, T1, T3);
	fp2_copy(a0, T1);

	sm9_fp2_mul_fp(T2, T4, yQ);
	fp2_neg(T2, T2);
	fp2_copy(a1, T2);

	fp2_free(T0);
	fp2_free(T1);
	fp2_free(T2);
	fp2_free(T3);
	fp2_free(T4);
	// fp2_free(two_inv);
	bn_free(three);
}

void sm9_eval_g_tangent(fp12_t num, fp12_t den, ep2_t P, ep_t Q){
	// fp_t *x, *y;
	// x = Q->x;
	// y = Q->y;
	const fp_t *XP = P->x;
	const fp_t *YP = P->y;
	const fp_t *ZP = P->z;
	const uint64_t *xQ = Q->x;
	const uint64_t *yQ = Q->y;

	fp_t *a0 = num[0][0];
	fp_t *a1 = num[0][1];
	fp_t *a4 = num[1][1];
	fp_t *b1 = den[0][1];

	fp2_t t0;
	fp2_t t1;
	fp2_t t2;
	// fp2_t two_inv;
	bn_t three;

	fp2_null(t0);
	fp2_null(t1);
	fp2_null(t2);
	// fp2_null(two_inv);
	bn_null(three);

	fp2_new(t0);
	fp2_new(t1);
	fp2_new(t2);
	// fp2_new(two_inv);
	bn_new(three);

	fp12_set_dig(num, 0);
	fp12_set_dig(den, 0);
	// fp2_set_dig(two_inv, 2);
	// fp2_inv(two_inv, two_inv);
	bn_set_dig(three, 3);
	
	fp2_sqr(t0, ZP);
	fp2_mul(t1, t0, ZP);
	fp2_mul(b1, t1, YP);
	sm9_fp2_mul_fp(t2, b1, yQ);
	fp2_neg(a1, t2);
	fp2_sqr(t1, XP);
	fp2_mul(t0, t0, t1);
	sm9_fp2_mul_fp(t0, t0, xQ);
	fp2_mul_dig(t0, t0, 3);
	// fp2_mul(a4, t0, two_inv);
	fp2_hlvm(a4,t0);
	fp2_mul(t1, t1, XP);
	fp2_mul_dig(t1, t1, 3);
	// fp2_mul(t1, t1, two_inv);
	fp2_hlvm(t1,t1);
	fp2_sqr(t0, YP);
	fp2_sub(a0, t0, t1); 

	fp2_free(t0);
	fp2_free(t1);
	fp2_free(t2);
	// fp2_free(two_inv);
	bn_free(three);
}

static void sm9_final_exponent_hard_parter(fp12_t r, const fp12_t f)
{

	const sm9_bn_t a2 = {0xcb27659, 0x0000b98b, 0x019062ed, 0xd8000000, 0, 0, 0, 0};
	const sm9_bn_t a3 = {0x215d941, 0x40000000, 0x2, 0, 0, 0, 0, 0};
	const sm9_bn_t nine = {9,0,0,0,0,0,0,0};

	const bn_t a3_t;
	const bn_t a2_t;
	const bn_t nine_t;

	bn_null(a3_t);
	bn_null(a2_t);
	bn_null(nine_t);
	bn_new(a3_t);
	bn_new(a2_t);
	bn_new(nine_t);

	sm9_bn_to_bn(a3_t,a3);
	sm9_bn_to_bn(a2_t,a2);
	sm9_bn_to_bn(nine_t,nine);


	fp12_t t0, t1, t2, t3;

	fp12_null(t0);
	fp12_null(t1);
	fp12_null(t2);
	fp12_null(t3);

	fp12_new(t0);
	fp12_new(t1);
	fp12_new(t2);
	fp12_new(t3);

	sm9_fp12_pow(t0, f, a3_t);

	//PERFORMANCE_TEST_NEW("sm9_fp12_pow(t0, f, a3_t)",sm9_fp12_pow(t0, f, a3_t));

	sm9_fp12_inv_t(t0, t0);

	sm9_fp12_frb_t(t1,t0,1);
	//sm9_fp12_frobenius(t1, t0);
	
	sm9_fp12_mul_t(t1, t0, t1);

	sm9_fp12_mul_t(t0, t0, t1);
	
	sm9_fp12_frb_t(t2,f,1);
	//sm9_fp12_frobenius(t2, f);
	
	sm9_fp12_mul_t(t3, t2, f);
	sm9_fp12_pow(t3, t3, nine_t);


	sm9_fp12_mul_t(t0, t0, t3);
	sm9_fp12_sqr_t(t3, f);
	sm9_fp12_sqr_t(t3, t3);
	sm9_fp12_mul_t(t0, t0, t3);
	sm9_fp12_sqr_t(t2, t2);
	sm9_fp12_mul_t(t2, t2, t1);
	
	sm9_fp12_frb_t(t1,f,2);
	//PERFORMANCE_TEST_NEW("sm9_fp12_frb_t(t1, f,2)",sm9_fp12_frb_t(t1, f,2));
	//sm9_fp12_frobenius2(t1, f);

	sm9_fp12_mul_t(t1, t1, t2);

	sm9_fp12_pow(t2, t1, a2_t);


	bn_free(tmp);

	sm9_fp12_mul_t(t0, t2, t0);
	sm9_fp12_frb_t(t1,f,3);
	//PERFORMANCE_TEST_NEW("sm9_fp12_frb_t(t1, f,3)",sm9_fp12_frb_t(t1, f,3));
	//sm9_fp12_frobenius3(t1,f);

	sm9_fp12_mul_t(t1, t1, t0);

	fp12_copy(r, t1);

	fp12_free(t0);
	fp12_free(t1);
	fp12_free(t2);
	fp12_free(t3);
}
 
void sm9_pp_pow_bn_t(fp12_t c, fp12_t a) {
	fp12_t y0, y1, y2, y3,T0;
	bn_t x;
	const int *b;
	int l;

	fp12_null(y0);
	fp12_null(y1);
	fp12_null(y2);
	fp12_null(y3);
	fp12_null(T0);
	bn_null(x);

	RLC_TRY {
		fp12_new(y0);
		fp12_new(y1);
		fp12_new(y2);
		fp12_new(y3);
		fp12_new(T0);
		bn_new(x);

		fp_prime_get_par(x);                
		b = fp_prime_get_par_sps(&l);       

		sm9_fp12_conv_cyc_t(c, a);

		sm9_fp12_inv_cyc_t(y0,c);
		sm9_fp12_pow_cyc_sps_t(T0, y0, b, l, RLC_POS);   
		sm9_fp12_sqr_cyc_t(y3,T0);
		//PERFORMANCE_TEST_NEW("RELIC 分圆子群", sm9_fp12_sqr_cyc_t(y3,T0));
		sm9_fp12_frb_t(y2,y3,1);                         
		sm9_fp12_mul_t(y2,y3,y2);
		sm9_fp12_sqr_cyc_t(y2,y2);
		sm9_fp12_mul_t(y2,y3,y2);

		sm9_fp12_mul_t(y1,y3,T0);
		sm9_fp12_pow_cyc_sps_t(T0, y1, b, l, RLC_NEG);
		sm9_fp12_frb_t(y1,T0,2);
		sm9_fp12_mul_t(y1,y0,y1);
		sm9_fp12_inv_cyc_t(T0,T0);
		sm9_fp12_frb_t(y3,T0,1);
		//PERFORMANCE_TEST_NEW("RELIC fro", sm9_fp12_frb_t(y3,T0,1));
		sm9_fp12_mul_t(y3,T0,y3);
		sm9_fp12_sqr_cyc_t(T0,T0);
		sm9_fp12_mul_t(y1,T0,y1);
		
		sm9_fp12_pow_cyc_sps_t(T0, y3, b, l, RLC_NEG);
		sm9_fp12_sqr_cyc_t(T0,T0);
		sm9_fp12_inv_cyc_t(T0,T0);
		sm9_fp12_mul_t(y3,T0,y3);
		
		sm9_fp12_frb_t(T0,c,1);
		sm9_fp12_frb_t(y0,c,2);
		sm9_fp12_mul_t(y0,T0,y0);
		sm9_fp12_frb_t(T0,c,3);
		sm9_fp12_mul_t(y0,T0,y0);

		sm9_fp12_sqr_cyc_t(T0,y3);
		sm9_fp12_mul_t(T0,T0,y2);
		sm9_fp12_mul_t(y3,T0,y0);
		sm9_fp12_mul_t(T0,T0,y1);
		sm9_fp12_sqr_cyc_t(T0,T0);
		sm9_fp12_mul_t(c,T0,y3);


	}
	RLC_CATCH_ANY {
		RLC_THROW(ERR_CAUGHT);
	}
	RLC_FINALLY {
		fp12_free(y0);
		fp12_free(y1);
		fp12_free(y2);
		fp12_free(y3);
		fp12_free(T0);
		bn_free(x);
	}
}

static void sm9_twist_point_neg(ep2_t R,const ep2_t Q){
	fp2_copy(R->x, Q->x);
	fp2_neg(R->y, Q->y);
	fp2_copy(R->z, Q->z);
}

void sm9_pairing(fp12_t r, const ep2_t Q, const ep_t P){
	// a)
	const char *abits = "00100000000000000000000000000000000000010001020200020200101000020";
	
	fp12_t f, g, f_num, f_den, g_num, g_den, fp12_tmp;
	ep2_t T, Q1, Q2, ep2_tmp, neg_Q;
	ep_t _p;
	bn_t n;

	// null
	ep_null(_p);
	bn_null(n);
	ep2_null(T);
	ep2_null(Q1);
	ep2_null(Q2);
	ep2_null(ep2_tmp);
	ep2_null(neg_Q);
	fp12_null(f);
	fp12_null(g);
	fp12_null(f_num);
	fp12_null(f_den);
	fp12_null(g_num);
	fp12_null(g_den);
	fp12_null(fp12_tmp);

	ep_new(_p);
	bn_new(n);
	ep2_new(T);
	ep2_new(Q1);
	ep2_new(Q2);
	ep2_new(ep2_tmp);
	ep2_new(neg_Q);
	fp12_new(f);
	fp12_new(g);
	fp12_new(f_num);
	fp12_new(f_den);
	fp12_new(g_num);
	fp12_new(g_den);
	fp12_new(fp12_tmp);

	sm9_twist_point_neg(neg_Q,Q);

	// b)
	ep2_copy(T, Q);
	fp12_set_dig(f_num, 1);
	fp12_set_dig(f_den, 1);

	for(size_t i = 0; i < strlen(abits); i++)
	{
		// c)
		sm9_fp12_sqr_t(f_num, f_num);

		sm9_eval_g_tangent(g_num, g_den, T, P);
		sm9_fp12_mul_sparse(f_num, f_num, g_num);

		ep2_dbl_projc(T, T);
		// c.2)
		if (abits[i] == '1'){
			sm9_eval_g_line_no_den(g_num, g_den, T, Q, P);
			sm9_fp12_mul_sparse(f_num, f_num, g_num);

			ep2_add_projc(T, T, Q);  // T = T + Q
		}
		else if(abits[i] == '2'){
			sm9_eval_g_line_no_den(g_num, g_den, T, neg_Q, P);
			sm9_fp12_mul_sparse(f_num, f_num, g_num);

			ep2_add_projc(T, T, neg_Q);  // T = T - Q
		}
	}
	// d)
	sm9_ep2_pi1(Q1, Q);  // Q1 = pi_q(Q)
	sm9_ep2_pi2(Q2, Q);  // Q2 = pi_{q^2}(Q), Q2 = -Q2
	
	// e)
	sm9_eval_g_line(g_num, g_den, T, Q1, P);  // g = g_{T,Q1}(P)
	sm9_fp12_mul_sparse(f_num, f_num, g_num);  // f = f * g = f * g_{T,Q1}(P)
	ep2_add_projc(T, T, Q1);  // T = T + Q1
	// f)
	sm9_eval_g_line(g_num, g_den, T, Q2, P);  // g = g_{T,-Q2}(P)
	sm9_fp12_mul_sparse(f_num, f_num, g_num);  // f = f * g = f * g_{T,-Q2}(P)
	// sm9_fp12_mul_sparse2(f_den, f_den, g_den);
	//	ep2_add(T, T, Q2);  // T = T - Q2

	// g)
	// sm9_fp12_inv_t(f_den, f_den);  // f_den = f_den^{-1}
	// sm9_fp12_mul_t(r, f_num, f_den);  // r = f_num*f_den = f
	fp12_copy(r, f_num);
	sm9_pp_pow_bn_t(r,r); // r = f^{(q^12-1)/r'}

	ep_free(_p);
	bn_free(n);
	ep2_free(T);
	ep2_free(Q1);
	ep2_free(Q2);
	ep2_free(ep2_tmp);
	ep2_free(neg_Q);
	fp12_free(f);
	fp12_free(g);
	fp12_free(f_num);
	fp12_free(f_den);
	fp12_free(g_num);
	fp12_free(g_den);
	fp12_free(fp12_tmp);
	return ;
}


static int sm9_barrett_bn_cmp(const sm9_barrett_bn_t a, const sm9_barrett_bn_t b)
{
	int i;
	for (i = 8; i >= 0; i--) {
		if (a[i] > b[i])
			return 1;
		if (a[i] < b[i])
			return -1;
	}
	return 0;
}

static void sm9_barrett_bn_add(sm9_barrett_bn_t r, const sm9_barrett_bn_t a, const sm9_barrett_bn_t b)
{
	int i;
	r[0] = a[0] + b[0];
	for (i = 1; i < 9; i++) {
		r[i] = a[i] + b[i] + (r[i-1] >> 32);
	}
	for (i = 0; i < 8; i++) {
		r[i] &= 0xffffffff;
	}
}

static void sm9_barrett_bn_sub(sm9_barrett_bn_t ret, const sm9_barrett_bn_t a, const sm9_barrett_bn_t b)
{
	sm9_barrett_bn_t r;
	int i;
	r[0] = ((uint64_t)1 << 32) + a[0] - b[0];
	for (i = 1; i < 8; i++) {
		r[i] = 0xffffffff + a[i] - b[i] + (r[i - 1] >> 32);
		r[i - 1] &= 0xffffffff;
	}
	r[i] = a[i] - b[i] + (r[i - 1] >> 32) - 1;
	r[i - 1] &= 0xffffffff;
	for (i = 0; i < 9; i++) {
		ret[i] = r[i];
	}
}

static int sm9_bn_cmp(const sm9_bn_t a, const sm9_bn_t b)
{
	int i;
	for (i = 7; i >= 0; i--) {
		if (a[i] > b[i])
			return 1;
		if (a[i] < b[i])
			return -1;
	}
	return 0;
}

static void sm9_bn_copy(sm9_bn_t r, const sm9_bn_t a)
{
	memcpy(r, a, sizeof(sm9_bn_t));
}

static void sm9_bn_sub(sm9_bn_t ret, const sm9_bn_t a, const sm9_bn_t b)
{
	int i;
	sm9_bn_t r;
	r[0] = ((uint64_t)1 << 32) + a[0] - b[0];
	for (i = 1; i < 7; i++) {
		r[i] = 0xffffffff + a[i] - b[i] + (r[i - 1] >> 32);
		r[i - 1] &= 0xffffffff;
	}
	r[i] = a[i] - b[i] + (r[i - 1] >> 32) - 1;
	r[i - 1] &= 0xffffffff;
	sm9_bn_copy(ret, r);
}


// 把Ha当作一个长度为40的字节数组
void sm9_fn_from_hash(bn_t h, const uint8_t Ha[40])
{
	uint64_t s[18] = {0};
	sm9_barrett_bn_t zh, zl, q;
	uint64_t w;
	int i, j;

	sm9_bn_t h_bn;

	/* s = Ha -> int */
	for (int i = 0; i < 10; i++) {
		for (int j = 0; j < 4; j++) {
			s[i] <<= 8;
			s[i] += Ha[4 * (9-i) + j];
		}
	}

	/* zl = z mod (2^32)^9 = z[0..8]
	 * zh = z // (2^32)^7 = z[7..15] */
	for (i = 0; i < 9; i++) {
		zl[i] = s[i];
		zh[i] = s[7 + i];
	}

	/* q = zh * mu // (2^32)^9 */
	for (i = 0; i < 18; i++) {
		s[i] = 0;
	}
	for (i = 0; i < 9; i++) {
		w = 0;
		for (j = 0; j < 9; j++) {
			w += s[i + j] + zh[i] * SM9_MU_N_MINUS_ONE[j]; //
			s[i + j] = w & 0xffffffff;
			w >>= 32;
		}
		s[i + 9] = w;
	}
	for (i = 0; i < 9; i++) {
		q[i] = s[9 + i];
	}

	/* q = q * p mod (2^32)^9 */
	for (i = 0; i < 18; i++) {
		s[i] = 0;
	}
	for (i = 0; i < 9; i++) {
		w = 0;
		for (j = 0; j < 8; j++) {
			w += s[i + j] + q[i] * SM9_N_MINUS_ONE[j];
			s[i + j] = w & 0xffffffff;
			w >>= 32;
		}
		s[i + 8] = w;
	}
	for (i = 0; i < 9; i++) {
		q[i] = s[i];
	}

	/* h = zl - q (mod (2^32)^9) */

	if (sm9_barrett_bn_cmp(zl, q)) {
		sm9_barrett_bn_sub(zl, zl, q);
	} else {
		sm9_barrett_bn_t c = {0,0,0,0,0,0,0,0,0x100000000};
		sm9_barrett_bn_sub(q, c, q);
		sm9_barrett_bn_add(zl, q, zl);
	}

	for (i = 0; i < 8; i++) {
		h_bn[i] = zl[i];
	}

	h_bn[7] += (zl[8] << 32);

	/* while h >= (n-1) do: h = h - (n-1) */
	while (sm9_bn_cmp(h_bn, SM9_N_MINUS_ONE) >= 0) {
		sm9_bn_sub(h_bn, h_bn, SM9_N_MINUS_ONE);
	}

	sm9_bn_to_bn(h, h_bn);
	bn_add_dig(h,h,1);

}

#include <stdio.h>

// h1 = H1(id||hid, N)
int sm9_hash1(bn_t h1, const char *id, size_t idlen, uint8_t hid)
{
	SM3_CTX ctx;
	uint8_t prefix[1] = { SM9_HASH1_PREFIX };
    // ct1表示32比特的计数器
	uint8_t ct1[4] = {0x00, 0x00, 0x00, 0x01};
	uint8_t ct2[4] = {0x00, 0x00, 0x00, 0x02};
	uint8_t Ha[64];

    // hv(0x01||Z||ct)，其中Z=id||hid
	sm3_init(&ctx);
	sm3_update(&ctx, prefix, sizeof(prefix));
	sm3_update(&ctx, (uint8_t *)id, idlen);
	sm3_update(&ctx, &hid, 1);
	sm3_update(&ctx, ct1, sizeof(ct1));
	sm3_finish(&ctx, Ha);

	sm3_init(&ctx);
	sm3_update(&ctx, prefix, sizeof(prefix));
	sm3_update(&ctx, (uint8_t *)id, idlen);
	sm3_update(&ctx, &hid, 1);
	sm3_update(&ctx, ct2, sizeof(ct2));
	sm3_finish(&ctx, Ha + 32);

    // h1 = (Ha mod n-1) + 1
	sm9_fn_from_hash(h1, Ha);
	return 1;
}

int sm9_exch_master_key_extract_key(SM9_ENC_MASTER_KEY *msk, const char *id, size_t idlen,
	SM9_ENC_KEY *key)
{
	bn_t t,group_order;

	bn_null(t);
	bn_new(t);
	bn_null(group_order);
	bn_new(group_order);
	g1_get_ord(group_order);

	// t1 = H1(ID || hid, N) + ke
	sm9_hash1(t, id, idlen, SM9_HID_EXCH);
	bn_add(t, t, msk->ke);
	if (bn_is_zero(t)) {
		error_print();
		return -1;
	}

	// t2 = ke * t1^-1
	
	bn_mod_inv(t,t,group_order);
	bn_mul(t,t,msk->ke);
	
	// de = t2 * P2
	ep2_mul_gen(key->de,t);
	ep_copy(key->Ppube,msk->Ppube);
	//key->Ppube = msk->Ppube;
	bn_free(t);
	bn_free(group_order);
	return 1;
}


int sm9_enc_master_key_extract_key(SM9_ENC_MASTER_KEY *msk, const char *id, size_t idlen,
	SM9_ENC_KEY *key)
{
	bn_t t,group_order;

	bn_null(t);
	bn_new(t);
	bn_null(group_order);
	bn_new(group_order);
	g1_get_ord(group_order);

	// t1 = H1(ID || hid, N) + ke
	sm9_hash1(t, id, idlen, SM9_HID_ENC);
	bn_add(t, t, msk->ke);
	if (bn_is_zero(t)) {
		error_print();
		return -1;
	}

	// t2 = ke * t1^-1
	
	bn_mod_inv(t,t,group_order);
	bn_mul(t,t,msk->ke);
	
	// de = t2 * P2
	ep2_mul_gen(key->de,t);
	ep_copy(key->Ppube,msk->Ppube);
	//key->Ppube = msk->Ppube;
	bn_free(t);
	bn_free(group_order);
	return 1;
}

// 根据签名主密钥和用户id生成签名私钥
int sm9_sign_master_key_extract_key(SM9_SIGN_MASTER_KEY *msk, const char *id, size_t idlen, SM9_SIGN_KEY *key)
{
	bn_t t,N;

	bn_null(t);
	bn_new(t);
	bn_null(t1);
	bn_new(N);

	// t1 = H1(ID || hid, N) + ks
	sm9_hash1(t, id, idlen, SM9_HID_SIGN);  // t = H1(ID || hid, N)
	bn_add(t, t, msk->ks);                  // t = t + ks
	if (bn_is_zero(t)) {
		// 如果t=0，需要重新产生签名主私钥，计算和公开签名主公钥，并更新已有用户的签名私钥
		error_print();
		return -1;
	}

	// t2 = ks * t1^-1 mod N
	bn_read_str(N,SM9_N,strlen(SM9_N),16);
	bn_mod_inv(t,t,N);
	bn_mul(t,t,msk->ks);
	
	// ds = t2 * P1
	ep_mul_gen(key->ds,t);
	ep2_copy(key->Ppubs, msk->Ppubs);

	bn_free(t);
	bn_free(t1);
	return 1;
}

int sm9_do_sign_prestep1(const SM9_SIGN_KEY *key, const SM3_CTX *sm3_ctx, SM9_SIGNATURE *sig)
{
	uint8_t wbuf[32 * 12];
	SM3_CTX ctx = *sm3_ctx;
	SM3_CTX tmp_ctx;
	uint8_t ct1[4] = {0,0,0,1};
	uint8_t ct2[4] = {0,0,0,2};
	uint8_t Ha[64];

	sm9_bn_t r;
	fp12_t g;
	ep_t SM9_P1;
	fp_null(r);
	fp_new(r);
	fp12_null(g);
	fp12_new(g);

	ep_null(SM9_P1);
	ep_new(SM9_P1);
	
	g1_get_gen(SM9_P1);

	double begin, end;
	uint8_t bin[12 * RLC_FP_BYTES];
	uint8_t readbin[12 * RLC_FP_BYTES];
	// A1: g = e(P1, Ppubs)

	sm9_pairing(g, key->Ppubs, SM9_P1);
	fp12_write_bin(bin, sizeof(bin), g, 0);
	//format_bytes(stdout, 0, 0, "bin written", bin, sizeof(bin));
	FILE *fp = NULL;
	fp = fopen("pairing_data.da","w");
	fwrite(bin,sizeof(uint8_t),sizeof(bin),fp);
	//fputs(bin,fp);
	fclose(fp);

	//fp12_read_bin(b, bin, sizeof(bin));	
	gmssl_secure_clear(&r, sizeof(r));
	gmssl_secure_clear(&g, sizeof(g));
	gmssl_secure_clear(wbuf, sizeof(wbuf));
	gmssl_secure_clear(&tmp_ctx, sizeof(tmp_ctx));
	gmssl_secure_clear(Ha, sizeof(Ha));

	return 1;
}

//enc
int sm9_ciphertext_to_der(const ep_t C1, const uint8_t *c2, size_t c2len,
	const uint8_t c3[SM3_HMAC_SIZE], uint8_t **out, size_t *outlen)
{
	int en_type = SM9_ENC_TYPE_XOR;
	uint8_t c1[65];
	size_t len = 0;

	ep_write_bin(c1,65,C1,0);
	//sm9_point_to_uncompressed_octets(C1, c1);

	if (asn1_int_to_der(en_type, NULL, &len) != 1
		|| asn1_bit_octets_to_der(c1, sizeof(c1), NULL, &len) != 1
		|| asn1_octet_string_to_der(c3, SM3_HMAC_SIZE, NULL, &len) != 1
		|| asn1_octet_string_to_der(c2, c2len, NULL, &len) != 1
		|| asn1_sequence_header_to_der(len, out, outlen) != 1
		|| asn1_int_to_der(en_type, out, outlen) != 1
		|| asn1_bit_octets_to_der(c1, sizeof(c1), out, outlen) != 1
		|| asn1_octet_string_to_der(c3, SM3_HMAC_SIZE, out, outlen) != 1
		|| asn1_octet_string_to_der(c2, c2len, out, outlen) != 1) {
		error_print();
		return -1;
	}
	return 1;
}

//dec
int sm9_ciphertext_from_der(ep_t C1, const uint8_t **c2, size_t *c2len,
	const uint8_t **c3, const uint8_t **in, size_t *inlen)
{
	int ret;
	const uint8_t *d;
	size_t dlen;
	int en_type;
	const uint8_t *c1;
	size_t c1len;
	size_t c3len;

	if ((ret = asn1_sequence_from_der(&d, &dlen, in, inlen)) != 1) {
		if (ret < 0) error_print();
		return ret;
	}
	if (asn1_int_from_der(&en_type, &d, &dlen) != 1
		|| asn1_bit_octets_from_der(&c1, &c1len, &d, &dlen) != 1
		|| asn1_octet_string_from_der(c3, &c3len, &d, &dlen) != 1
		|| asn1_octet_string_from_der(c2, c2len, &d, &dlen) != 1
		|| asn1_length_is_zero(dlen) != 1) {
		error_print();
		return -1;
	}
	if (en_type != SM9_ENC_TYPE_XOR) {
		error_print();
		return -1;
	}
	if (c1len != 65) {
		error_print();
		return -1;
	}
	if (c3len != SM3_HMAC_SIZE) {
		error_print();
		return -1;
	}
	ep_read_bin(C1,c1,65);
	return 1;
}

//sign
int sm9_signature_to_der(const SM9_SIGNATURE *sig, uint8_t **out, size_t *outlen)
{
	
	uint8_t hbuf[32];
	uint8_t Sbuf[65];
	size_t len = 0;

	// sm9_fn_to_bytes(sig->h, hbuf);
	bn_write_bin(hbuf, 32, sig->h);
	//sm9_point_to_uncompressed_octets(&sig->S, Sbuf);
	ep_write_bin(Sbuf,65,sig->S,0);

	if (asn1_octet_string_to_der(hbuf, sizeof(hbuf), NULL, &len) != 1
		|| asn1_bit_octets_to_der(Sbuf, sizeof(Sbuf), NULL, &len) != 1
		|| asn1_sequence_header_to_der(len, out, outlen) != 1
		|| asn1_octet_string_to_der(hbuf, sizeof(hbuf), out, outlen) != 1
		|| asn1_bit_octets_to_der(Sbuf, sizeof(Sbuf), out, outlen) != 1) {
		error_print();
		return -1;
	}

	return 1;
}

//verify
int sm9_signature_from_der(SM9_SIGNATURE *sig, const uint8_t **in, size_t *inlen)
{
	int ret;
	const uint8_t *d;
	size_t dlen;
	const uint8_t *h;
	size_t hlen;
	const uint8_t *S;
	size_t Slen;

	if ((ret = asn1_sequence_from_der(&d, &dlen, in, inlen)) != 1) {
		if (ret < 0) error_print();
		return ret;
	}
	if (asn1_octet_string_from_der(&h, &hlen, &d, &dlen) != 1
		|| asn1_bit_octets_from_der(&S, &Slen, &d, &dlen) != 1
		|| asn1_check(hlen == 32) != 1
		|| asn1_check(Slen == 65) != 1
		|| asn1_length_is_zero(dlen) != 1) {
		error_print();
		return -1;
	}
	bn_read_bin(sig->h,h,hlen);
	ep_read_bin(sig->S,S,Slen);

	return 1;
}

int sm9_kem_encrypt(const SM9_ENC_KEY *mpk, const char *id, size_t idlen,
	size_t klen, uint8_t *kbuf, ep_t C)
{	
	bn_t r,N;
	fp12_t w;
	bn_null(r);
	bn_new(r);
	bn_null(N);
	bn_new(N);
	fp12_null(w);
	fp12_new(w);

	ep2_t SM9_P2;
	ep2_null(SM9_P2);
	ep2_new(SM9_P2);
	g2_get_gen(SM9_P2);

	bn_read_str(N,SM9_N,strlen(SM9_N),16);
	bn_sub_dig(N,N,1);
	uint8_t wbuf[32 * 12];
	uint8_t fubw[32 * 12];
	uint8_t cbuf[65];
	SM3_KDF_CTX kdf_ctx;

	// A1: Q = H1(ID||hid,N) * P1 + Ppube
	sm9_hash1(r, id, idlen, SM9_HID_ENC);
	ep_mul_gen(C,r);
	ep_add(C,C,mpk->Ppube);
	//just for correctness test
	char kem_r[] = "74015F8489C01EF4270456F9E6475BFB602BDE7F33FD482AB4E3684A6722";
	char enc_r[] = "AAC0541779C8FC45E3E2CB25C12B5D2576B2129AE8BB5EE2CBE5EC9E785C";
	
	do {
		// A2: rand r in [1, N-1]
		do{
			bn_rand(r,RLC_POS,256);
		}while((bn_cmp_dig(r,1) == -1) || (bn_cmp(r,N) == 1));
		
		bn_read_str(r,kem_r,strlen(kem_r),16);
		// A3: C1 = r * Q
		ep_mul(C,C,r);

		ep_write_bin(cbuf,65,C,0);
		//sm9_point_to_uncompressed_octets(C, cbuf);

		// A4: g = e(Ppube, P2)
		sm9_pairing(w,SM9_P2,mpk->Ppube);

		// A5: w = g^r
		sm9_fp12_pow(w, w, r);
		fp12_write_bin(wbuf,32*12,w,0);
		for(int i = 0;i<384;i++){
			fubw[(11-i/32)*32+i%32] = wbuf[i];
		}
		// A6: K = KDF(C || w || ID_B, klen), if K == 0, goto A2
		sm3_kdf_init(&kdf_ctx, klen);
		sm3_kdf_update(&kdf_ctx, cbuf + 1, 64);
		sm3_kdf_update(&kdf_ctx, fubw, sizeof(fubw));
		sm3_kdf_update(&kdf_ctx, (uint8_t *)id, idlen);
		sm3_kdf_finish(&kdf_ctx, kbuf);

	} while (mem_is_zero(kbuf, klen) == 1);

	bn_free(r);
	fp12_free(w);
	ep2_free(SM9_P2);
	gmssl_secure_clear(wbuf, sizeof(wbuf));
	gmssl_secure_clear(fubw, sizeof(fubw));
	gmssl_secure_clear(&kdf_ctx, sizeof(kdf_ctx));

	//when using kem, klen = klen - datalen(20)

	// A7: output (K, C)
	return 1;
}

int sm9_kem_decrypt(const SM9_ENC_KEY *key, const char *id, size_t idlen, const ep_t C,
	size_t klen, uint8_t *kbuf)
{
	fp12_t w;
	fp12_null(w);
	fp12_new(w);
	uint8_t wbuf[32 * 12];
	uint8_t fubw[32 * 12];
	uint8_t cbuf[65];
	SM3_KDF_CTX kdf_ctx;

	// B1: check C in G1

	ep_write_bin(cbuf,65,C,0);
	//sm9_point_to_uncompressed_octets(C, cbuf);

	// B2: w = e(C, de);

	sm9_pairing(w, key->de, C);
	fp12_write_bin(wbuf, 32*12, w, 0);  // pack表示是否压缩
	// A4: h = H2(M || w, N)
	// hlen = 8*(5*bitlen(N)/32) = 8*40，8*40表示的是比特长度，也就是40字节
	for(int i = 0;i<384;i++){
		fubw[(11-i/32)*32+i%32] = wbuf[i];
	}

	// B3: K = KDF(C || w || ID, klen)
	sm3_kdf_init(&kdf_ctx, klen);
	sm3_kdf_update(&kdf_ctx, cbuf + 1, 64);
	sm3_kdf_update(&kdf_ctx, fubw, sizeof(fubw));
	sm3_kdf_update(&kdf_ctx, (uint8_t *)id, idlen);
	sm3_kdf_finish(&kdf_ctx, kbuf);

	if (mem_is_zero(kbuf, klen)) {
		error_print();
		return -1;
	}
	fp12_free(w);
	gmssl_secure_clear(wbuf, sizeof(wbuf));
	gmssl_secure_clear(fubw, sizeof(fubw));
	gmssl_secure_clear(&kdf_ctx, sizeof(kdf_ctx));

	// B4: output K
	return 1;
}
//aa

int sm9_do_encrypt(const SM9_ENC_KEY *mpk, const char *id, size_t idlen,
	const uint8_t *in, size_t inlen,
	ep_t C1, uint8_t *c2, uint8_t c3[SM3_HMAC_SIZE])
{
	SM3_HMAC_CTX hmac_ctx;
	uint8_t K[inlen + 32];

	if (sm9_kem_encrypt(mpk, id, idlen, sizeof(K), K, C1) != 1) {
		error_print();
		return -1;
	}
	gmssl_memxor(c2, K, in, inlen);

	//sm3_hmac(K + inlen, 32, c2, inlen, c3);
	sm3_hmac_init(&hmac_ctx, K + inlen, SM3_HMAC_SIZE);
	sm3_hmac_update(&hmac_ctx, c2, inlen);
	sm3_hmac_finish(&hmac_ctx, c3);
	gmssl_secure_clear(&hmac_ctx, sizeof(hmac_ctx));
	return 1;

}

int sm9_do_decrypt(const SM9_ENC_KEY *key, const char *id, size_t idlen,
	const ep_t C1, const uint8_t *c2, size_t c2len, const uint8_t c3[SM3_HMAC_SIZE],
	uint8_t *out)
{
	SM3_HMAC_CTX hmac_ctx;
	uint8_t k[SM9_MAX_PLAINTEXT_SIZE + SM3_HMAC_SIZE];
	uint8_t mac[SM3_HMAC_SIZE];

	if (c2len > SM9_MAX_PLAINTEXT_SIZE) {
		error_print();
		return -1;
	}

	if (sm9_kem_decrypt(key, id, idlen, C1, sizeof(k), k) != 1) {
		error_print();
		return -1;
	}
	//sm3_hmac(k + c2len, SM3_HMAC_SIZE, c2, c2len, mac);
	sm3_hmac_init(&hmac_ctx, k + c2len, SM3_HMAC_SIZE);
	sm3_hmac_update(&hmac_ctx, c2, c2len);
	sm3_hmac_finish(&hmac_ctx, mac);
	gmssl_secure_clear(&hmac_ctx, sizeof(hmac_ctx));

	if (gmssl_secure_memcmp(c3, mac, sizeof(mac)) != 0) {
		error_print();
		return -1;
	}
	gmssl_memxor(out, k, c2, c2len);
	return 1;
}

int sm9_encrypt(const SM9_ENC_KEY *mpk, const char *id, size_t idlen,
	const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen)
{
	ep_t C1;
	ep_null(C1);
	ep_new(C1);
	uint8_t c2[inlen];
	uint8_t c3[SM3_HMAC_SIZE];

	if (sm9_do_encrypt(mpk, id, idlen, in, inlen, C1, c2, c3) != 1) {
		error_print();
		return -1;
	}
	*outlen = 0;
	if (sm9_ciphertext_to_der(C1, c2, inlen, c3, &out, outlen) != 1) { // FIXME: when out == NULL	
		error_print();
		return -1;
	}
	ep_free(C1);
	return 1;
}

int sm9_decrypt(const SM9_ENC_KEY *key, const char *id, size_t idlen,
	const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen)
{
	ep_t C1;
	ep_null(C1);
	ep_new(C1);
	const uint8_t *c2;
	size_t c2len;
	const uint8_t *c3;

	if (sm9_ciphertext_from_der(C1, &c2, &c2len, &c3, &in, &inlen) != 1
		|| asn1_length_is_zero(inlen) != 1) {
		error_print();
		return -1;
	}

	*outlen = c2len;
	if (!out) {
		return 1;
	}
	if (sm9_do_decrypt(key, id, idlen, C1, c2, c2len, c3, out) != 1) {
		error_print();
		return -1;
	}
	ep_free(C1);
	return 1;
}

int sm9_do_sign(const fp12_t g_in, const SM9_SIGN_KEY *key, const SM3_CTX *sm3_ctx, SM9_SIGNATURE *sig)
{
	uint8_t wbuf[32 * 12];
	uint8_t fubw[32 * 12];
	SM3_CTX ctx = *sm3_ctx;
	SM3_CTX tmp_ctx;
	uint8_t ct1[4] = {0,0,0,1};
	uint8_t ct2[4] = {0,0,0,2};
	uint8_t Ha[64];

	bn_t r;
	bn_t ord;
	fp12_t g,w;
	ep_t SM9_P1;
	bn_null(r);
	bn_new(r);
	bn_null(ord);
	bn_new(ord);

	fp12_null(g);
	fp12_new(g);

	fp12_null(w);
	fp12_new(w);

	ep_null(SM9_P1);
	ep_new(SM9_P1);
	
	g1_get_gen(SM9_P1);
	g1_get_ord(ord);

	char rr[] = "33C8616B06704813203DFD00965022ED15975C662337AED648835DC4B1CBE";
	// A1: g = e(P1, Ppubs)
	if (!g_in)
	{
		sm9_pairing(g, key->Ppubs, SM9_P1);
	}else{
		fp12_copy(g, g_in);	
	}
	
	do {
		// A2: rand r in [1, N-1]
		// if (fp_rand(r) != 1) {
		// 	error_print();
		// 	return -1;
		// }
		// fixed for debug
		bn_read_str(r, rr, strlen(rr), 16);

		// A3: w = g^r
		sm9_fp12_pow(w, g, r);
		fp12_write_bin(wbuf, 32*12, w, 0);  // pack表示是否压缩
		// A4: h = H2(M || w, N)
		// hlen = 8*(5*bitlen(N)/32) = 8*40，8*40表示的是比特长度，也就是40字节		
		for(int i = 0;i<384;i++){
			fubw[(11-i/32)*32+i%32] = wbuf[i];
		}
		sm3_update(&ctx, fubw, sizeof(fubw));  // 02||w
		tmp_ctx = ctx;

		sm3_update(&ctx, ct1, sizeof(ct1));  // 02||w||1
		sm3_finish(&ctx, Ha);                // Ha1
		sm3_update(&tmp_ctx, ct2, sizeof(ct2));  // 02||w||2
		sm3_finish(&tmp_ctx, Ha + 32);           // Ha2

        // 取Ha的前40字节来计算
		sm9_fn_from_hash(sig->h, Ha);  // 这里的参数Ha是大小为40的uint8_t数组, sig->h = (Ha mod (n-1)) + 1;

		// A5: l = (r - h) mod N, if l = 0, goto A2
		bn_sub(r, r, sig->h);
		
		if(r->sign == RLC_NEG){
			bn_add(r,r,ord);
		}
	} while (bn_is_zero(r));  // 如果r为0，返回到A2执行
	// A6: S = l * dsA
	ep_mul(sig->S, key->ds, r);

	bn_free(r);
	bn_free(ord);
	fp12_free(g);
	fp12_free(w);
	ep_free(SM9_P1);
	gmssl_secure_clear(wbuf, sizeof(wbuf));
	gmssl_secure_clear(fubw, sizeof(fubw));
	gmssl_secure_clear(&tmp_ctx, sizeof(tmp_ctx));
	gmssl_secure_clear(Ha, sizeof(Ha));

	return 1;
}

// ----------------- wb_double_sm9_sign begin -------------------
int wb_double_sm9_genT(fp12_t T11[256], fp12_t T12[256], ep_t T2[256], ep_t dsA1, ep_t dsA2,  const SM9_SIGN_KEY *key)
{
	bn_t x;
	bn_t N, tmp;
	fp12_t g,w;
	ep_t SM9_P1;


	bn_null(x);
	bn_new(x);

	bn_null(N);
	bn_new(N);
	bn_null(tmp);
	bn_new(tmp);

	fp12_null(g);
	fp12_new(g);

	ep_null(SM9_P1);
	ep_new(SM9_P1);
	

	g1_get_gen(SM9_P1);
	g1_get_ord(N);

	// A1: g = e(P1, Ppubs)
	sm9_pairing(g, key->Ppubs, SM9_P1);

	for (size_t i = 0; i < 256; i++)
	{
		bn_rand_mod(x, N);
		sm9_fp12_pow(T11[i], g, x);
		sm9_fp12_pow(T12[i], g, x);
		ep_mul(T2[i], key->ds, x);
	}

	bn_rand_mod(x, N);
	ep_mul_gen(dsA2, x);
	ep_sub(dsA1, key->ds, dsA2);
	ep_norm(dsA1, dsA1);
	
	bn_free(r);
	bn_free(x);
	bn_free(y);
	bn_free(N);
	bn_free(tmp);
	fp12_free(g);
	fp12_free(w);
	ep_free(SM9_P1);

	return 1;
}

int wb_double_sm9_do_sign(fp12_t T11[256], fp12_t T12[256], ep_t T2[256], ep_t dsA1, ep_t dsA2, const SM3_CTX *sm3_ctx, SM9_SIGNATURE *sig)
{
	uint8_t wbuf[32 * 12];
	uint8_t rbuf[32], hbuf1[32], hbuf2[32];

	uint8_t fubw[32 * 12];
	SM3_CTX ctx = *sm3_ctx;
	SM3_CTX tmp_ctx, tmp_ctx1, tmp_ctx2;
	uint8_t ct1[4] = {0,0,0,1};
	uint8_t ct2[4] = {0,0,0,2};
	uint8_t Ha[64];

	bn_t r;
	bn_t ord;
	fp12_t w1, w2;
	ep_t S0, S1, S2;

	bn_null(r);
	bn_new(r);
	bn_null(ord);
	bn_new(ord);

	fp12_null(w1);
	fp12_new(w1);
	fp12_null(w2);
	fp12_new(w2);

	ep_null(S0);
	ep_new(S0);
	ep_null(S1);
	ep_new(S1);
	ep_null(S2);
	ep_new(S2);

	ep_set_infty(S0);
	fp12_set_dig(w1, 1);
	fp12_set_dig(w2, 1);

	// ep_set_infty(S1);
	// ep_set_infty(S2);

	g1_get_ord(ord);

	char rr[] = "33C8616B06704813203DFD00965022ED15975C662337AED648835DC4B1CBE";

	// 1. 生成256比特的随机r
	//fp_rand(r);
	bn_read_str(r, rr, strlen(rr), 16);
	bn_write_bin(rbuf, 32, r);
	
	int count=0;
	// 2. 计算w和S1
	for (size_t i = 0; i < 32; i++)
	{
		for (size_t j = 0; j < 8; j++)
		{
			if((rbuf[i]>>j) & 1){
				count += 1;
				sm9_fp12_mul_t(w1, w1, T11[i*8+j]);
				sm9_fp12_mul_t(w2, w2, T12[i*8+j]);
				ep_add(S0, S0, T2[i*8+j]);
			}
		}
	}

	// h1 = H2(M || w1, N)
	tmp_ctx1 = ctx;
	tmp_ctx2 = ctx;
	fp12_write_bin(wbuf, 32*12, w1, 0);
	for(int i = 0;i<384;i++){
		fubw[(11-i/32)*32+i%32] = wbuf[i];
	}
	sm3_update(&tmp_ctx1, fubw, sizeof(fubw));
	tmp_ctx = tmp_ctx1;
	sm3_update(&tmp_ctx1, ct1, sizeof(ct1));
	sm3_finish(&tmp_ctx1, Ha);          
	sm3_update(&tmp_ctx, ct2, sizeof(ct2)); 
	sm3_finish(&tmp_ctx, Ha + 32);
	sm9_fn_from_hash(sig->h, Ha);

	ep_mul(S1, dsA1, sig->h);

	// h2 = H2(M||w1, N)
	// sm3_update(&ctx, data, data_len);  // sm3.update(M)
	fp12_write_bin(wbuf, 32*12, w2, 0);
	for(int i = 0;i<384;i++){
		fubw[(11-i/32)*32+i%32] = wbuf[i];
	}
	sm3_update(&tmp_ctx2, fubw, sizeof(fubw));
	tmp_ctx = tmp_ctx2;
	sm3_update(&tmp_ctx2, ct1, sizeof(ct1));
	sm3_finish(&tmp_ctx2, Ha);          
	sm3_update(&tmp_ctx, ct2, sizeof(ct2)); 
	sm3_finish(&tmp_ctx, Ha + 32);
	sm9_fn_from_hash(sig->h, Ha);

	ep_mul(S2, dsA2, sig->h);
	
	// 4: S = S0 + S1 + S2
	// S1+S2 = [h]dsA
	ep_add(sig->S, S1, S2);
	ep_norm(sig->S, sig->S);

	ep_sub(sig->S, S0, sig->S);
	ep_norm(sig->S, sig->S);

	bn_free(r);
	bn_free(ord);
	fp12_free(g);
	fp12_free(w);
	ep_free(SM9_P1);

	gmssl_secure_clear(wbuf, sizeof(wbuf));
	gmssl_secure_clear(rbuf, sizeof(rbuf));
	gmssl_secure_clear(hbuf1, sizeof(hbuf1));
	gmssl_secure_clear(hbuf2, sizeof(hbuf2));
	gmssl_secure_clear(fubw, sizeof(fubw));
	gmssl_secure_clear(&tmp_ctx, sizeof(tmp_ctx));
	gmssl_secure_clear(Ha, sizeof(Ha));

	return 1;
}


// fp12_t T11[256], ep_t T12[256], fp12_t T2[256], ep_t dsA1, ep_t dsA2, const SM3_CTX *sm3_ctx, SM9_SIGNATURE *sig
int wb_double_sm9_sign_finish(SM9_SIGN_CTX *ctx, fp12_t T11[256], fp12_t T12[256], ep_t T2[256], ep_t dsA1, ep_t dsA2, uint8_t *sig, size_t *siglen)
{
	SM9_SIGNATURE signature;
	
	bn_null(signature.h);
	bn_new(signature.h);
	ep_null(signature.S);
	ep_new(signature.S);

	// 签名
	if (wb_double_sm9_do_sign(T11, T12, T2, dsA1, dsA2, &ctx->sm3_ctx, &signature) != 1) {
		error_print();
		return -1;
	}
	// bn_print(signature.h);
	// ep_print(signature.S);
	*siglen = 0;

	// SM9_SIGNATURE 转成 字节数组
	if (sm9_signature_to_der(&signature, &sig, siglen) != 1) {
		error_print();
		return -1;
	}
	bn_free(signature.h);
	ep_free(signature.S);
	return 1;
}
// ----------------- wb_double_sm9_end begin -------------------


// ----------------- wb_sm9_sign end -------------------

// ----------------- wb_masking_sm9_sign begin -------------------
// T1: {g^{x1}, ... , g^{x256}}
// T2: {[x1]dsA, ... , [x256]dsA}
// T3: {g^{y1}, ... , g^{y256}}
// T4: {[y1-2^0]dsA, ... , [y256-2^255]dsA}
int wb_sm9_genT(fp12_t T1[256], ep_t T2[256], fp12_t T3[256], ep_t T4[256],  const SM9_SIGN_KEY *key)
{
	bn_t r, x, y;
	bn_t N, two_power, tmp;
	fp12_t g;
	ep_t SM9_P1;

	bn_null(r);
	bn_new(r);
	bn_null(x);
	bn_new(x);
	bn_null(y);
	bn_new(y);
	bn_null(N);
	bn_new(N);
	bn_null(two_power);
	bn_new(two_power);
	bn_null(tmp);
	bn_new(tmp);
	fp12_null(g);
	fp12_new(g);

	ep_null(SM9_P1);
	ep_new(SM9_P1);
	
	g1_get_gen(SM9_P1);
	g1_get_ord(N);

	// A1: g = e(P1, Ppubs)
	sm9_pairing(g, key->Ppubs, SM9_P1);
	// ep_print(key->ds);

	bn_set_dig(tmp, 1);
	for (size_t i = 0; i < 256; i++)
	{
		bn_rand_mod(x, N);
		bn_rand_mod(y, N);

		sm9_fp12_pow(T1[i], g, x);

		ep_mul(T2[i], key->ds, x);

		sm9_fp12_pow(T3[i], g, y);
		
		// yi = yi - 2^{i}
		bn_sub(y, y, tmp);
		ep_mul(T4[i], key->ds, y);
		// tmp = 2^i
		bn_mul_dig(tmp, tmp, 2);
	}

	bn_free(r);
	bn_free(x);
	bn_free(y);
	bn_free(N);
	bn_free(tmp);
	bn_free(two_power);
	fp12_free(g);
	fp12_free(w);
	ep_free(SM9_P1);

	return 1;
}

int wb_sm9_do_sign(fp12_t T1[256], ep_t T2[256], ep_t T4[256], const SM3_CTX *sm3_ctx, SM9_SIGNATURE *sig)
{
	uint8_t wbuf[32 * 12];
	uint8_t rbuf[32], hbuf[32];

	uint8_t fubw[32 * 12];
	SM3_CTX ctx = *sm3_ctx;
	SM3_CTX tmp_ctx;
	uint8_t ct1[4] = {0,0,0,1};
	uint8_t ct2[4] = {0,0,0,2};
	uint8_t Ha[64];

	bn_t r;
	bn_t ord;
	fp12_t w;
	ep_t S1, S2;
	
	bn_null(r);
	bn_new(r);
	bn_null(ord);
	bn_new(ord);

	fp12_null(w);
	fp12_new(w);
	fp12_set_dig(w, 1);
	
	ep_set_infty(S1);
	ep_set_infty(S2);
	g1_get_ord(ord);

	char rr[] = "33C8616B06704813203DFD00965022ED15975C662337AED648835DC4B1CBE";

	// 1. 生成256比特的随机r
	//fp_rand(r);
	bn_read_str(r, rr, strlen(rr), 16);
	
	bn_write_bin(rbuf, 32, r);
	
	// 2. 计算w和S1
	for (size_t i = 0; i < 32; i++)
	{
		for (size_t j = 0; j < 8; j++)
		{
			if((rbuf[i]>>j) & 1){

				sm9_fp12_mul_t(w, w, T1[i*8+j]);

				ep_add(S1, S1, T2[i*8+j]);
			}
		}
	}
	
	// 计算h = H2(M || w, N)
	fp12_write_bin(wbuf, 32*12, w, 0);
	for(int i = 0;i<384;i++){
		fubw[(11-i/32)*32+i%32] = wbuf[i];
	}
	sm3_update(&ctx, fubw, sizeof(fubw));
	tmp_ctx = ctx;
	sm3_update(&ctx, ct1, sizeof(ct1));
	sm3_finish(&ctx, Ha);          
	sm3_update(&tmp_ctx, ct2, sizeof(ct2)); 
	sm3_finish(&tmp_ctx, Ha + 32);
	sm9_fn_from_hash(sig->h, Ha);
	
	bn_write_bin(hbuf, 32, sig->h);
	// bn_print(sig->h);
	// format_bytes(stdout, 0, 0, "hbuf", hbuf, 32);

	// 2. 计算S2
	for (size_t i = 0; i < 32; i++)
	{
		for (size_t j = 0; j < 8; j++)
		{
			if((hbuf[31-i]>>j) & 1){
				ep_add(S2, S2, T4[i*8+j]);
			}
		}
	}
	
	// A6: S = l * dsA
	ep_add(sig->S, S1, S2);
	ep_norm(sig->S, sig->S);
	
	bn_free(r);
	bn_free(ord);
	fp12_free(g);
	fp12_free(w);
	ep_free(SM9_P1);
	gmssl_secure_clear(wbuf, sizeof(wbuf));
	gmssl_secure_clear(rbuf, sizeof(rbuf));
	gmssl_secure_clear(hbuf, sizeof(hbuf));
	gmssl_secure_clear(fubw, sizeof(fubw));
	gmssl_secure_clear(&tmp_ctx, sizeof(tmp_ctx));
	gmssl_secure_clear(Ha, sizeof(Ha));

	return 1;
}

int wb_sm9_sign_finish(SM9_SIGN_CTX *ctx, fp12_t T1[256], ep_t T2[256], ep_t T4[256], uint8_t *sig, size_t *siglen)
{
	SM9_SIGNATURE signature;
	
	bn_null(signature.h);
	bn_new(signature.h);
	ep_null(signature.S);
	ep_new(signature.S);

	// 签名
	if (wb_sm9_do_sign(T1, T2, T4, &ctx->sm3_ctx, &signature) != 1) {
		error_print();
		return -1;
	}
	// bn_print(signature.h);
	// ep_print(signature.S);
	*siglen = 0;

	// SM9_SIGNATURE 转成 字节数组
	if (sm9_signature_to_der(&signature, &sig, siglen) != 1) {
		error_print();
		return -1;
	}
	bn_free(signature.h);
	ep_free(signature.S);
	return 1;
}

int wb_sm9_do_verify(fp12_t T3[256], const SM9_SIGN_KEY *mpk, const char *id, size_t idlen,
	const SM3_CTX *sm3_ctx, const SM9_SIGNATURE *sig)
{
	bn_t h1,h2;
	bn_null(h1);
	bn_new(h1);
	bn_null(h2);
	bn_new(h2);

	fp12_t g;
	fp12_t t;
	fp12_t u;
	fp12_t w;

	fp12_null(g);
	fp12_null(t);
	fp12_null(u);
	fp12_null(w);
	fp12_new(g);
	fp12_new(t);
	fp12_new(u);
	fp12_new(w);

	ep2_t P;
	ep2_null(P);
	ep2_new(P);
	
	uint8_t wbuf[32 * 12];
	uint8_t fubw[32*12];
	SM3_CTX ctx = *sm3_ctx;
	SM3_CTX tmp_ctx;
	uint8_t ct1[4] = {0,0,0,1};
	uint8_t ct2[4] = {0,0,0,2};
	uint8_t hid[4] = {0,0,0,1};
	uint8_t Ha[64];

	ep_t SM9_P1;
	ep_null(SM9_P1);
	ep_new(SM9_P1);
	g1_get_gen(SM9_P1);

	uint8_t hbuf[32];
	fp12_t u1;
	fp12_null(u1);
	fp12_new(u1);

	fp12_set_dig(u1, 1);
	// B1: check h in [1, N-1]
	bn_write_bin(hbuf, 32, sig->h);
	// bn_print(sig->h);
	// for (size_t i = 0; i < 32; i++)
	// {
	// 	printf("%x", hbuf[i]);
	// }
	for (size_t i = 0; i < 32; i++)
	{
		for (size_t j = 0; j < 8; j++)
		{
			if((hbuf[31-i]>>j) & 1){
				sm9_fp12_mul_t(u1, u1, T3[i*8+j]);
			}
		}
	}
	// B2: check S in G1

	// B3: g = e(P1, Ppubs)
	sm9_pairing(g, mpk->Ppubs, SM9_P1);

	// B4: t = g^h
	sm9_fp12_pow(t, g, sig->h);

	// B5: h1 = H1(ID || hid, N)
	sm9_hash1(h1, id, idlen, SM9_HID_SIGN);
	// B6: P = h1 * P2 + Ppubs	
	ep2_mul_gen(P, h1);
	ep2_add(P, P, mpk->Ppubs);
	
	// B7: u = e(S, P)
	sm9_pairing(u, P, sig->S);
	sm9_fp12_inv_t(u1, u1);
	sm9_fp12_mul_t(u, u, u1);

	// B8: w = u * t
	sm9_fp12_mul_t(w, u, t);

	//sm9_fp12_to_bytes(w, wbuf);
	fp12_write_bin(wbuf, 32*12, w, 0);
	for(int i = 0;i<384;i++){
		fubw[(11-i/32)*32+i%32] = wbuf[i];
	}

	// B9: h2 = H2(M || w, N), check h2 == h
	sm3_update(&ctx, fubw, sizeof(fubw));
	tmp_ctx = ctx;
	sm3_update(&ctx, ct1, sizeof(ct1));
	sm3_finish(&ctx, Ha);
	sm3_update(&tmp_ctx, ct2, sizeof(ct2));
	sm3_finish(&tmp_ctx, Ha + 32);
	sm9_fn_from_hash(h2, Ha);

	if (bn_cmp(h2, sig->h) != 0) {
		bn_print(h2);
		bn_print(sig->h);
		return 0;
	}

	bn_free(h1);
	bn_free(h2);
	fp12_free(g);
	fp12_free(t);
	fp12_free(u);
	fp12_free(w);
	ep_free(SM9_P1);
	ep2_free(P);

	return 1;
}

int wb_sm9_verify_finish(fp12_t T3[256], SM9_SIGN_CTX *ctx, const uint8_t *sig, size_t siglen,
	const SM9_SIGN_KEY *mpk, const char *id, size_t idlen)
{
	int ret;
	SM9_SIGNATURE signature;
	bn_null(signature.h);
	bn_new(signature.h);
	ep_null(signature.S);
	ep_new(signature.S);

	if (sm9_signature_from_der(&signature, &sig, &siglen) != 1
		|| asn1_length_is_zero(siglen) != 1) {
		error_print();
		return -1;
	}

	if ((ret = wb_sm9_do_verify(T3, mpk, id, idlen, &ctx->sm3_ctx, &signature)) < 0) {
		error_print();
		return -1;
	}
	//printf("\nsignature.h2 is :\n");
	//bn_print(signature.h);
	bn_free(signature.h);
	ep_free(signature.S);
	return ret;
}
// ----------------- wb_sm9_sign end -------------------


// ----------------- sm9_cosign begin -------------------
void sm9_cosign_user_key_init(SM9_COSIGN_KEYA *keyA, SM9_COSIGN_KEYB *keyB){
	ep_null(keyA->DIDA);
	ep_new(keyA->DIDA);
	ep2_null(keyA->Ppubs);
	ep2_new(keyA->Ppubs);

	bn_null(keyB->dIDB);
	bn_new(keyB->dIDB);
	bn_null(keyB->dIDB_inv);
	bn_new(keyB->dIDB_inv);
	return;
}

// 根据签名主密钥和用户id生成签名私钥
int sm9_cosign_master_key_extract_key(SM9_SIGN_MASTER_KEY *msk, const char *id, size_t idlen,
									  SM9_COSIGN_KEYA *keyA, SM9_COSIGN_KEYB *keyB)
{
    // 用来测试的随机数
    char d1_t[] = "aaC8616B06704813203DFD00965022ED15975C662337AED648835DC4B1CBE";

    bn_t t,N,d1,d2,d2_inv;

    bn_null(t);
    bn_null(t1);
    bn_null(d1);
    bn_null(d2);
    bn_null(d2_inv);

    bn_new(t);
    bn_new(N);
    bn_new(d1);
    bn_new(d2);
    bn_new(d2_inv);

    // t1 = H1(ID || hid, N) + ks
    sm9_hash1(t, id, idlen, SM9_HID_SIGN);  // t = H1(ID || hid, N)
    bn_add(t, t, msk->ks);                  // t = t + ks
    if (bn_is_zero(t)) {
        // 如果t=0，需要重新产生签名主私钥，计算和公开签名主公钥，并更新已有用户的签名私钥
        error_print();
        return -1;
    }

    // t2 = ks * t1^-1 mod N
    bn_read_str(N, SM9_N, strlen(SM9_N), 16);
    bn_mod_inv(t, t ,N);
    bn_mul(t, t, msk->ks);

    // d1
    bn_rand_mod(d1, N);
    // bn_read_str(d1, d1_t, strlen(d1_t), 16);

    // d2 = d1^-1 * t2
    bn_mod_inv(d2, d1 ,N);
    bn_mul(d2, d2, t);
    bn_mod(d2, d2, N);
    bn_mod_inv(d2_inv, d2 ,N);

    // DIDA = [d1]P1, dIDB = d2, Ppubs = Ppubs
    ep_mul_gen(keyA->DIDA, d1);
    ep2_copy(keyA->Ppubs, msk->Ppubs);
    bn_copy(keyB->dIDB, d2);
    bn_copy(keyB->dIDB_inv, d2_inv);

    bn_free(t);
    bn_free(t1);
    bn_free(d1);
    bn_free(d2);
    return 1;
}

// 计算w1发送给B
int sm9_cosign_A1(SM9_COSIGN_KEYA *keya, fp12_t g, bn_t r1, fp12_t w1)
{
    // r1_str for testing
    char r1_str[] = "33C8616B06704813203DFD00965022ED15975C662337AED648835DC4B1CBE";
    ep_t P1;
    bn_t N;

    ep_null(P1);
    ep_new(P1);
    bn_null(N);
    bn_new(N);

    g1_get_gen(P1);
    g1_get_ord(N);

    // 1. random r1
    bn_rand_mod(r1, N);
    // bn_read_str(r1, r1_str, strlen(r1_str), 16);

    // 2. g = e(Ppubs, P1)
	// 预计算，作为参数传进来

	// 3. w1 = g^r1
    sm9_fp12_pow(w1, g, r1);
    return 1;
}

// 计算s_t, h发送给A
int sm9_cosign_B1(SM9_COSIGN_KEYB *keyb, fp12_t g, const uint8_t *data, size_t data_len,
				  fp12_t w1, bn_t s_t, bn_t h)
{
    bn_t r2, N;
    fp12_t w2;
    bn_null(r2);
    bn_new(N);
    bn_null(N);
    bn_new(r2);
    fp12_null(w2);
    fp12_new(w2);

    g1_get_ord(N);

    // r2_str for testing
    char r2_str[] = "33C8616B06704813203DFD00965022ED15975C662337AED648835DC4B1CBE";

    // variables for computing h2
    SM3_CTX sm3_ctx, tmp_ctx;
    uint8_t wbuf[32 * 12];
    uint8_t fubw[32 * 12];
    uint8_t ct1[4] = {0,0,0,1};
    uint8_t ct2[4] = {0,0,0,2};
    uint8_t prefix[1] = {SM9_HASH2_PREFIX};
    uint8_t Ha[64];

    // 1. random r2
    bn_rand_mod(r2, N);
    // bn_read_str(r2, r2_str, strlen(r2_str), 16);

    // 2. w2 = (g^r2 * w1)^{dIDB^-1}
    sm9_fp12_pow(w2, g, r2);
	sm9_fp12_mul_t(w2, w2, w1);
    sm9_fp12_pow(w2, w2, keyb->dIDB_inv);  // precompute dIDB^-1

    // 3. h = H2(m||w2, N)
    fp12_write_bin(wbuf, 32*12, w2, 0);  // pack表示是否压缩
    for(int i = 0;i<384;i++){
        fubw[(11-i/32)*32+i%32] = wbuf[i];
    }
    sm3_init(&sm3_ctx);
    sm3_update(&sm3_ctx, prefix, sizeof(prefix));  // 02
    sm3_update(&sm3_ctx, data, data_len);          // 02||M
    sm3_update(&sm3_ctx, fubw, sizeof(fubw));      // 02||M||w2
	tmp_ctx = sm3_ctx;
    sm3_update(&sm3_ctx, ct1, sizeof(ct1));       // 02||M||w2||1
    sm3_finish(&sm3_ctx, Ha);                     // Ha1
    sm3_update(&tmp_ctx, ct2, sizeof(ct2));       // 02||M||w2||2
    sm3_finish(&tmp_ctx, Ha + 32);

    sm9_fn_from_hash(h, Ha);  // 这里的参数Ha是大小为40的uint8_t数组, sig->h = (Ha mod (n-1)) + 1;

    // 4. s_t = r2-dIDB*h mod N
    bn_mul(s_t, keyb->dIDB, h);
    bn_mod(s_t, s_t, N);
    bn_sub(s_t, r2, s_t);
    bn_mod(s_t, s_t, N);

    return 1;
}

// 计算S，输出 (h,S)
int sm9_cosign_A2(SM9_COSIGN_KEYA *keya, bn_t r1, bn_t s_t, bn_t h, ep_t S)
{
    bn_t tmp, N;
    bn_null(tmp);
    bn_new(tmp);
    bn_null(N);
    bn_new(N);

    g1_get_ord(N);

    // 1. S = [r1+s']DIDA
    bn_add(tmp, r1, s_t);
    bn_mod(tmp, tmp, N);
    ep_mul(S, keya->DIDA, tmp);

	return 1;
}
// ----------------- sm9_cosign end -------------------

// ----------------- sm9_codec begin ------------------
int sm9_do_codec_A1(const SM9_CODEC_KEYA *key, const ep_t C1, fp12_t w1)
{
    // w1 = e(C1, DIDA);
    sm9_pairing(w1, key->DIDA, C1);
	return 1;
}

int sm9_do_codec_B1(const SM9_CODEC_KEYB *key, const char *id, size_t idlen,
	const ep_t C1, const uint8_t *c2, size_t c2len, const uint8_t c3[SM3_HMAC_SIZE],
	const fp12_t w1, uint8_t *out)
{
	SM3_HMAC_CTX hmac_ctx;
	uint8_t k[SM9_MAX_PLAINTEXT_SIZE + SM3_HMAC_SIZE];
	uint8_t mac[SM3_HMAC_SIZE];

	if (c2len > SM9_MAX_PLAINTEXT_SIZE) {
		error_print();
		return -1;
	}

	// if (sm9_kem_decrypt(key, id, idlen, C1, sizeof(k), k) != 1) {
	// 	error_print();
	// 	return -1;
	// }
    fp12_t w;
	fp12_null(w);
	fp12_new(w);
	uint8_t wbuf[32 * 12];
	uint8_t fubw[32 * 12];
	uint8_t cbuf[65];
	SM3_KDF_CTX kdf_ctx;

	// B1: check C in G1

	ep_write_bin(cbuf,65,C1,0);
	//sm9_point_to_uncompressed_octets(C, cbuf);

	// B2: w = e(C1, de);
    sm9_fp12_pow(w, w1, key->DIDB);
	fp12_write_bin(wbuf, 32*12, w, 0);  // pack表示是否压缩
	// A4: h = H2(M || w, N)
	// hlen = 8*(5*bitlen(N)/32) = 8*40，8*40表示的是比特长度，也就是40字节
	for(int i = 0;i<384;i++){
		fubw[(11-i/32)*32+i%32] = wbuf[i];
	}

	// B3: K = KDF(C || w || ID, klen)
	sm3_kdf_init(&kdf_ctx, sizeof(k));
	sm3_kdf_update(&kdf_ctx, cbuf + 1, 64);
	sm3_kdf_update(&kdf_ctx, fubw, sizeof(fubw));
	sm3_kdf_update(&kdf_ctx, (uint8_t *)id, idlen);
	sm3_kdf_finish(&kdf_ctx, k);

	if (mem_is_zero(k, sizeof(k))) {
		error_print();
		return -1;
	}
	fp12_free(w);
	gmssl_secure_clear(wbuf, sizeof(wbuf));
	gmssl_secure_clear(fubw, sizeof(fubw));
	gmssl_secure_clear(&kdf_ctx, sizeof(kdf_ctx));

	//sm3_hmac(k + c2len, SM3_HMAC_SIZE, c2, c2len, mac);
	sm3_hmac_init(&hmac_ctx, k + c2len, SM3_HMAC_SIZE);
	sm3_hmac_update(&hmac_ctx, c2, c2len);
	sm3_hmac_finish(&hmac_ctx, mac);
	gmssl_secure_clear(&hmac_ctx, sizeof(hmac_ctx));

	if (gmssl_secure_memcmp(c3, mac, sizeof(mac)) != 0) {
		error_print();
		return -1;
	}
	gmssl_memxor(out, k, c2, c2len);
	return 1;
}

void sm9_codec_user_key_init(SM9_CODEC_KEYA *keyA, SM9_CODEC_KEYB *keyB){
	ep_null(keyA->Ppube);
	ep_new(keyA->Ppube);
	ep2_null(keyA->DIDA);
	ep2_new(keyA->DIDA);

	bn_null(keyB->DIDB);
	bn_new(keyB->DIDB);
	ep_null(keyB->Ppube);
	ep_new(keyB->Ppube);
}

void sm9_codec_user_key_free(SM9_CODEC_KEYA *keyA, SM9_CODEC_KEYB *keyB){
	ep_free(keyA->Ppube);
	ep2_free(keyA->DIDA);

	bn_free(keyB->DIDB);
	ep_free(keyB->Ppube);
}

int sm9_codec_master_key_extract_key(SM9_ENC_MASTER_KEY *msk, const char *id, size_t idlen,
	SM9_CODEC_KEYA *keyA, SM9_CODEC_KEYB *keyB)
{
	bn_t t, group_order, d_inv;
	bn_null(t);
	bn_new(t);
	bn_null(group_order);
	bn_new(group_order);
    bn_null(d_inv);
	bn_new(d_inv);
    
	g1_get_ord(group_order);

    bn_rand_mod(keyB->DIDB, group_order);

	// t1 = H1(ID || hid, N) + ke
	sm9_hash1(t, id, idlen, SM9_HID_ENC);
	bn_add(t, t, msk->ke);
	if (bn_is_zero(t)) {
		error_print();
		return -1;
	}

	// t2 = ke * t1^-1
	bn_mod_inv(t,t,group_order);
	bn_mul(t,t,msk->ke);
	
	// de = DIDB^-1 * t2 * P2
    bn_mod_inv(d_inv, keyB->DIDB, group_order);
    bn_mul(t, t, d_inv);
	ep2_mul_gen(keyA->DIDA, t);

	//keyA->Ppube = msk->Ppube;
    //keyB->Ppube = msk->Ppube;
	ep_copy(keyA->Ppube, msk->Ppube);
	ep_copy(keyB->Ppube, msk->Ppube);

	bn_free(t);
    bn_free(d_inv);
	bn_free(group_order);
	return 1;
}
// ----------------- sm9_codec end --------------------
// sm9 签名
int sm9_sign_init(SM9_SIGN_CTX *ctx)
{
	const uint8_t prefix[1] = { SM9_HASH2_PREFIX };
	sm3_init(&ctx->sm3_ctx);
	// sm3_ctx以0x02开头
	sm3_update(&ctx->sm3_ctx, prefix, sizeof(prefix));
	return 1;
}

int sm9_sign_update(SM9_SIGN_CTX *ctx, const uint8_t *data, size_t datalen)
{
	sm3_update(&ctx->sm3_ctx, data, datalen);
	return 1;
}

int sm9_sign_finish(SM9_SIGN_CTX *ctx, const SM9_SIGN_KEY *key, fp12_t g, uint8_t *sig, size_t *siglen)
{
	SM9_SIGNATURE signature;
	ep_t SM9_P1;
	// fp12_t g;

	bn_null(signature.h);
	bn_new(signature.h);
	ep_null(signature.S);
	ep_new(signature.S);
	// fp12_null(g);
	// fp12_new(g);
	ep_null(SM9_P1);
	ep_new(SM9_P1);

	// 预计算 g = e(P1, Ppubs)
	// g1_get_gen(SM9_P1);
	// sm9_pairing(g, key->Ppubs, SM9_P1);

	// // 测试sm_do_sign性能
	// PERFORMANCE_TEST_1("sm9_do_sign", sm9_do_sign(NULL, key, &ctx->sm3_ctx, &signature), 1000);
	// PERFORMANCE_TEST_1("sm9_do_sign_with_g", sm9_do_sign(g, key, &ctx->sm3_ctx, &signature), 1000);

	// 签名
	if (sm9_do_sign(g, key, &ctx->sm3_ctx, &signature) != 1) {
		error_print();
		return -1;
	}
	*siglen = 0;

	// SM9_SIGNATURE 转成 字节数组
	if (sm9_signature_to_der(&signature, &sig, siglen) != 1) {
		error_print();
		return -1;
	}
	bn_free(signature.h);
	ep_free(signature.S);
	return 1;
}


int sm9_sign_finish_precompute_step1(SM9_SIGN_CTX *ctx, const SM9_SIGN_KEY *key, uint8_t *sig, size_t *siglen)
{
	SM9_SIGNATURE signature;

	// 测试sm_do_sign性能
	// PERFORMANCE_TEST_NEW("sm9_do_sign", sm9_do_sign(key, &ctx->sm3_ctx, &signature));

	// 签名
	sm9_do_sign_prestep1(key, &ctx->sm3_ctx, &signature);
	return 1;
}


int sm9_do_verify(const SM9_SIGN_KEY *mpk, const char *id, size_t idlen,
	const SM3_CTX *sm3_ctx, const SM9_SIGNATURE *sig)
{	
	bn_t h1,h2;
	bn_null(h1);
	bn_new(h1);
	bn_null(h2);
	bn_new(h2);

	fp12_t g;
	fp12_t t;
	fp12_t u;
	fp12_t w;

	fp12_null(g);
	fp12_null(t);
	fp12_null(u);
	fp12_null(w);
	fp12_new(g);
	fp12_new(t);
	fp12_new(u);
	fp12_new(w);

	ep2_t P;
	ep2_null(P);
	ep2_new(P);
	
	uint8_t wbuf[32 * 12];
	uint8_t fubw[32*12];
	SM3_CTX ctx = *sm3_ctx;
	SM3_CTX tmp_ctx;
	uint8_t ct1[4] = {0,0,0,1};
	uint8_t ct2[4] = {0,0,0,2};
	uint8_t hid[4] = {0,0,0,1};
	uint8_t Ha[64];

	ep_t SM9_P1;
	ep_null(SM9_P1);
	ep_new(SM9_P1);
	g1_get_gen(SM9_P1);

	// B1: check h in [1, N-1]

	// B2: check S in G1

	// B3: g = e(P1, Ppubs)

	sm9_pairing(g, mpk->Ppubs, SM9_P1);
	// B4: t = g^h
	sm9_fp12_pow(t, g, sig->h);

	// B5: h1 = H1(ID || hid, N)
	sm9_hash1(h1, id, idlen, SM9_HID_SIGN);
	// B6: P = h1 * P2 + Ppubs
	//sm9_twist_point_mul_generator(&P, h1);
	
	ep2_mul_gen(P,h1);
	ep2_add(P, P, mpk->Ppubs);

	// B7: u = e(S, P)
	sm9_pairing(u, P, sig->S);

	// B8: w = u * t
	sm9_fp12_mul_t(w, u, t);
	//sm9_fp12_to_bytes(w, wbuf);
	fp12_write_bin(wbuf, 32*12, w, 0);

	for(int i = 0;i<384;i++){
		fubw[(11-i/32)*32+i%32] = wbuf[i];
	}

	// B9: h2 = H2(M || w, N), check h2 == h
	sm3_update(&ctx, fubw, sizeof(fubw));
	tmp_ctx = ctx;
	sm3_update(&ctx, ct1, sizeof(ct1));
	sm3_finish(&ctx, Ha);
	sm3_update(&tmp_ctx, ct2, sizeof(ct2));
	sm3_finish(&tmp_ctx, Ha + 32);
	sm9_fn_from_hash(h2, Ha);

	if (bn_cmp(h2, sig->h) != 0) {
		printf("sm9_do_verify error:\n");
		bn_print(h2);
		bn_print(sig->h);
		return 0;
	}

	bn_free(h1);
	bn_free(h2);
	fp12_free(g);
	fp12_free(t);
	fp12_free(u);
	fp12_free(w);
	ep_free(SM9_P1);
	ep2_free(P);

	return 1;
}

int sm9_verify_init(SM9_SIGN_CTX *ctx)
{
	const uint8_t prefix[1] = { SM9_HASH2_PREFIX };
	sm3_init(&ctx->sm3_ctx);
	sm3_update(&ctx->sm3_ctx, prefix, sizeof(prefix));
	return 1;
}

int sm9_verify_update(SM9_SIGN_CTX *ctx, const uint8_t *data, size_t datalen)
{
	sm3_update(&ctx->sm3_ctx, data, datalen);
	return 1;
}

int sm9_verify_finish(SM9_SIGN_CTX *ctx, const uint8_t *sig, size_t siglen,
	const SM9_SIGN_KEY *mpk, const char *id, size_t idlen)
{
	int ret;
	SM9_SIGNATURE signature;
	bn_null(signature.h);
	bn_new(signature.h);
	ep_null(signature.S);
	ep_new(signature.S);

	if (sm9_signature_from_der(&signature, &sig, &siglen) != 1
		|| asn1_length_is_zero(siglen) != 1) {
		error_print();
		return -1;
	}

	if ((ret = sm9_do_verify(mpk, id, idlen, &ctx->sm3_ctx, &signature)) < 0) {
		error_print();
		return -1;
	}
	//printf("\nsignature.h2 is :\n");
	//bn_print(signature.h);
	bn_free(signature.h);
	ep_free(signature.S);
	return ret;
}


// void eval_g_tangent_and_ep2_dbl_projc(fp12_t g_num,ep2_t T, ep_t P,fp_t n_py){
// 	fp2_t A,B,C,E,F,H,G,t1;
// 	fp2_null(A);
// 	fp2_null(B);
// 	fp2_null(C);
// 	fp2_null(E);
// 	fp2_null(F);
// 	fp2_null(H);
// 	fp2_null(G);
// 	fp2_null(t1);
// 	RLC_TRY {
// 		fp2_new(A);
// 		fp2_new(B);
// 		fp2_new(C);
// 		fp2_new(E);
// 		fp2_new(F);
// 		fp2_new(H);
// 		fp2_new(G);
// 		fp2_new(t1);
// 		/* A= XY/2 */
// 		fp2_mulm_cros_low(A,T->x,T->y);
// 		fp2_hlvm(A,A);
// 		/* B=Y^2 */
// 		fp2_sqrm_cros_low(B,T->y);
// 		/* C=Z^2 */
// 		fp2_sqrm_cros_low(C,T->z);

// 		/* E=3B$C*/
// 		// fp2_mul_art(t1,C);
// 		fp2_norm_low(t1,C);
// 		// fp2_print(C);
// 		// fp2_print(t1);
// 		fp2_dbl(E,t1);
// 		fp2_dbl(E,E);
// 		fp2_dbl(E,E);
// 		fp2_dbl(E,E);
// 		fp2_sub(E,E,t1);
// 		// fp2_print(E);
// 		/*F=3E*/
// 		fp2_dbl(F,E);
// 		fp2_add(F,F,E);

// 		/*H=2YZ*/
// 		fp2_mulm_cros_low(H,T->y,T->z);
// 		fp2_dbl(H,H);

// 		/*G=(B+F)/2*/
// 		fp2_add(G,B,F);
// 		fp2_hlvm(G,G);

// 		/*H(-yp)w^3*/
// 		sm9_fp2_mul_fp(g_num[0][1],H,n_py);
		
// 		/*(E-B)*/
// 		fp2_sub(g_num[0][0],E,B);
		
// 		/*3x^2(px)w^2*/
// 		fp2_sqrm_cros_low(t1,T->x);
// 		sm9_fp2_mul_fp(t1,t1,P->x);
// 		fp2_dbl(g_num[1][1],t1);
// 		fp2_add(g_num[1][1],g_num[1][1],t1);
		
		
// 		/* X3=A(B-F)*/
// 		fp2_sub(t1,B,F);
// 		fp2_mulm_cros_low(T->x,A,t1);
// 		/*Y3=G^2-3E^2*/
// 		fp2_sqrm_cros_low(T->y,G);
// 		fp2_sqrm_cros_low(A,E);
// 		fp2_dbl(t1,A);
// 		fp2_add(t1,t1,A);
// 		fp2_sub(T->y,T->y,t1);
// 		/*Z3=BH*/
// 		fp2_mulm_cros_low(T->z,B,H);
// 	} RLC_CATCH_ANY{
// 		RLC_THROW(ERR_CAUGHT);
// 	} RLC_FINALLY {
// 		fp2_free(A);
// 		fp2_free(B);
// 		fp2_free(C);
// 		fp2_free(E);
// 		fp2_free(F);
// 		fp2_free(G);
// 		fp2_free(H);
// 		fp2_free(t1);
// 	}
// }

// void eval_g_line_and_ep2_add_projc(fp12_t n_nums,ep2_t T,ep2_t Q,ep_t P,fp_t n_px){
// 	fp2_t A,B,si,lamd,C,D,E,F,G,H,I,t1;
// 	fp2_null(A);
// 	fp2_null(B);
// 	fp2_null(si);
// 	fp2_null(lamd);
// 	fp2_null(C);
// 	fp2_null(D);
// 	fp2_null(E);
// 	fp2_null(F);
// 	fp2_null(G);
// 	fp2_null(H);
// 	fp2_null(I);
// 	fp2_null(t1);

// 	RLC_TRY {
// 		fp2_new(A);
// 		fp2_new(B);
// 		fp2_new(si);
// 		fp2_new(lamd);
// 		fp2_new(C);
// 		fp2_new(D);
// 		fp2_new(E);	
// 		fp2_new(F);
// 		fp2_new(G);
// 		fp2_new(H);
// 		fp2_new(I);
// 		fp2_new(t1);

// 		/*A=Y2Z*/
// 		fp2_mulm_cros_low(A,Q->y,T->z);
// 		/*X2Z*/
// 		fp2_mulm_cros_low(B,Q->x,T->z);
// 		/* si=Y-A*/
// 		fp2_sub(si,T->y,A);
// 		/* lamd=X-B*/
// 		fp2_sub(lamd,T->x,B);
// 		/* C=si^2*/
// 		fp2_sqrm_cros_low(C,si);
// 		/* D=lamd^2*/
// 		fp2_sqrm_cros_low(D,lamd);
// 		/* E=lamd^3*/
// 		fp2_mulm_cros_low(E,D,lamd);
// 		/* F=ZC */
// 		fp2_mulm_cros_low(F,T->z,C);
// 		/* G=XD */
// 		fp2_mulm_cros_low(G,T->x,D);
// 		/* H=E+F-2G */
// 		fp2_add(H,E,F);
// 		fp2_dbl(t1,G);
// 		fp2_sub(H,H,t1);
// 		/*X3=lamd*H */
// 		fp2_mulm_cros_low(T->x,lamd,H);
// 		/* I=YE*/
// 		fp2_mulm_cros_low(I,T->y,E);
// 		/* Y3=si(G-H)-I*/
// 		fp2_sub(t1,G,H);
// 		fp2_mulm_cros_low(T->y,si,t1);
// 		fp2_sub(T->y,T->y,I);
// 		/* Z3=Z*E*/
// 		fp2_mulm_cros_low(t1,T->z,E);
// 		fp2_copy(T->z,t1);
// 		/* si*X2-lamd*Y2*/
// 		fp2_mulm_cros_low(n_nums[0][0],si,Q->x);
// 		fp2_mulm_cros_low(t1,lamd,Q->y);
// 		fp2_sub(n_nums[0][0],n_nums[0][0],t1);
// 		/* lamd*yp*w^3*/
// 		sm9_fp2_mul_fp(n_nums[0][1],lamd,P->y);
// 		/*-si*xp*w^2*/
// 		sm9_fp2_mul_fp(n_nums[1][1],si,n_px);
// 	} RLC_CATCH_ANY{
// 		RLC_THROW(ERR_CAUGHT);
// 	} RLC_FINALLY {
// 		fp2_free(A);
// 		fp2_free(B);
// 		fp2_free(si);
// 		fp2_free(lamd);
// 		fp2_free(C);
// 		fp2_free(D);
// 		fp2_free(E);
// 		fp2_free(F);
// 		fp2_free(G);
// 		fp2_free(H);
// 		fp2_free(I);
// 		fp2_free(t1);
// 	}
// }

//test

void eval_g_tangent_and_ep2_dbl_projc_c(fp12_t g_num,ep2_t T, ep_t P,fp_t n_py){
	fp2_t A,B,C,E,F,H,G,t1;
	fp2_null(A);
	fp2_null(B);
	fp2_null(C);
	fp2_null(E);
	fp2_null(F);
	fp2_null(H);
	fp2_null(G);
	fp2_null(t1);
	RLC_TRY {
		fp2_new(A);
		fp2_new(B);
		fp2_new(C);
		fp2_new(E);
		fp2_new(F);
		fp2_new(H);
		fp2_new(G);
		fp2_new(t1);
		/* A= XY/2 */
		fp2_mul(A,T->x,T->y);
		fp2_hlvm(A,A);
		/* B=Y^2 */
		fp2_sqr(B,T->y);
		/* C=Z^2 */
		fp2_sqr(C,T->z);

		/* E=3B$C*/
		// fp2_mul_art(t1,C);
		fp2_norm_low(t1,C);
		// fp2_print(C);
		// fp2_print(t1);
		fp2_dbl(E,t1);
		fp2_dbl(E,E);
		fp2_dbl(E,E);
		fp2_dbl(E,E);
		fp2_sub(E,E,t1);
		// fp2_print(E);
		/*F=3E*/
		fp2_dbl(F,E);
		fp2_add(F,F,E);

		/*H=2YZ*/
		fp2_mul(H,T->y,T->z);
		fp2_dbl(H,H);

		/*G=(B+F)/2*/
		fp2_add(G,B,F);
		fp2_hlvm(G,G);

		/*H(-yp)w^3*/
		sm9_fp2_mul_fp(g_num[0][1],H,n_py);
		
		/*(E-B)*/
		fp2_sub(g_num[0][0],E,B);
		
		/*3x^2(px)w^2*/
		fp2_sqr(t1,T->x);
		sm9_fp2_mul_fp(t1,t1,P->x);
		fp2_dbl(g_num[1][1],t1);
		fp2_add(g_num[1][1],g_num[1][1],t1);
		
		
		/* X3=A(B-F)*/
		fp2_sub(t1,B,F);
		fp2_mul(T->x,A,t1);
		/*Y3=G^2-3E^2*/
		fp2_sqr(T->y,G);
		fp2_sqr(A,E);
		fp2_dbl(t1,A);
		fp2_add(t1,t1,A);
		fp2_sub(T->y,T->y,t1);
		/*Z3=BH*/
		fp2_mul(T->z,B,H);
	} RLC_CATCH_ANY{
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		fp2_free(A);
		fp2_free(B);
		fp2_free(C);
		fp2_free(E);
		fp2_free(F);
		fp2_free(G);
		fp2_free(H);
		fp2_free(t1);
	}
}

/**
 * 非调用交错模约简实现
 */
void eval_g_line_and_ep2_add_projc_c(fp12_t n_nums,ep2_t T,ep2_t Q,ep_t P,fp_t n_px){
	fp2_t A,B,si,lamd,C,D,E,F,G,H,I,t1;
	fp2_null(A);
	fp2_null(B);
	fp2_null(si);
	fp2_null(lamd);
	fp2_null(C);
	fp2_null(D);
	fp2_null(E);
	fp2_null(F);
	fp2_null(G);
	fp2_null(H);
	fp2_null(I);
	fp2_null(t1);

	RLC_TRY {
		fp2_new(A);
		fp2_new(B);
		fp2_new(si);
		fp2_new(lamd);
		fp2_new(C);
		fp2_new(D);
		fp2_new(E);	
		fp2_new(F);
		fp2_new(G);
		fp2_new(H);
		fp2_new(I);
		fp2_new(t1);

		/*A=Y2Z*/
		fp2_mul(A,Q->y,T->z);
		/*X2Z*/
		fp2_mul(B,Q->x,T->z);
		/* si=Y-A*/
		fp2_sub(si,T->y,A);
		/* lamd=X-B*/
		fp2_sub(lamd,T->x,B);
		/* C=si^2*/
		fp2_sqr(C,si);
		/* D=lamd^2*/
		fp2_sqr(D,lamd);
		/* E=lamd^3*/
		fp2_mul(E,D,lamd);
		/* F=ZC */
		fp2_mul(F,T->z,C);
		/* G=XD */
		fp2_mul(G,T->x,D);
		/* H=E+F-2G */
		fp2_add(H,E,F);
		fp2_dbl(t1,G);
		fp2_sub(H,H,t1);
		/*X3=lamd*H */
		fp2_mul(T->x,lamd,H);
		/* I=YE*/
		fp2_mul(I,T->y,E);
		/* Y3=si(G-H)-I*/
		fp2_sub(t1,G,H);
		fp2_mul(T->y,si,t1);
		fp2_sub(T->y,T->y,I);
		/* Z3=Z*E*/
		fp2_mul(t1,T->z,E);
		fp2_copy(T->z,t1);
		/* si*X2-lamd*Y2*/
		fp2_mul(n_nums[0][0],si,Q->x);
		fp2_mul(t1,lamd,Q->y);
		fp2_sub(n_nums[0][0],n_nums[0][0],t1);
		/* lamd*yp*w^3*/
		sm9_fp2_mul_fp(n_nums[0][1],lamd,P->y);
		/*-si*xp*w^2*/
		sm9_fp2_mul_fp(n_nums[1][1],si,n_px);
	} RLC_CATCH_ANY{
		RLC_THROW(ERR_CAUGHT);
	} RLC_FINALLY {
		fp2_free(A);
		fp2_free(B);
		fp2_free(si);
		fp2_free(lamd);
		fp2_free(C);
		fp2_free(D);
		fp2_free(E);
		fp2_free(F);
		fp2_free(G);
		fp2_free(H);
		fp2_free(I);
		fp2_free(t1);
	}
}

void sm9_miller_loop_c(fp12_t r,const ep2_t Q, const ep_t P){ 
			// a)
	const char *abits = "00100000000000000000000000000000000000010001020200020200101000020";
	
	fp12_t  f_num, g_num;
	ep2_t T, Q1, Q2, neg_Q,neg_Q2;
	fp_t npy,npx;
	// null
	ep2_null(T);
	ep2_null(Q1);
	ep2_null(Q2);	
	ep2_null(neg_Q);
	fp12_null(f_num);
	fp12_null(g_num);

	ep2_new(T);
	ep2_new(Q1);
	ep2_new(Q2);
	ep2_new(neg_Q);
	fp12_new(f_num);
	fp12_new(g_num);


	sm9_twist_point_neg(neg_Q,Q);
	fp_neg(npy,P->y);
	fp_neg(npx,P->x);
	// b)
	ep2_copy(T, Q);
	fp12_set_dig(f_num, 1);
	// fp2_t x1,y1,m1,m2,m3,z1;
	
	for(size_t i = 0; i < strlen(abits); i++)
	{

		sm9_fp12_sqr_t(f_num, f_num);
		eval_g_tangent_and_ep2_dbl_projc_c(g_num,T,P,npy);
		sm9_fp12_mul_sparse_c(f_num,f_num,g_num);	


		if (abits[i] == '1'){
			eval_g_line_and_ep2_add_projc_c(g_num,T,Q,P,npx);
			sm9_fp12_mul_sparse_c(f_num,f_num,g_num);
		}
		else if(abits[i] == '2'){
			eval_g_line_and_ep2_add_projc_c(g_num,T,neg_Q,P,npx);
			sm9_fp12_mul_sparse_c(f_num,f_num,g_num);
		}
	}
	
	// d)
	sm9_ep2_pi(Q1,Q);  // Q1 = pi_q(Q)
	sm9_ep2_pi(Q2,Q1);  // Q2 = pi_{q^2}(Q), Q2 = -Q2
	sm9_twist_point_neg(neg_Q2,Q2);

	// e)
	eval_g_line_and_ep2_add_projc_c(g_num,T,Q1,P,npx);
	sm9_fp12_mul_sparse_c(f_num,f_num,g_num);
	// f)
	eval_g_line_and_ep2_add_projc_c(g_num,T,neg_Q2,P,npx);
	sm9_fp12_mul_sparse_c(r,f_num,g_num);
	// printf("fast miller:\n");
	// fp12_print(f_num);


	ep2_free(T);
	ep2_free(Q1);
	ep2_free(Q2);
	ep2_free(neg_Q);
	fp12_free(f_num);	
	fp12_free(g_num);
	return ;
}

void sm9_final_exp_c(fp12_t c, fp12_t a){
	fp12_t t1,t2,t3,t4,lamd0,lamd1,lamd2,a1,a2,a3,a4;
	bn_t x;
	const int *b;
	int l;
	fp_prime_get_par(x);                
	b = fp_prime_get_par_sps(&l);
	sm9_fp12_conv_cyc_t(c, a);

	sm9_fp12_exp_6t(t1,c);// f^6t
	sm9_fp12_sqr_cyc_t(t2,t1); // f^12t
	sm9_fp12_exp_t_2(t3,t2);  //f^6t2
	
	sm9_fp12_exp_6t3(t4,t3); // f^36t3+18t2
	sm9_fp12_mul_t(t2,t2,t4); // f^36t3+18t^2+12t

	sm9_fp12_mul_t(lamd2,t3,c);  //f^6t2+1
	sm9_fp12_sqr_cyc_t(t3,lamd2);    //f^12t2+2

	sm9_fp12_mul_t(t1,t1,t3);   //  f^36t3+30t2+18t+2
	sm9_fp12_mul_t(t1,t1,t2);           
	sm9_fp12_inv_cyc_t(lamd0,t1);   // f^-(36t3+30t2+18t+2)

	sm9_fp12_inv_cyc_t(t3,t2);
	sm9_fp12_mul_t(lamd1,t3,c);  // f^-(36t3+18t2+12t-1)

	sm9_fp12_frb_t(t1,lamd1,1);
	sm9_fp12_frb_t(t2,lamd2,2);
	sm9_fp12_frb_t(t3,c,3);

	sm9_fp12_mul_t(c,lamd0,t1);
	sm9_fp12_mul_t(c,c,t2);
	sm9_fp12_mul_t(c,c,t3);

}


void sm9_fp12_exp_6t(fp12_t c,fp12_t a){
	const char *abits = "100100000000000000000000000000000000000010001020200020200101000200";
	fp12_t _a;
	sm9_fp12_inv_cyc_t(_a, a);
	fp12_copy(c,a);
	for(size_t i = 1; i < strlen(abits); i++)
	{
		sm9_fp12_sqr_cyc_t(c,c);
		if (abits[i] == '1'){
			sm9_fp12_mul_t(c,c,a);
		}
		else if(abits[i] == '2'){
			sm9_fp12_mul_t(c,c,_a);
		}
	}
}

void sm9_fp12_exp_t_2(fp12_t c,fp12_t a){
	const char *abits = "11000000000000000000000000000000000000010202001000020102000101";
	fp12_t _a;
	sm9_fp12_inv_cyc_t(_a, a);
	fp12_copy(c,a);
	
	for(size_t i = 1; i < strlen(abits); i++)
	{
		sm9_fp12_sqr_cyc_t(c,c);
		if (abits[i] == '1'){
			sm9_fp12_mul_t(c,c,a);
		}
		else if(abits[i] == '2'){
			sm9_fp12_mul_t(c,c,_a);
		}
	}
}

void sm9_fp12_exp_t(fp12_t c,fp12_t a){
	const char *abits = "110000000000000000000000000000000000000102020010000201020001010";
	fp12_t _a;
	sm9_fp12_inv_cyc_t(_a, a);
	fp12_copy(c,a);
	for(size_t i = 1; i < strlen(abits); i++)
	{
		
		sm9_fp12_sqr_cyc_t(c,c);
		if (abits[i] == '1'){
			sm9_fp12_mul_t(c,c,a);
		}
		else if(abits[i] == '2'){
			sm9_fp12_mul_t(c,c,_a);
		}
	}
}

void sm9_fp12_exp_6t3(fp12_t c,fp12_t a){
	const char *abits = "100100000000000000000000000000000000000010001020200020200101000002";
	fp12_t _a;
	sm9_fp12_inv_cyc_t(_a, a);
	fp12_copy(c,a);
	for(size_t i = 1; i < strlen(abits); i++)
	{
		sm9_fp12_sqr_cyc_t(c,c);
		if (abits[i] == '1'){
			sm9_fp12_mul_t(c,c,a);
		}
		else if(abits[i] == '2'){
			sm9_fp12_mul_t(c,c,_a);
		}
	}
}

void sm9_pairing_c(fp12_t r, const ep2_t Q, const ep_t P){
	sm9_miller_loop_c(r,Q,P);
	sm9_final_exp_c(r,r);
}