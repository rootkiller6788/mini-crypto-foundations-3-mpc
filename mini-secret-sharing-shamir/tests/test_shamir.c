/* test_shamir.c */
#include "shamir.h"
#include "lagrange.h"
#include "threshold.h"
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
static int tests_run=0,tests_passed=0;
#define TEST(n) do{tests_run++;printf("  %s... ",n);}while(0)
#define PASS() do{printf("PASS\n");tests_passed++;}while(0)
static void test_basic(void){GFPrime p=257;
TEST("gf_add");assert(gf_add(100,200,p)==43);PASS();
TEST("gf_mul");assert(gf_mul(16,16,p)==256);PASS();
TEST("gf_inv");assert(gf_mul(5,gf_inv(5,p),p)==1);PASS();
TEST("gf_pow");assert(gf_pow(2,8,p)==256);PASS();
TEST("prime");assert(gf_is_prime(257));PASS();
TEST("legendre");assert(gf_legendre(1,257)==1);PASS();
TEST("sqrt");GFElem r=gf_sqrt(4,257);assert(r==2||r==255);PASS();}
static void test_poly(void){GFPrime p=257;GFElem c[]={3,4,1};
GFPoly*f=gf_poly_create(c,3,p);
TEST("poly");assert(f->degree==2);PASS();
assert(gf_poly_eval(f,1)==8);assert(gf_poly_eval(f,0)==3);
int nr;GFElem*r=gf_poly_find_roots(f,&nr);assert(nr==2);free(r);
gf_poly_free(f);}
static void test_shamir(void){ShamirParams sp;shamir_params_init(&sp,3,5,257);
Share*s=shamir_deal(&sp,42);
TEST("deal_reconstruct");assert(shamir_reconstruct(&sp,s)==42);free(s);PASS();
s=shamir_deal(&sp,77);Share sub[3]={s[0],s[1],s[2]};
TEST("threshold");assert(shamir_reconstruct(&sp,sub)==77);free(s);PASS();
TEST("kgh");assert(shamir_verify_kgh_bound(&sp));PASS();}
static void test_lagrange(void){GFPrime p=257;GFElem xs[]={1,2,3},ys[]={5,10,17};
TEST("lagrange_eval");assert(lagrange_eval_at(xs,ys,3,0,p)==2);PASS();
GFPoly*f=lagrange_interpolate(xs,ys,3,p);assert(f&&gf_poly_eval(f,0)==2);gf_poly_free(f);}
static void test_newton(void){GFPrime p=257;GFElem xs[]={1,2,3},ys[]={3,7,13};
GFElem*dd=newton_divided_diffs(xs,ys,3,p);
TEST("newton");assert(newton_eval(xs,dd,3,0,p)==1);free(dd);PASS();}
static void test_access(void){
TEST("count");assert(threshold_count_minimal_sets(5,2)==10);PASS();
int nc,*c=threshold_generate_combinations(4,2,&nc);
TEST("combos");assert(nc==6);free(c);PASS();}
static void test_lsss(void){GFPrime p=257;GFElem xs[]={1,2,3,4,5};
LSSS*l=lsss_from_shamir(3,5,p,xs);TEST("lsss");assert(l&&l->n_rows==5);
Share*s=lsss_deal(l,77);assert(lsss_reconstruct(l,s,NULL,3)==77);
lsss_free(l);free(s);PASS();}
static void test_montgomery(void){GFPrime p=257;
BarrettContext bc=barrett_init(p);TEST("barrett");assert(barrett_reduce(&bc,0,100)==100);PASS();
MontgomeryContext mc=montgomery_init(p);
GFElem aR=montgomery_to(5,&mc),bR=montgomery_to(3,&mc);
TEST("montgomery");assert(montgomery_from(montgomery_mul(aR,bR,&mc),&mc)==15);PASS();}
static void test_utility(void){
TEST("primitive_root");assert(gf_primitive_root(257)>1);PASS();
GFElem out[10];gf_random_distinct_nonzero(out,10,257);int ok=1;
for(int i=0;i<10;i++){if(out[i]==0)ok=0;for(int j=i+1;j<10;j++)if(out[i]==out[j])ok=0;}
TEST("random_distinct");assert(ok);PASS();}
static void test_crt(void){GFPrime p=257;
GFElem c1[]={1,0},c2[]={2,0};GFPoly*m1=gf_poly_create(c1,2,p),*m2=gf_poly_create(c2,2,p);
GFElem r1[]={5},r2[]={7};GFPoly*rem1=gf_poly_create(r1,1,p),*rem2=gf_poly_create(r2,1,p);
const GFPoly*rems[]={rem1,rem2},*mods[]={m1,m2};
TEST("crt");GFPoly*cr=gf_poly_crt(rems,mods,2);assert(cr);
gf_poly_free(m1);gf_poly_free(m2);gf_poly_free(rem1);gf_poly_free(rem2);gf_poly_free(cr);PASS();}
int main(void){
printf("=== Shamir Secret Sharing Test Suite ===\n");
printf("GF(p) Arithmetic:\n");test_basic();test_montgomery();
printf("Polynomials:\n");test_poly();test_utility();test_crt();
printf("Shamir Scheme:\n");test_shamir();
printf("Lagrange:\n");test_lagrange();test_newton();
printf("Access Structure:\n");test_access();test_lsss();
printf("\n=== %d/%d tests passed ===\n",tests_passed,tests_run);
return(tests_passed==tests_run)?0:1;}
