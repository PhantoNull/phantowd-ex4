#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <assert.h>
#include <stddef.h>
#define __init
#define __iomem
#define BIT(x) (1u<<(x))
#define NSEC_PER_SEC 1000000000ULL
#define max(a,b) ((a)>(b)?(a):(b))
#define IS_ERR_OR_NULL(p) (!(p))
#define late_initcall(f)
#define pr_info(...) snprintf(result,sizeof result,__VA_ARGS__)
#define local_irq_save(x) do { assert(!irq); (x)=irq; irq=1; } while(0)
#define local_irq_restore(x) do { assert(irq); irq=(x); } while(0)
typedef unsigned long long u64;
typedef unsigned int u32;
struct device_node {int n;};
struct clk {int n;};
struct resource {u32 start,size;};
struct of_phandle_args {struct device_node *np; unsigned int args_count,args[1];};
static struct device_node nodes[3];
static struct clk clock_stub;
static char result[400];
static int mode,refs,maps,irq,reads,clks;
static u64 ns;
static u32 regs[16],control[8];
static bool of_machine_is_compatible(const char *s){return mode!=1;}
static struct device_node *of_find_node_by_path(const char *s){
 int n=strstr(s,"gpio@")?0:strstr(s,"pin-controller")?1:2;
 if(mode==2 && !n) return NULL;
 refs++; nodes[n].n=n;return &nodes[n];
}
static void of_node_put(struct device_node *p){if(p)refs--;}
static int of_device_is_compatible(struct device_node *p,const char *s){return p!=NULL;}
static int of_property_match_string(struct device_node *p,const char *k,const char *v){return mode==3?-1:0;}
static int of_parse_phandle_with_args(struct device_node *p,const char *k,const char *f,int i,struct of_phandle_args *a){
 a->np=&nodes[2];refs++;a->args_count=1;a->args[0]=mode==4?6:7;return 0;}
static struct clk *of_clk_get(struct device_node *p,int n){clks++;return &clock_stub;}
static void clk_put(struct clk *c){clks--;}
static int __clk_is_enabled(struct clk *c){return mode!=5 && !(mode==6&&ns>=500000000);}
static int of_address_to_resource(struct device_node *p,int i,struct resource *r){
 r->start=p->n?0xf1010000:0xf1010140;r->size=p->n?0x20:0x40;if(mode==7)r->size=0;return 0;}
static u32 resource_size(struct resource *r){return r->size;}
static void *of_iomap(struct device_node *p,int i){maps++;return p->n?control:regs;}
static void iounmap(void *p){maps--;}
static u32 readl(void *p){
 assert(irq && __clk_is_enabled(&clock_stub));reads++;
 if(p==control+4)return mode==8?0x10000000:0;
 if(p==regs+1)return mode==9?0:BIT(7);
 assert(mode!=8&&mode!=9);
 if(p==regs+3)return mode==11?BIT(7):0;
 assert(p==regs+4);
 return mode==10?0:(((ns/10000000)&1)?BIT(7):0);
}
static u64 ktime_get_ns(void){return ns;}
static void usleep_range(int min,int max){assert(!irq);if(mode!=12)ns+=500000;}
#include "observer.inc"
int main(void){
 const char *want[]={"samples=2001 rising=50 falling=50 window_ns=1000000000 max_gap_ns=500000 continuous=no calibrated=no","","unavailable=tree","unavailable=tree","unavailable=clock-binding","unavailable=clock","unavailable=clock","unavailable=mapping","unavailable=not-gpio-input","unavailable=not-gpio-input","rising=0 falling=0","rising=50 falling=50","samples=3000"};
 for(mode=0;mode<13;mode++){
    ns=reads=0;result[0]=0;assert(ex4_observe()==0);
    assert(!refs&&!maps&&!clks&&!irq);
    assert(mode==1?!result[0]:strstr(result,want[mode])!=NULL);
    if((mode>=1&&mode<=5)||mode==7)assert(reads==0);
    printf("%d %s",mode,mode==1?"foreign model skipped\n":result);
 }
}
