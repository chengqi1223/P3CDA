#include "merkle.h"
#include <string.h>
void leaf_hash(const pseudonym *m,byte out[HS]){
    HASH("leaf",out,A(m->pid),A(m->pk),A(m->expires));
}
static void parent(const byte l[HS],const byte r[HS],byte out[HS]){
    HASH("node",out,F(l,HS),F(r,HS));
}
static size_t base_for(size_t n){
    size_t b=1;
    while(b<n)b*=2;
    return b;
}
int merkle_build(merkle *t,const pseudonym *m,size_t n){
    if(n<2||n>MAX_PSEUDONYMS)return 0;
    t->n=n;
    t->base=base_for(n);
    for(size_t i=0;i<t->base;i++)leaf_hash(&m[i<n?i:n-1],t->node[t->base+i]);
    for(size_t i=t->base-1;i>=2;i--)parent(t->node[2*i],t->node[2*i+1],t->node[i]);
    return 1;
}
size_t merkle_prove(const merkle *t,size_t start,size_t count,byte proof[MAX_PROOF][HS]){
    if(!count||start>=t->n||count>t->n-start)return SIZE_MAX;
    size_t l=t->base+start,r=l+count-1,k=0;
    for(;;){
        if(l&1)memcpy(proof[k++],t->node[--l],HS);
        if(!(r&1))memcpy(proof[k++],t->node[++r],HS);
        if(l==2&&r==3)break;
        l/=2;
        r/=2;
    }
    return k;
}
int merkle_recover(size_t n,size_t start,size_t count,const pseudonym *m,const byte proof[MAX_PROOF][HS],size_t used,byte lr[2][HS]){
    if(n<2||n>MAX_PSEUDONYMS||!count||start>=n||count>n-start||used>MAX_PROOF)return 0;
    byte work[MAX_PSEUDONYMS+2][HS];
    size_t l=base_for(n)+start,r=l+count-1,k=0;
    for(size_t i=0;i<count;i++)leaf_hash(&m[i],work[i]);
    for(;;){
        size_t len=r-l+1;
        if(l&1){
            if(k==used)return 0;
            memmove(work+1,work,len*HS);
            memcpy(work[0],proof[k++],HS);
            l--;
            len++;
        }
        if(!(r&1)){
            if(k==used)return 0;
            memcpy(work[len++],proof[k++],HS);
            r++;
        }
        if(l==2&&r==3){
            if(k!=used||len!=2)return 0;
            memcpy(lr,work,2*HS);
            return 1;
        }
        for(size_t i=0;i<len/2;i++)parent(work[2*i],work[2*i+1],work[i]);
        l/=2;
        r/=2;
    }
}
