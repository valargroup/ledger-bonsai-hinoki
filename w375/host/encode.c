#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static unsigned char in[180<<20],stream[200<<20],low[100<<20],high[100<<20];
int main(int argc,char**argv){
 int stride=atoi(argv[1]),k=0,l=0,h=0,words=0;uint32_t last[256]={0};
 size_t n=fread(in,1,sizeof in,stdin);
 for(size_t i=0;i<n;){
   unsigned char v=in[i++];stream[k++]=v;
   if((v==252||v==251)&&i+(v==252?4:2)<=n){
    int w=(v==252?4:2);unsigned x=0;memcpy(&x,in+i,w);i+=w;
    unsigned ix=(words++)%stride;
    unsigned d=x-last[ix];last[ix]=x;
    if(w==2)d=(uint32_t)(int32_t)(int16_t)d; d=(d<<1)^-(d>>31);
    if(w==2)d&=65535;
    low[l++]=d;low[l++]=d>>8;
    if(w==4){high[h++]=d>>16;high[h++]=d>>24;}
   }
 }
 fwrite(&k,4,1,stdout);fwrite(&l,4,1,stdout);
 fwrite(stream,1,k,stdout);fwrite(low,1,l,stdout);fwrite(high,1,h,stdout);
}
