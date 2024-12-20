#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <linux/icmp.h>
#include <linux/netfilter.h>
#include <string.h>

#define trace_printk(fmt, ...) do { \
    char ____fmt[] = fmt; \
    bpf_trace_printk(____fmt, sizeof(____fmt), ##__VA_ARGS__); \
} while (0)



struct {
    __uint(type, BPF_MAP_TYPE_HASH);  // Map 类型：哈希表
    __uint(key_size, sizeof(struct sockaddr_in));  // 键：目标 IP 和端口（sockaddr_in 结构）
    __uint(value_size, sizeof(struct sockaddr_in));  // 值：源 IP 和端口（sockaddr_in 结构）
    __uint(max_entries, 8096);  // 最大条目数
} ip_map SEC(".maps");

static __always_inline int validate_packet(void *data, void *data_end, struct ethhdr **ethhdr, struct iphdr **iphdr
    ,struct tcphdr ** tcphdr) {
    struct ethhdr *eth = data;

    // 检查以太网头部是否在数据包范围内
    if (data + sizeof(*eth) > data_end)
        return 0;

    *ethhdr = eth;

    // 检查以太网头部的协议类型是否为 IP
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return 0;

    struct iphdr *iph = data + sizeof(*eth);

    // 检查 IP 头部是否在数据包范围内
    if ((void *)iph + sizeof(*iph) > data_end)
        return 0;

    struct tcphdr *tcph = data + sizeof(*eth) + sizeof(*iph);
    // 检查TCP头部是否在数据包范围内
    if((void *)tcph +sizeof(*tcph) > data_end)
        return 0;

    *iphdr = iph;

    return 1;
}

SEC("tc")
int tc_modify_dst_ip(struct __sk_buff *skb)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    struct iphdr *iph;
    struct tcphdr *tcph;
    

    if (!validate_packet(data, data_end, &eth, &iph, &tcph)) {
        return TC_ACT_OK;
    }

    // 计算 IP 头部实际长度（字节数）
    __u32 ip_hdr_len = iph->ihl * 4;
    if (iph->protocol == IPPROTO_UDP) return TC_ACT_OK;
    if (iph->protocol == IPPROTO_TCP) {
        tcph = (struct tcphdr *)((__u8 *)iph + ip_hdr_len);
        if ((void *)tcph + sizeof(*tcph) > data_end)
            return TC_ACT_OK;

        //放行SSH 流量（源端口或目的端口为 22）
        if (tcph->source == bpf_htons(22) || tcph->dest == bpf_htons(22))
            return TC_ACT_OK;
    }




    data = (void *)(long)skb->data;
    data_end = (void *)(long)skb->data_end;
    eth = data;
    iph = data + sizeof(*eth);
    tcph = data +sizeof(*eth)+sizeof(*iph);
    if (!validate_packet(data, data_end, &eth, &iph,&tcph)) {
        return TC_ACT_OK;
    }


    data = (void *)(long)skb->data;
    data_end = (void *)(long)skb->data_end;
    eth = data;
    iph = data + sizeof(*eth);
    tcph = data+sizeof(*eth)+sizeof(*iph);

    if ((void *)iph + sizeof(*iph) > data_end)
        return TC_ACT_SHOT;
    
    // 修改源 IP 地址
    

    struct sockaddr_in target_addr;
    target_addr.sin_addr.s_addr = iph->daddr;
    target_addr.sin_port = tcph->dest;

    // 查找映射表
    struct sockaddr_in *source_addr = bpf_map_lookup_elem(&ip_map, &target_addr);
    if (source_addr){}

    __u32 new_src_ip = bpf_htonl(0x08080807); // 8.8.8.8
    __u32 old_src_ip = iph->saddr;
    iph->saddr = new_src_ip;

    data = (void *)(long)skb->data;
    data_end = (void *)(long)skb->data_end;
    eth = data;
    iph = data + sizeof(*eth);
    tcph = data +sizeof(*eth)+sizeof(*iph);
    if (!validate_packet(data, data_end, &eth, &iph,&tcph)) {
        return TC_ACT_OK;
    }
    //修改源端口
    __u32 old_src_port=tcph->source;
    __u32 new_src_port=bpf_htons(443);
    tcph->source = new_src_port;

    // 重新计算 IP 校验和
    bpf_l3_csum_replace(skb, offsetof(struct iphdr, check), old_src_ip, new_src_ip, 4);
    
    data = (void *)(long)skb->data;
    data_end = (void *)(long)skb->data_end;
    eth = data;
    iph = data + sizeof(*eth);
    ip_hdr_len = iph->ihl * 4;

    if (data + sizeof(*eth) > data_end)
        return TC_ACT_OK;

    iph = data + sizeof(*eth);
    if ((void *)iph + sizeof(*iph) > data_end)
        return TC_ACT_OK;

    
    __u32 csum = 0;
    iph->check = 0;
    __u16 *p_iph_16 = (__u16 *)iph;
    #pragma clang loop unroll(full)
    for (int i = 0; i < ((int)sizeof(*iph)) >> 1; i++)
        csum += *p_iph_16++;
    iph->check = ~((csum & 0xffff) + (csum >> 16));
    
    data = (void *)(long)skb->data;
    data_end = (void *)(long)skb->data_end;
    eth = data;
    iph = data + sizeof(*eth);
    ip_hdr_len = iph->ihl * 4;

    if (data + sizeof(*eth) > data_end)
        return TC_ACT_OK;

    iph = data + sizeof(*eth);
    if ((void *)iph + sizeof(*iph) > data_end)
        return TC_ACT_OK;
    


    if (iph->protocol == IPPROTO_TCP) {
        tcph = (struct tcphdr *)((__u8 *)iph + ip_hdr_len);
        if ((void *)tcph + sizeof(*tcph) > data_end)
            return TC_ACT_OK;

        void *data = (void *)(long)skb->data;
        void *data_end = (void *)(long)skb->data_end;
        struct ethhdr *eth = data;
        struct iphdr *iph;
        struct tcphdr *tcph;
        

        if (!validate_packet(data, data_end, &eth, &iph, &tcph)) {
            return TC_ACT_OK;
        }

        __u32 old_pseudo_csum = 0;
        __u32 new_pseudo_csum = 0;
        __u32 csum_diff = 0;

        // 源 IP 地址和端口变化
        old_pseudo_csum = bpf_csum_diff(&old_src_ip, 4, &iph->daddr, 4, 0);  // 伪头部中的源 IP 和目标 IP
        new_pseudo_csum = bpf_csum_diff(&new_src_ip, 4, &iph->daddr, 4, 0);  // 新的源 IP 和目标 IP

        // 计算伪头部校验和差异
        csum_diff = new_pseudo_csum - old_pseudo_csum;

        // TCP 校验和差异
        __u32 old_tcp_csum = tcph->check;
        __u32 new_tcp_csum = bpf_csum_diff(&old_src_port, 2, &new_src_port, 2, 0);
        
        // 更新 TCP 校验和
        bpf_l4_csum_replace(skb, offsetof(struct iphdr, check), old_tcp_csum, new_tcp_csum + csum_diff, 0);

        // 手动更新 TCP 校验和
        __u32 tcp_csum = 0;
        __u16 *p_tcp_16 = (__u16 *)tcph;
        for (int i = 0; i < sizeof(*tcph) / 2; i++) {
            tcp_csum += *p_tcp_16++;
        }
        
        // 计算 TCP 校验和
        tcph->check = ~((tcp_csum & 0xffff) + (tcp_csum >> 16));
    }

    return TC_ACT_OK;  
}

char _license[] SEC("license") = "GPL";

