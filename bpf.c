//go:build ignore

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// cf / see what LPM is at https://docs.ebpf.io/linux/map-type/BPF_MAP_TYPE_LPM_TRIE/
struct ipv4_lpm_key {
        __u32 prefixlen;
        __u32 data;
};

// go userspace will inject the subnets that will be collected by this program
struct {
        __uint(type, BPF_MAP_TYPE_LPM_TRIE);
        __type(key, struct ipv4_lpm_key);
        __type(value, __u32); // given id to the subnet (1, 2, 3...). in go userspace for prometheus we will translate it to "prvvnet1" 
        __uint(map_flags, BPF_F_NO_PREALLOC);
        __uint(max_entries, 255);
} lpm_from_userspace SEC(".maps");

// its only a packet count PoC for now, it will be an extended struct later
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32); // ipv4_lpm_key value
    __type(value, __u64); 
    __uint(max_entries, 20); // max number of tracked / different subnets on the infra 
} packet_count SEC(".maps");


char __license[] SEC("license") = "Dual MIT/GPL";

// see https://docs.ebpf.io/linux/program-context/__sk_buff/
SEC("tc/ingress")
int tc_ingress(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return TC_ACT_OK;
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return TC_ACT_OK;

    struct iphdr *iph = data + ETH_HLEN;

    if ((void *)(iph + 1) > data_end) return TC_ACT_OK;

	// lookup key is the dest ip
    struct ipv4_lpm_key lpm_lookup_key = {
        .prefixlen = 32,
        .data = iph->saddr,
    };

	// is the present packet targeting a subnet that is tracked by userspace ?
	__u32 *packet_count_key = bpf_map_lookup_elem(&lpm_from_userspace, &lpm_lookup_key);
	// if not present it means that the ip address is not meant to be tracked (=go userspace didnt specify it)
	if(!packet_count_key) return TC_ACT_OK;

	__u64 *count = bpf_map_lookup_elem(&packet_count, packet_count_key);

	if(count){
		__sync_fetch_and_add(count, 1);
	} else {
		// insert = first val is 1
		__u64 init_val = 1 ;
		bpf_map_update_elem(&packet_count, packet_count_key, &init_val, BPF_ANY);
	}

	return TC_ACT_OK;
}
