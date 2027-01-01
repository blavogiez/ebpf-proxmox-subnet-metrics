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

struct flow_key {
    __u32 src_subnet_id ; // id sent by lpm_from_userspace (if !found then its external)
    __u32 dst_subnet_id ; // id sent by lpm_from_userspace (if !found then its external)
} ;

struct flow_data {
    __u64 packets ;
    __u64 bytes ;
} ;

// go userspace will inject the subnets that will be collected by this program
struct {
        __uint(type, BPF_MAP_TYPE_LPM_TRIE);
        __type(key, struct ipv4_lpm_key);
        __type(value, __u32); // given id to the subnet (1, 2, 3...). in go userspace for prometheus we will translate it to "prvvnet1" 
        __uint(map_flags, BPF_F_NO_PREALLOC);
        __uint(max_entries, 255);
} lpm_from_userspace SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct flow_key);
    __type(value, struct flow_data); 
    __uint(max_entries, 255); // max number of tracked src / dst packets
} collected_data SEC(".maps");


char __license[] SEC("license") = "Dual MIT/GPL";


// returns the LPM subnet id for an ipv4 address that is given in go userspace (see INTERFACES in the docker compose env)
// if not present in the settings map, it will be set to 0 as it is external/untracked 
static __always_inline __u32 lookup_subnet_lpm_id(__u32 ip) {
    struct ipv4_lpm_key key = {
        .prefixlen = 32,
        .data = ip,
    };
    __u32 *id = bpf_map_lookup_elem(&lpm_from_userspace, &key);
    if (id) {
        return *id;
    }
    return 0;
}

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

    struct flow_key collected_data_key = {
        .src_subnet_id = lookup_subnet_lpm_id(iph->saddr),
        .dst_subnet_id = lookup_subnet_lpm_id(iph->daddr),
    };
    // if src and dest are both not tracked (id = 0) by go userspace then we wont collect it (as the packet is not in or to an interface we want to collect from)
    if (collected_data_key.src_subnet_id==0 && collected_data_key.dst_subnet_id==0) return TC_ACT_OK;

	struct flow_data *collected_data_value = (struct flow_data*) bpf_map_lookup_elem(&collected_data, &collected_data_key);

	if(collected_data_value){
		__sync_fetch_and_add(&collected_data_value->packets, 1);
		__sync_fetch_and_add(&collected_data_value->bytes, skb->len);
	} else {
		struct flow_data init_val = {
			.packets = 1,
			.bytes = skb->len,
		};
		bpf_map_update_elem(&collected_data, &collected_data_key, &init_val, BPF_ANY);
	}

	return TC_ACT_OK;
}
