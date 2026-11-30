//go:build ignore

#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 20); // max number of tracked / different interfaces on the infra 
} packet_count SEC(".maps");


char __license[] SEC("license") = "Dual MIT/GPL";

// only ingress first to test 
SEC("tc/ingress")
int tc_ingress(struct __sk_buff *skb) {
	// retrieving network interface will be done in go userspace with net.Interfacebyname(".....someinterface....")
	__u32 ifindex_key = skb->ingress_ifindex;
	__u64 *count = bpf_map_lookup_elem(&packet_count, &ifindex_key);

	if(count){
		__sync_fetch_and_add(count, 1);
	} else {
		// insert = first val is 1
		__u64 init_val = 1 ;
		bpf_map_update_elem(&packet_count, &ifindex_key, &init_val, BPF_ANY);
	}

	return TC_ACT_OK;
}
