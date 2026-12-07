//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64,arm64 bpf bpf.c

package main

import (
	"log"
	"net"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func main() {
	objs := bpfObjects{}
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("Error loading objects : %v", err)
	}
	defer objs.Close()

	iface, err := net.InterfaceByName("lo")
	if err != nil {
		log.Fatalf("Error while retrieving net interface : %v", err)
	}
	linkIngress, err := link.AttachTCX(link.TCXOptions{
		Interface: iface.Index, // first poc for lo on dev machine then it will extend
		Program:   objs.bpfPrograms.TcIngress,
		Attach:    ebpf.AttachTCXIngress,
	})
	if err != nil {
		log.Fatalf("Error while attaching  : %v", err)
	}
	defer linkIngress.Close()

	key := uint32(iface.Index)
	for {
		time.Sleep(time.Second)
		var count uint64
		err= objs.PacketCount.Lookup(&key, &count)
		if err != nil {
			log.Printf("No value could be read : %v", err)
			continue
		}
		log.Printf("Value for %s interface is %d", iface.Name, count)
	}

}
