//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64,arm64 bpf bpf.c

package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type collector struct {
	desc             *prometheus.Desc
	objs             *bpfObjects
	subnetIdBindings map[uint32]string
}

func (c collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.desc
}

func (c collector) Collect(ch chan<- prometheus.Metric) {
	var key uint32
	var count uint64
	it := c.objs.PacketCount.Iterate() // reading ebpf map
	for it.Next(&key, &count) {
		name, found := c.subnetIdBindings[uint32(key)]
		if !found {
			log.Printf("Could not find key %d", key)
		}
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.CounterValue, float64(count), name, fmt.Sprint(key))
	}
}

func initLPMMap(objs *bpfObjects) {
	prefix, err := netip.ParsePrefix("172.16.10.0/24")
	if err != nil {
		log.Fatalf("invalid cidr: %v", err)
	}
	ip4 := prefix.Addr().As4()
	key := bpfIpv4LpmKey{
		Prefixlen: uint32(prefix.Bits()),
			Data:      binary.NativeEndian.Uint32(ip4[:]),
	}
	if err := objs.LpmFromUserspace.Put(&key, uint32(1)); err != nil {
		log.Fatalf("lpm put failed: %v", err)
	}
}

func main() {
	objs := bpfObjects{}
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("Error loading objects : %v", err)
	}
	defer objs.Close()
	
	initLPMMap(&objs)

	//example of expected INTERFACES env :INTERFACES: "vmbr0,prvvnet1,pubvnet1"
	var ifaceNamesList []string
	ifaceNamesList = strings.Split(os.Getenv("INTERFACES"), ",")

	for _, ifaceName := range ifaceNamesList {
		ifaceName = strings.TrimSpace(ifaceName)
		iface, err := net.InterfaceByName(ifaceName)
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
	}

	var promcollector = collector{
		desc:             prometheus.NewDesc("proxmox_ebpf_packets_total", "packets counted by tc ingress (POC)", []string{"interface", "ifindex"}, nil),
		objs:             &objs,
		subnetIdBindings: make(map[uint32]string),
	}
	// Poc for now, after the parameters will be from docker compose
	promcollector.subnetIdBindings[1] = "172.16.10.0/24"
	prometheus.MustRegister(promcollector)

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())

	log.Println("serving on /METRICS")
	if err := http.ListenAndServe(":9222", mux); err != nil {
		log.Fatalf("Couldnt start promhttp server : %v", err)
	}

}
