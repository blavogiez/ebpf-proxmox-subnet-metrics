//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64,arm64 bpf bpf.c

package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type collector struct {
	desc *prometheus.Desc
	objs *bpfObjects
}

func (c collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.desc
}

func (c collector) Collect(ch chan<- prometheus.Metric) {
	var key uint32
	var count uint64
	it := c.objs.PacketCount.Iterate() // reading ebpf map
	for it.Next(&key, &count) {
		name := "unknown"
		if iface, err := net.InterfaceByIndex(int(key)); err == nil {
			name = iface.Name
		}
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.CounterValue, float64(count), name, fmt.Sprint(key))
	}
}

func main() {
	objs := bpfObjects{}
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("Error loading objects : %v", err)
	}
	defer objs.Close()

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

	prometheus.MustRegister(collector{
		desc: prometheus.NewDesc("proxmox_ebpf_packets_total", "packets counted by tc ingress (POC)", []string{"interface", "ifindex"}, nil),
		objs: &objs,
	})

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())

	log.Println("serving on /METRICS")
	if err := http.ListenAndServe(":9222", mux); err != nil {
		log.Fatalf("Couldnt start promhttp server : %v", err)
	}

}
