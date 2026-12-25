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
	desc              *prometheus.Desc
	objs              *bpfObjects
	trackedInterfaces map[uint32]trackedInterface
}

type trackedInterface struct {
	interface_name   string
	interface_subnet string
}

func (c collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.desc
}

func (c collector) Collect(ch chan<- prometheus.Metric) {
	var key uint32
	var count uint64
	it := c.objs.PacketCount.Iterate() // reading ebpf map
	for it.Next(&key, &count) {
		iface, found := c.trackedInterfaces[key]
		if !found {
			log.Printf("Could not find key %d", key)
			continue
		}
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.CounterValue, float64(count), iface.interface_subnet, fmt.Sprint(key))
	}
}

func buildTrackedInterfacesObjects(interfacesString string) map[uint32]trackedInterface {
	if interfacesString == "" {
		log.Fatalf("No itnerfaces to track, exit ")
	}

	var ifaceObjectsList []string
	ifaceObjectsList = strings.Split(interfacesString, ",")

	trackedInterfacesObjects := make(map[uint32]trackedInterface)
	for map_key, currentTrackedInterface := range ifaceObjectsList {
		// for eBPF LPM (in kernelspace c program) we need an index key that needs to be a serial (1, 2, 3...). The map is just id = iface(name / subnet)
		// see initLPM func to see how the map returned by this func is used later
		parts := strings.Split(currentTrackedInterface, "=")
		if len(parts) != 2 {
			log.Fatalf("format of env INTERFACES is invalid (respect int1=ip1,int2=ip2...)")
		}
		trackedInterfacesObjects[uint32(map_key+1)] = trackedInterface{
			interface_name:   parts[0],
			interface_subnet: parts[1],
		}
	}

	return trackedInterfacesObjects
}

func initLPMeBPFMap(objs *bpfObjects, trackedInterfacesObjects map[uint32]trackedInterface) {
	for id, element := range trackedInterfacesObjects {
		prefix, err := netip.ParsePrefix(element.interface_subnet)
		if err != nil {
			log.Fatalf("invalid cidr: %v", err)
		}
		ip4 := prefix.Addr().As4()
		key := bpfIpv4LpmKey{
			Prefixlen: uint32(prefix.Bits()),
			Data:      binary.NativeEndian.Uint32(ip4[:]),
		}
		if err := objs.LpmFromUserspace.Put(&key, id); err != nil {
			log.Fatalf("lpm put failed: %v", err)
		}
	}

}

func main() {
	objs := bpfObjects{}
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("Error loading objects : %v", err)
	}
	defer objs.Close()
	//Interfaces are injected by the env. See example of expected INTERFACES env : INTERFACES=prvvnet1=192.168.10.0/24,pubvnet1=172.16.10.0/24
	trackedInterfacesObjects := buildTrackedInterfacesObjects(os.Getenv("INTERFACES"))
	initLPMeBPFMap(&objs, trackedInterfacesObjects)

	// attached map so that we dont attach the same interface twice if the settings give the same interface (because an interface can have different subnets, this way we dont count the metrics twice for each interfface)
	attached := make(map[string]bool)
	for _, aTrackedInterface := range trackedInterfacesObjects {
		if attached[aTrackedInterface.interface_name] {
			continue
		}
		attached[aTrackedInterface.interface_name] = true
		iface, err := net.InterfaceByName(aTrackedInterface.interface_name)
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
		desc:              prometheus.NewDesc("proxmox_ebpf_packets_total", "packets counted by tc ingress (POC)", []string{"interface_subnet", "interface_lpm_index"}, nil),
		objs:              &objs,
		trackedInterfaces: trackedInterfacesObjects,
	}
	prometheus.MustRegister(promcollector)

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())

	log.Println("serving on /METRICS")
	if err := http.ListenAndServe(":9222", mux); err != nil {
		log.Fatalf("Couldnt start promhttp server : %v", err)
	}

}
