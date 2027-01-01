//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64,arm64 bpf bpf.c

package main

import (
	"encoding/binary"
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
	packetsDesc       *prometheus.Desc
	bytesDesc         *prometheus.Desc
	objs              *bpfObjects
	trackedInterfaces map[uint32]trackedInterface
}

type trackedInterface struct {
	interface_name   string
	interface_subnet string
}

func (c collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.packetsDesc
	ch <- c.bytesDesc
}

func (c collector) subnetName(id uint32) (string, bool) {
	if id == 0 {
		return "external", true
	}
	iface, found := c.trackedInterfaces[id]
	if !found {
		return "", false
	}
	return iface.interface_name, true
}

func (c collector) Collect(ch chan<- prometheus.Metric) {
	var flowKey bpfFlowKey
	var flowData bpfFlowData

	it := c.objs.CollectedData.Iterate()
	for it.Next(&flowKey, &flowData) {
		src, ok := c.subnetName(flowKey.SrcSubnetId)
		if !ok {
			log.Printf("Could not find src key %d", flowKey.SrcSubnetId)
			continue
		}
		dst, ok := c.subnetName(flowKey.DstSubnetId)
		if !ok {
			log.Printf("Could not find dst key %d", flowKey.DstSubnetId)
			continue
		}
		ch <- prometheus.MustNewConstMetric(c.packetsDesc, prometheus.CounterValue, float64(flowData.Packets), src, dst)
		ch <- prometheus.MustNewConstMetric(c.bytesDesc, prometheus.CounterValue, float64(flowData.Bytes), src, dst)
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
		packetsDesc:       prometheus.NewDesc("proxmox_ebpf_flow_packets_total", "packets counted by tc ingress per src/dst subnet pair", []string{"src_subnet", "dst_subnet"}, nil),
		bytesDesc:         prometheus.NewDesc("proxmox_ebpf_flow_bytes_total", "bytes counted by tc ingress per src/dst subnet pair", []string{"src_subnet", "dst_subnet"}, nil),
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
