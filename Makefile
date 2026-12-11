all: 
	$(MAKE) build && $(MAKE) run

build:
	go generate .

run:
	go run -exec sudo .

binary:
	go build -o ebpf-proxmox-subnet-metrics .


