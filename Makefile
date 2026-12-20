all: 
	$(MAKE) build && $(MAKE) run

container-build:
	docker build -t blavogiez/ebpf-proxmox-subnet-metrics .

dev-run: 
	INTERFACES=lo,vmbr0 docker compose up -d --build

build:
	go generate .

run:
	go run -exec sudo .

binary:
	go build -o ebpf-proxmox-subnet-metrics .


