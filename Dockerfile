FROM golang:1.26 AS build
RUN apt-get update && apt-get install -y --no-install-recommends clang llvm libbpf-dev linux-libc-dev libc6-dev gcc && ln -s /usr/include/$(uname -m)-linux-gnu/asm /usr/include/asm && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go bpf.c ./
RUN go generate . && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/exporter .

FROM scratch
COPY --from=build /out/exporter /exporter
EXPOSE 9222
ENTRYPOINT ["/exporter"]
