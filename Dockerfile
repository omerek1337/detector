# Build vpn-detector binary
FROM golang:1.22 AS builder
# Need a C toolchain + libpcap headers for CGO builds
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      sudo build-essential pkg-config libpcap-dev && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -o /out/vpn-detector ./cmd/vpn-detector

# Runtime with lab dependencies (netns/tcpdump/openvpn)
FROM debian:12-slim
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      sudo build-essential make iproute2 iputils-ping tcpdump openvpn curl python3 netcat-openbsd \
      iptables ca-certificates libpcap-dev procps && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /opt/vpn-detector
COPY --from=builder /out/vpn-detector /usr/local/bin/vpn-detector
COPY --from=builder /usr/local/go /usr/local/go
ENV PATH="/usr/local/go/bin:${PATH}"
COPY scripts ./scripts
COPY config.sample.yaml .
ENTRYPOINT ["/bin/bash"]
