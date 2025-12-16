GO ?= go
BIN ?= vpn-detector
OUT ?= $(BIN)

IMAGE ?= vpn-detector:lab
WORKDIR ?= /opt/vpn-detector
GOCACHE ?= $(PWD)/.gocache
PCAP_DIR ?= pcaps
LAB_SUDO ?= sudo

DOCKER_RUN_FLAGS ?= --rm -it --privileged --net=host -v "$(PWD)":$(WORKDIR) -w $(WORKDIR)
DOCKER_RUN := docker run $(DOCKER_RUN_FLAGS) --entrypoint /bin/bash $(IMAGE)

.PHONY: build test clean docker-build ensure-image docker-shell docker-build-bin docker-test run \
	lab-up lab-down lab-scenarios lab-up-local lab-down-local lab-scenarios-local

build:
	GOCACHE=$(GOCACHE) CGO_ENABLED=1 $(GO) build -o $(OUT) ./cmd/vpn-detector

test:
	GOCACHE=$(GOCACHE) $(GO) test ./...

clean:
	rm -f $(OUT)

docker-build:
	docker build -t $(IMAGE) .

ensure-image:
	@docker image inspect $(IMAGE) >/dev/null 2>&1 || { echo "Image $(IMAGE) not found, building..."; docker build -t $(IMAGE) .; }

docker-shell: ensure-image
	$(DOCKER_RUN)

docker-build-bin: ensure-image
	$(DOCKER_RUN) -lc 'GOCACHE=$(WORKDIR)/.gocache CGO_ENABLED=1 go build -o $(OUT) ./cmd/vpn-detector'

docker-test: ensure-image
	$(DOCKER_RUN) -lc 'GOCACHE=$(WORKDIR)/.gocache go test ./...'

run: docker-shell

lab-up: ensure-image
	$(DOCKER_RUN) -lc 'bash ./scripts/lab_up.sh'

lab-down: ensure-image
	$(DOCKER_RUN) -lc 'bash ./scripts/lab_down.sh'

lab-scenarios: ensure-image
	$(DOCKER_RUN) -lc 'PCAP_DIR=$(PCAP_DIR) bash ./scripts/lab_scenarios.sh'

# Run lab scripts directly (useful inside the container)
lab-up-local:
	$(LAB_SUDO) bash ./scripts/lab_up.sh

lab-down-local:
	$(LAB_SUDO) bash ./scripts/lab_down.sh

lab-scenarios-local:
	PCAP_DIR=$(PCAP_DIR) OPENVPN_DH=$(OPENVPN_DH) $(LAB_SUDO) bash ./scripts/lab_scenarios.sh
