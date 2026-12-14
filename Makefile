.PHONY: build test demo sim run clean check-pack

build:
	go build -trimpath -o bin/ ./cmd/...

test:
	go vet ./...
	go test -race -count=1 ./...

check-pack: build
	bin/kawal check-pack -pack policy/rmit

# Start the Dynatrace Managed simulator and Kawal together (Ctrl-C stops both).
demo: build
	scripts/demo.sh

sim: build
	bin/dtsim

run: build
	bin/kawal serve -config examples/kawal.sim.yaml

clean:
	rm -rf bin data
