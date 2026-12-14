.PHONY: build vet test contracts clean

contracts:
	forge build --root examples/contracts

build:
	go build -o bin/asf ./cmd/asf

vet:
	go vet ./...

test: contracts
	go test -race -count=1 -v ./...

clean:
	rm -rf bin/ coverage.txt examples/contracts/out examples/contracts/cache
