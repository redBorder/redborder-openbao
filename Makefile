VERSION ?= 0.1.0

all: build

build:
	go build -ldflags "-X main.Version=$(VERSION)" -o rb_openbao ./cmd/rb_openbao

test:
	go vet ./...
	go test ./...

clean:
	rm -rf rb_openbao vendor packaging/rpm/SOURCES packaging/rpm/pkgs
