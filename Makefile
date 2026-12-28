BINARY := keytool-ios

.PHONY: build tidy clean
build:
	@CGO_ENABLED=0 go build -trimpath -o bin/$(BINARY) .

tidy:
	@go mod tidy

clean:
	@rm -rf bin
