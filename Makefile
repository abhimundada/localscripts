.PHONY: build build-all produce-kafka-events

build: produce-kafka-events

build-all:
	go build ./cmd/...

produce-kafka-events:
	go build -o bin/produce-kafka-events ./cmd/produce-kafka-events
