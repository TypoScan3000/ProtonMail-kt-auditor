# syntax=docker/dockerfile:1

##
## Build
##
FROM golang:1.21 AS build-stage
WORKDIR /go/src/ktauditingserver
ARG TARGETOS
ARG TARGETARCH

# Copy go mod and sum files
COPY go.mod go.sum /go/src/ktauditingserver/
#COPY go.mod /go/src/ktauditingserver/

# Download all dependencies. Dependencies will be cached if the go.mod and go.sum files are not changed
RUN go mod download

# Copy the source files from the current directory into the working directory of the container
COPY . /go/src/ktauditingserver/

# Build the go app
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -o ./ktauditor ./cmd/ktauditor/ktauditor.go

# Run the tests in the container
FROM build-stage AS run-test-stage
RUN go test -v ./...

FROM golang:1.21 AS build-certspotter
ARG TARGETOS
ARG TARGETARCH
WORKDIR /go/src
RUN git clone --branch v0.18.0 https://github.com/SSLMate/certspotter.git
WORKDIR /go/src/certspotter
RUN go mod download
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -o ./certspotter ./cmd/certspotter/main.go

##
## Deploy
##
FROM ubuntu:latest

WORKDIR /

RUN mkdir -p /go/bin

ENV GOPATH=/go

COPY --from=build-stage /go/src/ktauditingserver/ktauditor /go/bin/ktauditor
COPY --from=build-stage /go/src/ktauditingserver/scripts ./scripts
COPY --from=build-certspotter /go/src/certspotter/certspotter /go/bin/certspotter

RUN apt-get update && apt-get install -y supervisor ca-certificates
RUN mkdir -p /var/log/supervisor
COPY /scripts/supervisord.conf /etc/supervisor/conf.d/supervisord.conf

# Run the executable
ENTRYPOINT ["/usr/bin/supervisord"]