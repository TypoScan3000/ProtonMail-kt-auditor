package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"k8s.io/klog/v2"
)

type httpCertificateHandlerContext struct {
	TaskQueue chan<- NewCertificateReceived
}

type cmdHandler struct {
	context            *httpCertificateHandlerContext
	certificateHandler func(*httpCertificateHandlerContext, http.ResponseWriter, *http.Request) (int, error)
}

func (ah *cmdHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	status, err := ah.certificateHandler(ah.context, w, r)
	if err != nil {
		klog.Errorf("Http error with status %d: %q", status, err)
		switch status {
		case http.StatusNotFound:
			http.NotFound(w, r)
		case http.StatusInternalServerError:
			http.Error(w, http.StatusText(status), status)
		default:
			http.Error(w, http.StatusText(status), status)
		}
	}
}

func newHTTPCertificateHandler(ctx *httpCertificateHandlerContext) *cmdHandler {
	return &cmdHandler{
		context:            ctx,
		certificateHandler: handlePostNewCertificate,
	}
}

type httpObserver struct {
	server  *http.Server
	context *httpCertificateHandlerContext
}

func (o *httpObserver) Start() error {
	return o.server.ListenAndServe()
}

func (o *httpObserver) Shutdown() error {
	defer close(o.context.TaskQueue)
	return o.server.Shutdown(context.Background())
}

func createHTTPObserver(ctx context.Context, port int, taskQueue chan<- NewCertificateReceived) observer {
	mux := http.NewServeMux()
	cmdContext := &httpCertificateHandlerContext{
		TaskQueue: taskQueue,
	}
	mux.Handle("/certificate", newHTTPCertificateHandler(cmdContext))
	server := &http.Server{
		Addr:              fmt.Sprintf(":%d", port),
		Handler:           mux,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 1 * time.Second,
	}

	return &httpObserver{server, cmdContext}
}

func handlePostNewCertificate(ctx *httpCertificateHandlerContext, w http.ResponseWriter, r *http.Request) (int, error) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return http.StatusMethodNotAllowed, errors.New("method not allowed")
	}
	certificate := &NewCertificateReceived{}
	err := json.NewDecoder(r.Body).Decode(certificate)
	if err != nil {
		http.Error(w, "Invalid input", http.StatusBadRequest)
		return http.StatusBadRequest, errors.New("invalid input")
	}
	ctx.TaskQueue <- *certificate
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write([]byte(`{ "message": "Job submitted" }`)); err != nil {
		http.Error(w, "", http.StatusInternalServerError)
		return http.StatusInternalServerError, err
	}
	return http.StatusOK, nil
}
