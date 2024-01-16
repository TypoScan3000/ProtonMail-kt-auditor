package server

import (
	"context"
	"ktauditingserver/auditor"
	"ktauditingserver/common"
	"ktauditingserver/ctstate"
	"time"

	"k8s.io/klog/v2"
)

const maxInterval = 4 * time.Hour

type crtShObserver struct {
	client        *ctstate.CrtShClient
	taskQueue     chan<- NewCertificateReceived
	ctx           context.Context
	queryInterval time.Duration
	epochID       int
	stateLoader   auditor.StateLoader
}

func (o *crtShObserver) Start() error {
	return o.run()
}

func (o *crtShObserver) Shutdown() error {
	defer close(o.taskQueue)
	return nil
}

func (o *crtShObserver) run() error {
	ticker := time.NewTicker(o.queryInterval)
	defer ticker.Stop()
	o.selectStartEpoch()
	for {
		select {
		case <-o.ctx.Done():
			klog.Infof("CrtShObserver: Shutting down")
			return nil
		case <-ticker.C:
			certificates, err := o.client.CertificatesForEpoch(o.epochID + 1)
			if err != nil {
				if o.queryInterval*2 < maxInterval {
					o.queryInterval *= 2
				}
				ticker.Reset(o.queryInterval)
				klog.Infof("CrtShObserver: Crt.sh query failed increase query interval to  %v", o.queryInterval)
				continue
			}
			klog.Infof("CrtShObserver: Crt.sh query successful")
			for _, cert := range certificates {
				pemCertificate := common.EncodePEMCertificate(cert.Certificate)
				certReceived := NewCertificateReceived{
					Origin:      string(ctstate.CrtSh),
					Certificate: string(pemCertificate),
				}
				o.taskQueue <- certReceived
			}
			o.epochID++
		}
	}
}

func (o *crtShObserver) selectStartEpoch() {
	currentState, err := o.stateLoader.LatestVerifiedState()
	if err != nil || currentState == nil {
		return
	}
	if currentState.EpochID > o.epochID {
		o.epochID = currentState.EpochID
	}
}

func createCrtShObserver(
	ctx context.Context,
	taskQueue chan<- NewCertificateReceived,
	epochID int,
	ktVersion int,
	ktDomain string,
	queryInterval time.Duration,
	stateLoader auditor.StateLoader,
) observer {
	client := ctstate.NewCrtShClientWithContext(ctx, ktVersion, ktDomain)
	return &crtShObserver{
		client,
		taskQueue,
		ctx,
		queryInterval,
		epochID,
		stateLoader,
	}
}
