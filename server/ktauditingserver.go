package server

import (
	"context"
	"fmt"
	"ktauditingserver/auditor"
	"ktauditingserver/common"
	"ktauditingserver/ctstate"
	"ktauditingserver/ktproton"
	"ktauditingserver/tree"
	"net/http"
	"path/filepath"
	"time"

	"github.com/google/certificate-transparency-go/x509util"
	"golang.org/x/sync/errgroup"
	"k8s.io/klog/v2"
)

const (
	maxCertsInQueue    = 1000
	protonKtAPIURL     = "https://mail.proton.me"
	protonTreeKtAPIURL = "https://proton.me"
	// TreeStoreDirectoryName is the directory name where the kt trees should be stored.
	TreeStoreDirectoryName = "trees"
)

type observer interface {
	Start() error
	Shutdown() error
}

// NewCertificateReceived represents an event of a
// freshly observed certificate.
type NewCertificateReceived struct {
	Origin      string `json:"Origin"`
	Certificate string `json:"Certificate"`
}

type auditorConfig struct {
	ProtonAPI    auditor.ProtonKTAPI
	StateStore   auditor.StateStore
	Notifiers    auditor.Notifiers
	KtBaseDomain string
	KTVersion    int
}

func (c *auditorConfig) BaseDomain() string {
	if c == nil || c.KtBaseDomain == "" {
		return "keytransparency.ch"
	}
	return c.KtBaseDomain
}

func (c *auditorConfig) Version() int {
	if c == nil || c.KTVersion == 0 {
		return 1
	}
	return c.KTVersion
}

func handleAuditorError(state *auditor.State, notifier auditor.Notifier, err error) {
	switch e := err.(type) {
	case *auditor.ErrNonMatchingCertificate:
		klog.Errorf("Certificate does not match with epoch %d:\n%s\n",
			state.EpochID,
			x509util.CertificateToString(e.Malicious))
	case *auditor.ErrInvalidEpoch:
		klog.Errorf("The key transparency api returned an invalid epoch for epoch id %d: %s\n",
			state.EpochID,
			e.Err)
	case *auditor.ErrIssuerTimeMismatch:
		klog.Errorf("Certificate time is not within 24h of issuer time, not before: %d issuer time %d\n",
			e.NotBefore,
			e.IssuerTime)
	case *auditor.ErrEpochTooFarApart:
		klog.Errorf("Consecutive epochs are more than 72h apart: previous epoch %d: current epoch %d.",
			e.LastEpochTime,
			e.EpochTime,
		)
	case *auditor.ErrPreviousEpochNoCertificate:
		klog.Errorf("Created epoch %d but did not find certificate in certificate transparency for epoch %d.",
			state.EpochID,
			state.EpochID-1,
		)
	case *auditor.ErrNoNewEpochRegistered:
		klog.Errorf("No new epoch found for more than 72h, latest epoch: %d.",
			e.LatestEpoch,
		)
	default:
		klog.Errorf("Error in handling certificate: %v\n", err)
	}
	if err = notifier.Notify(state, err); err != nil {
		klog.Errorf("Failed to notify error: %v", err)
	}
}

func handleCertificate(
	config *auditorConfig,
	certRequest NewCertificateReceived,
) {
	certificate, err := common.DecodePEMCertificate([]byte(certRequest.Certificate))
	if err != nil {
		klog.Errorf("Failed to parse certificate: %v", err)
		return
	}
	klog.Infof("Received new certificate %s, processing...", certificate.Subject.CommonName)
	ctCertificate := &ctstate.CtCertificate{
		Origin:      ctstate.Origin(certRequest.Origin),
		Certificate: certificate,
	}
	config.StateStore.Lock().Lock()
	state, err := auditor.OnNewCertificateObserved(
		ctCertificate,
		config.StateStore,
		config.ProtonAPI,
		config.BaseDomain(),
		config.Version(),
	)
	if err != nil && state == nil {
		klog.Errorf("Unexpected error in handling certificate: %v\n", err)
		config.StateStore.Lock().Unlock()
		return
	}
	if err != nil {
		handleAuditorError(state, config.Notifiers, err)
	} else if state.Verified {
		klog.Infof("Certificate for epoch %d successfully verified", state.EpochID)
	} else {
		klog.Infof("Certificate verification for epoch %d postponed", state.EpochID)
	}
	if err = config.StateStore.StoreState(state); err != nil {
		klog.Errorf("Failed to store updated state: %s", err)
		config.StateStore.Lock().Unlock()
		return
	}
	root, err := config.StateStore.GetRootState()
	if err != nil {
		klog.Errorf("Failed to load root state")
		config.StateStore.Lock().Unlock()
		return
	}
	if state.FirstVerifiedEpoch && root.LatestEpoch == state.EpochID {
		klog.Infof("First verified epoch with id %d", state.EpochID)
		klog.Infof("Crawl kt api for epochs starting at epoch %d", state.EpochID+1)
		latestEpoch, err := auditor.PeriodicStateUpdate(
			config.StateStore,
			config.ProtonAPI,
			config.KtBaseDomain,
			config.KTVersion,
		)
		if err != nil {
			klog.Errorf("Failed to updated states: %s", err)
			config.StateStore.Lock().Unlock()
			return
		}
		klog.Infof("Crawl successful, latest unverified epoch is %d", latestEpoch)
	}
	if state.Verified && root.VerifiedEpoch == state.EpochID {
		// Check if next state can be verified as well (ct certificates might not have arrived in order).
		verificationCandidate := state.EpochID + 1
		for {
			verifiable, verifiedState, err := auditor.NextStateValidation(config.StateStore, verificationCandidate)
			if !verifiable {
				// not ready to be verified
				break
			}
			if verifiedState == nil && err != nil {
				klog.Errorf("Unexpected error in verifying state: %v\n", err)
				break
			}
			if err != nil {
				handleAuditorError(verifiedState, config.Notifiers, err)
			} else {
				klog.Infof("Epoch with id %d successfully verified", verifiedState.EpochID)
			}
			if err = config.StateStore.StoreState(verifiedState); err != nil {
				klog.Errorf("Failed to store new verify state state: %s", err)
				break
			}
			verificationCandidate++
		}
		root, err = config.StateStore.GetRootState()
		if err != nil {
			klog.Errorf("Failed to load root state")
			config.StateStore.Lock().Unlock()
			return
		}
	}
	klog.Infof("Started at epoch %d, verified until epoch %d, latest unverified epoch %d",
		root.StartEpoch,
		root.VerifiedEpoch,
		root.LatestEpoch,
	)
	config.StateStore.Lock().Unlock()
}

func handleCertificateJobs(
	ctx context.Context,
	config *auditorConfig,
	jobs <-chan NewCertificateReceived,
) error {
	for ctx.Err() == nil {
		select {
		case certRequest := <-jobs:
			handleCertificate(config, certRequest)
		case <-ctx.Done():
			klog.Infoln("Certificate auditor shutting down")
			return ctx.Err()
		}
	}
	klog.Infoln("Certificate auditor shutting down")
	return ctx.Err()
}

func periodicTask(
	ctx context.Context,
	ticker *time.Ticker,
	config *auditorConfig,
	liveCheck bool,
) error {
	for {
		select {
		case <-ctx.Done():
			klog.Infoln("PeriodicTask: Shutting down")
			return fmt.Errorf("periodic task is interrupted")
		case <-ticker.C:
			ticker.Reset(1 * time.Hour)
			config.StateStore.Lock().Lock()
			klog.Infof("PeriodicTask: Crawl kt api for latest unverified epochs")
			latestEpoch, err := auditor.PeriodicStateUpdate(
				config.StateStore,
				config.ProtonAPI,
				config.KtBaseDomain,
				config.KTVersion,
			)
			if err != nil {
				klog.Errorf("PeriodicTask: Error in periodic state update: %s", err)
				config.StateStore.Lock().Unlock()
				continue
			}
			if latestEpoch == 0 {
				config.StateStore.Lock().Unlock()
				klog.Infof("PeriodicTask: Starting epoch to audit from is not determined yet")
				continue
			}
			klog.Infof("PeriodicTask: Crawl successful, latest observed epoch is %d", latestEpoch)
			verifiedState, err := config.StateStore.LatestVerifiedState()
			if err != nil {
				klog.Errorf("PeriodicTask: Loading verified state: %s", err)
			}
			latestState, err := config.StateStore.LatestState()
			if err != nil {
				klog.Errorf("PeriodicTask: Loading verified state: %s", err)
			}
			config.StateStore.Lock().Unlock()
			check := verifiedState != nil || latestState != nil

			if liveCheck || (check && verifiedState.EpochID == latestState.EpochID) {
				klog.Infof("PeriodicTask: Performing check that latest epoch is recent")
				config.StateStore.Lock().RLock()
				err := auditor.PeriodicTimeCheck(config.StateStore, time.Now)
				config.StateStore.Lock().RUnlock()
				if err != nil {
					klog.Errorf("PeriodicTask: No new epoch registered for 72h: %s", err)
					if errNotify := config.Notifiers.Notify(verifiedState, err); errNotify != nil {
						klog.Errorf("PeriodicTask: Failed to notify: %s", errNotify)
					}
				}
			}
		}
	}
}

// Config stores the configuration to run a key transparency auditor.
type Config struct {
	// StateDirectoryPath is the path to directory that is
	// used to store the auditor state.
	StateDirectoryPath string
	// Port defines the port on which the http observer should listen on.
	Port int
	// KtBaseDomain defines the key transparency base domain.
	KtBaseDomain string
	// KTVersion defines the key transparency version.
	KTVersion int
	// RunLive is a flag that defines if the server should run in live mode.
	// If true, the server always checks the most recent observed epoch is not too old.
	RunLive bool
	// RunCrtSh is flag that indicates that the server should run with the crt.sh observer
	// instead of the http observer.
	RunCrtSh bool
	// VerifyTree is a flag that indicates if the key transparency trees should be verified.
	VerifyTree bool
	// CrtShStartEpoch defines the start epoch if RunCrtSh is true.
	// The crt.sh observer checks starts with max(CrtShStartEpoch, lastState.EpochID) where
	// last stored state is the most recent auditor epoch state.
	CrtShStartEpoch int
	// CrtShQueryInterval defines the interval in which the crt.sh observer
	// should poll the API if RunCrtSh is true.
	CrtShQueryInterval time.Duration
	// The notifiers the server should notify if an error occurs.
	Notifiers auditor.Notifiers
}

// Run runs the key transparency monitoring server.
func Run(ctx context.Context, config *Config) error {
	protonAPIClient := ktproton.NewClientWithContext(ctx, protonKtAPIURL, &http.Client{})
	return run(ctx, config, protonAPIClient)
}

func run(ctx context.Context, config *Config, protonAPI auditor.ProtonKTAPI) error {
	taskQueue := make(chan NewCertificateReceived, maxCertsInQueue)

	if len(config.Notifiers) < 1 {
		klog.Infof("No notifier configured: log only")
	}

	certConfig := &auditorConfig{
		ProtonAPI:    protonAPI,
		StateStore:   auditor.NewDirectoryStateStore(config.StateDirectoryPath),
		KtBaseDomain: config.KtBaseDomain,
		KTVersion:    config.KTVersion,
		Notifiers:    config.Notifiers,
	}

	klog.Infoln("Starting ct certificate handler")
	errGroup, groupCtx := errgroup.WithContext(ctx)

	handleCertificateContext, handleCertificateCancel := context.WithCancel(groupCtx)
	defer handleCertificateCancel()
	errGroup.Go(func() error {
		return handleCertificateJobs(handleCertificateContext, certConfig, taskQueue)
	})

	periodicTaskContext, periodicTaskContextCancel := context.WithCancel(groupCtx)
	defer periodicTaskContextCancel()

	klog.Infoln("Starting periodic state checker")
	// Run now and change to a higher interval later.
	ticker := time.NewTicker(1 * time.Second)
	errGroup.Go(func() error {
		return periodicTask(periodicTaskContext, ticker, certConfig, config.RunLive)
	})

	observerContext, observerCancel := context.WithCancel(groupCtx)
	defer observerCancel()

	var observer observer
	if config.RunCrtSh {
		klog.Infoln("Starting crt.sh certificate observer")
		observer = createCrtShObserver(
			observerContext,
			taskQueue,
			config.CrtShStartEpoch-1,
			config.KTVersion,
			config.KtBaseDomain,
			config.CrtShQueryInterval,
			certConfig.StateStore,
		)
	} else {
		klog.Infof("Starting http certificate observer on port %d", config.Port)
		observer = createHTTPObserver(observerContext, config.Port, taskQueue)
	}
	errGroup.Go(func() error {
		return observer.Start()
	})

	if config.VerifyTree {
		treeVerifyContext, treeVerifyContextCancel := context.WithCancel(groupCtx)
		defer treeVerifyContextCancel()
		treePath := filepath.Join(config.StateDirectoryPath, TreeStoreDirectoryName)
		treeConfig := &ktTreeVerifierConfig{
			StateStore: certConfig.StateStore,
			TreeLoader: tree.NewTreeLoader(protonTreeKtAPIURL, treePath, &http.Client{}),
			Notifier:   certConfig.Notifiers,
			Context:    treeVerifyContext,
		}
		klog.Infoln("Starting key transparency tree verifier")
		errGroup.Go(func() error {
			return startTreeVerification(treeConfig)
		})
	}

	errGroup.Go(func() error {
		var shutdownObserver bool
		var err error
		select {
		case <-groupCtx.Done():
			shutdownObserver = true
		case <-ctx.Done():
			err = observer.Shutdown()
			<-groupCtx.Done()
		}
		ticker.Stop()
		if shutdownObserver {
			err = observer.Shutdown()
		}
		return err
	})

	certConfig.StateStore.Lock().RLock()
	rootState, err := certConfig.StateStore.GetRootState()
	certConfig.StateStore.Lock().RUnlock()
	if err != nil {
		klog.Errorf("Error loading root state: %s", err)
	} else {
		klog.Infof("Verification started at epoch %d, verified until epoch %d, latest observed epoch %d",
			rootState.StartEpoch,
			rootState.VerifiedEpoch,
			rootState.LatestEpoch,
		)
	}
	if err := errGroup.Wait(); err != nil {
		klog.Infof("Graceful shutdown: %v\n", err)
	}
	klog.Flush()
	return nil
}
