// Package main.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"ktauditingserver/auditor"
	"ktauditingserver/common"
	"ktauditingserver/server"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"k8s.io/klog/v2"
)

type flags struct {
	client            bool
	liveChecks        bool
	crtSh             bool
	disableVerifyTree bool
	ktVersion         int
	crtShInterval     int
	crtShStartEpoch   int
	port              int
	origin            string
	certPath          string
	ktDomain          string
	statePath         string
	emailConfigPath   string
	notifyToMail      string
}

func defaultStatePath() string {
	defaultDirectory, err := os.UserHomeDir()
	if err != nil {
		panic(err)
	}
	if envVar := os.Getenv("KTAUDITOR_STATE_PATH"); envVar != "" {
		return envVar
	}
	return filepath.Join(defaultDirectory, "ktauditor")
}

func defaultEmailConfigPath() string {
	if envVar := os.Getenv("KTAUDITOR_MAIL_CONFIG"); envVar != "" {
		return envVar
	}
	return ""
}

func defaultToMail() string {
	if envVar := os.Getenv("KTAUDITOR_MAIL_TO"); envVar != "" {
		return envVar
	}
	return ""
}

func createStatePathIfNotExists(path string) {
	_, err := os.Lstat(path)
	if err == nil {
		return
	}
	if err := os.Mkdir(path, os.ModePerm); err != nil {
		panic(err)
	}
}

func loadMailConfig(path string) *common.MailConfig {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		panic(err)
	}
	var mailConfig common.MailConfig
	err = json.Unmarshal(data, &mailConfig)
	if err != nil {
		panic(err)
	}
	return &mailConfig
}

func runClient(flags *flags) error {
	cert, err := os.ReadFile(flags.certPath)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("http://localhost:%d", flags.port)
	client := server.NewCertObserverClient(url)
	err = client.PostCertificate(&server.NewCertificateReceived{
		Origin:      flags.origin,
		Certificate: string(cert),
	})
	return err
}

func runServer(flags *flags) {
	createStatePathIfNotExists(flags.statePath)
	if !flags.disableVerifyTree {
		createStatePathIfNotExists(filepath.Join(flags.statePath, server.TreeStoreDirectoryName))
	}
	var mailConfig *common.MailConfig
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if flags.emailConfigPath != "" {
		mailConfig = loadMailConfig(flags.emailConfigPath)
	}
	var notifiers []auditor.Notifier
	if mailConfig != nil {
		klog.Infof("Mail notifier configured: from %s: to %s", mailConfig.From, flags.notifyToMail)
		notifier := &auditor.MailNotifier{MailConfig: mailConfig, To: flags.notifyToMail}
		notifiers = append(notifiers, notifier)
	}
	config := server.Config{
		StateDirectoryPath: flags.statePath,
		Port:               flags.port,
		KtBaseDomain:       flags.ktDomain,
		KTVersion:          flags.ktVersion,
		RunCrtSh:           flags.crtSh,
		CrtShStartEpoch:    flags.crtShStartEpoch,
		VerifyTree:         !flags.disableVerifyTree,
		CrtShQueryInterval: time.Duration(flags.crtShInterval) * time.Second,
		Notifiers:          notifiers,
	}
	if err := server.Run(ctx, &config); err != nil {
		fmt.Printf("Running server failed: %v", err)
		return
	}
}

func main() {
	var flags flags

	flag.BoolVar(&flags.client, "client", false, "Execute as client")
	flag.StringVar(&flags.origin, "origin", "", "Origin of the certificate if executed as client")
	flag.StringVar(&flags.certPath, "certificate_path", "", "Path of the certificate file if executed as client")

	flag.StringVar(&flags.ktDomain, "kt_base_domain", "keytransparency.ch", "The key transparency domain the server expects")
	flag.IntVar(&flags.ktVersion, "kt_version", 1, "The key transparency version the server expects")
	flag.StringVar(&flags.statePath, "state_path", defaultStatePath(), "The path where the server should store the monitoring state")
	flag.IntVar(&flags.port, "port", 12101, "The port to listen to for certificate events")
	flag.BoolVar(&flags.liveChecks, "live", false, "Enable the live time checks which compare to current time")
	flag.BoolVar(&flags.crtSh, "crtsh", false, "Enable the crt.sh observer instead of the http listener for a ct monitor")
	flag.BoolVar(&flags.disableVerifyTree, "disable_verify_tree", false, "Verify the key transparency trees")
	flag.IntVar(&flags.crtShInterval, "crtsh_interval", 1, "If crt.sh observer enabled set the query interval in seconds")
	flag.IntVar(&flags.crtShStartEpoch, "crtsh_epoch_start", 1, "If crt.sh observer enabled sets the minimum start epoch")
	flag.StringVar(&flags.emailConfigPath, "mail_config", defaultEmailConfigPath(), "The path of the email config json file")
	flag.StringVar(&flags.notifyToMail, "to", defaultToMail(), "E-mail address to be notified with the mail config")

	flag.Parse()

	if flags.client {
		err := runClient(&flags)
		if err != nil {
			fmt.Printf("Certificate post failed: %s", err)
			os.Exit(1)
			return
		}
	} else {
		runServer(&flags)
	}
}
