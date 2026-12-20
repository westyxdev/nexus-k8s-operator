package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/westyxdev/nexus-k8s-operator/api/v1alpha1"
	"github.com/westyxdev/nexus-k8s-operator/internal/controller"
	"github.com/westyxdev/nexus-k8s-operator/internal/esobridge"
	"github.com/westyxdev/nexus-k8s-operator/internal/nexusclient"
)

const (
	modeOperator  = "operator"
	modeESOBridge = "eso-bridge"
	modeAll       = "all"
)

var scheme = runtime.NewScheme()

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(v1alpha1.AddToScheme(scheme))
}

type config struct {
	mode                 string
	allowedEndpointHosts string
	wifAudience          string
	enableRollout        bool
	bridgeAudience       string
	bridgeBindAddr       string
	bridgeTLSCert        string
	bridgeTLSKey         string
	bridgeCacheTTL       time.Duration
	bridgeRateLimitRPM   int
	bridgeRateLimitBurst int
	metricsBindAddr      string
	healthProbeBindAddr  string
	leaderElect          bool
	leaderElectionID     string
}

func parseFlags() config {
	var cfg config
	flag.StringVar(&cfg.mode, "mode", modeOperator, "Execution mode: operator, eso-bridge, or all")
	flag.StringVar(&cfg.allowedEndpointHosts, "allowed-endpoint-hosts", "*.westyx.dev", "Comma-separated allowlist of permitted Nexus endpoint host patterns")
	flag.StringVar(&cfg.wifAudience, "wif-audience", "westyx-nexus", "Operator-pinned Kubernetes TokenRequest audience for Nexus WIF exchange")
	flag.BoolVar(&cfg.enableRollout, "enable-rollout", false, "Allow patching same-namespace Deployments/StatefulSets on content hash change")
	flag.StringVar(&cfg.bridgeAudience, "bridge-audience", esobridge.DefaultBridgeAudience, "Dedicated Kubernetes TokenReview audience required by the ESO WIF bridge")
	flag.StringVar(&cfg.bridgeBindAddr, "bridge-bind-address", ":9443", "TLS listen address for the ESO WIF bridge server")
	flag.StringVar(&cfg.bridgeTLSCert, "bridge-tls-cert", "", "Path to TLS certificate file (mandatory for eso-bridge and all modes)")
	flag.StringVar(&cfg.bridgeTLSKey, "bridge-tls-key", "", "Path to TLS private key file (mandatory for eso-bridge and all modes)")
	flag.DurationVar(&cfg.bridgeCacheTTL, "bridge-cache-ttl", 30*time.Second, "Caller-scoped cache TTL for ESO WIF bridge responses")
	flag.IntVar(&cfg.bridgeRateLimitRPM, "bridge-rate-limit-rpm", 60, "Per-caller rate limit in requests per minute for the ESO WIF bridge")
	flag.IntVar(&cfg.bridgeRateLimitBurst, "bridge-rate-limit-burst", 10, "Per-caller burst allowance for the ESO WIF bridge")
	flag.StringVar(&cfg.metricsBindAddr, "metrics-bind-address", ":8080", "Address for the Prometheus metrics endpoint")
	flag.StringVar(&cfg.healthProbeBindAddr, "health-probe-bind-address", ":8081", "Address for health and readiness probes")
	flag.BoolVar(&cfg.leaderElect, "leader-elect", false, "Enable leader election for controller manager")
	flag.StringVar(&cfg.leaderElectionID, "leader-election-id", "nexus-k8s-operator.westyx.dev", "Leader election lock identifier")
	flag.Parse()
	return cfg
}

func main() {
	cfg := parseFlags()
	slogger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctrl.SetLogger(logr.FromSlogHandler(slogger.Handler()))

	if err := run(ctrl.SetupSignalHandler(), cfg, slogger); err != nil {
		slogger.Error("operator exited with error", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cfg config, slogger *slog.Logger) error {
	switch cfg.mode {
	case modeOperator, modeESOBridge, modeAll:
	default:
		return fmt.Errorf("invalid --mode %q: must be operator, eso-bridge, or all", cfg.mode)
	}

	patterns := strings.Split(cfg.allowedEndpointHosts, ",")
	validator := nexusclient.NewEndpointValidator(patterns)
	nxClient := nexusclient.NewClient(validator)

	restCfg, err := ctrl.GetConfig()
	if err != nil {
		return fmt.Errorf("loading kubeconfig: %w", err)
	}

	clientset, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("creating kubernetes clientset: %w", err)
	}

	// Restrict in-memory Secret/ConfigMap watch cache strictly to operator-managed objects.
	managedSelector := labels.SelectorFromSet(labels.Set{
		v1alpha1.ManagedByLabel: v1alpha1.ManagedByValue,
	})
	mgr, err := ctrl.NewManager(restCfg, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: cfg.metricsBindAddr},
		HealthProbeBindAddress: cfg.healthProbeBindAddr,
		LeaderElection:         cfg.leaderElect,
		LeaderElectionID:       cfg.leaderElectionID,
		Cache: cache.Options{
			ByObject: map[client.Object]cache.ByObject{
				&corev1.Secret{}:    {Label: managedSelector},
				&corev1.ConfigMap{}: {Label: managedSelector},
			},
		},
		Client: client.Options{
			Cache: &client.CacheOptions{
				// Never start cluster-scope list/watch informers for rollout targets (least-privilege get/patch RBAC).
				DisableFor: []client.Object{
					&appsv1.Deployment{},
					&appsv1.StatefulSet{},
				},
			},
		},
	})
	if err != nil {
		return fmt.Errorf("creating controller manager: %w", err)
	}

	tokenRequester := &nexusclient.KubeTokenRequester{Clientset: clientset}

	cleanup, err := registerRunnables(ctx, mgr, clientset, tokenRequester, nxClient, cfg)
	if err != nil {
		return err
	}
	if cleanup != nil {
		defer cleanup()
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return fmt.Errorf("registering healthz check: %w", err)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return fmt.Errorf("registering readyz check: %w", err)
	}

	slogger.Info("starting nexus-k8s-operator", "mode", cfg.mode, "wif_audience", cfg.wifAudience)
	return mgr.Start(ctx)
}

func registerRunnables(
	ctx context.Context,
	mgr ctrl.Manager,
	clientset kubernetes.Interface,
	tokenRequester nexusclient.TokenRequester,
	nxClient *nexusclient.Client,
	cfg config,
) (func(), error) {
	if err := (&controller.NexusConnectionReconciler{
		Client:         mgr.GetClient(),
		APIReader:      mgr.GetAPIReader(),
		Scheme:         mgr.GetScheme(),
		Recorder:       mgr.GetEventRecorderFor("nexus-connection-controller"),
		NexusClient:    nxClient,
		TokenRequester: tokenRequester,
		BridgeAudience: cfg.bridgeAudience,
		BridgeTokenTTL: controller.DefaultBridgeTokenTTL,
	}).SetupWithManager(mgr); err != nil {
		return nil, fmt.Errorf("registering NexusConnection controller: %w", err)
	}

	var cleanup func()
	if cfg.mode == modeOperator || cfg.mode == modeAll {
		streamMgr := controller.NewStreamManager(ctx, nxClient)
		cleanup = streamMgr.StopAll
		if err := (&controller.NexusSecretReconciler{
			Client:         mgr.GetClient(),
			APIReader:      mgr.GetAPIReader(),
			Scheme:         mgr.GetScheme(),
			Recorder:       mgr.GetEventRecorderFor("nexus-secret-controller"),
			NexusClient:    nxClient,
			TokenRequester: tokenRequester,
			WIFAudience:    cfg.wifAudience,
			AllowRollout:   cfg.enableRollout,
			StreamManager:  streamMgr,
		}).SetupWithManager(mgr); err != nil {
			streamMgr.StopAll()
			return nil, fmt.Errorf("registering NexusSecret controller: %w", err)
		}
	}

	if cfg.mode == modeESOBridge || cfg.mode == modeAll {
		if err := registerESOBridge(mgr, clientset, tokenRequester, nxClient, cfg); err != nil {
			if cleanup != nil {
				cleanup()
			}
			return nil, err
		}
	}
	return cleanup, nil
}

func registerESOBridge(
	mgr ctrl.Manager,
	clientset kubernetes.Interface,
	tokenRequester nexusclient.TokenRequester,
	nxClient *nexusclient.Client,
	cfg config,
) error {
	bridgeSrv, err := esobridge.NewServer(
		esobridge.ServerConfig{
			ListenAddr:     cfg.bridgeBindAddr,
			TLSCertPath:    cfg.bridgeTLSCert,
			TLSKeyPath:     cfg.bridgeTLSKey,
			BridgeAudience: cfg.bridgeAudience,
			WIFAudience:    cfg.wifAudience,
			CacheTTL:       cfg.bridgeCacheTTL,
			RateLimitRPM:   cfg.bridgeRateLimitRPM,
			RateLimitBurst: cfg.bridgeRateLimitBurst,
		},
		mgr.GetClient(),
		&esobridge.KubeTokenReviewer{Clientset: clientset},
		tokenRequester,
		nxClient,
	)
	if err != nil {
		return fmt.Errorf("initializing ESO WIF bridge: %w", err)
	}
	bridgeSrv.SetAPIReader(mgr.GetAPIReader())
	if err := mgr.Add(bridgeSrv); err != nil {
		return fmt.Errorf("adding ESO WIF bridge to manager: %w", err)
	}
	return nil
}
