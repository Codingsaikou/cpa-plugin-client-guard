package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/controlplane"
	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
	"github.com/Codingsaikou/cpa-plugin-client-guard/web"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	cfg := controlplane.LoadServerConfigFromEnv()

	svc, errSvc := controlplane.NewService(cfg)
	if errSvc != nil {
		log.Printf("ERROR guard-control-plane init failed: %v", errSvc)
		os.Exit(1)
	}
	defer svc.Close()

	srv := controlplane.NewServer(svc, web.ConsoleHTML)
	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("INFO guard-control-plane v%s listening on %s (store=%s trust_proxy_auth=%v)", config.PluginVersion, cfg.ListenAddr, svc.Overview().StoreDriver, cfg.TrustProxyAuth)
		if errListen := httpServer.ListenAndServe(); errListen != nil && errListen != http.ErrServerClosed {
			errCh <- errListen
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("INFO guard-control-plane received signal %v, shutting down", sig)
	case errServe := <-errCh:
		log.Printf("ERROR guard-control-plane server error: %v", errServe)
	}

	svc.BeginShutdown()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if errShutdown := httpServer.Shutdown(shutdownCtx); errShutdown != nil {
		log.Printf("ERROR guard-control-plane shutdown error: %v", errShutdown)
	}
}
