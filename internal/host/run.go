//go:build cgo

package host

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"go.lumeweb.com/haven/internal/logging"
	"go.lumeweb.com/hearth/core"
	"go.uber.org/zap"
)

// Run serves only a loopback listener: public clients must enter through a
// separately configured trusted-HTTPS front end. Shutdown stops admission,
// cancels hijacked subscriptions, drains accepted intents and closes both
// authorities. A failed publisher makes all routes unavailable, not silently
// optimistic about event delivery.
func (a *Application) Run(ctx context.Context, listener net.Listener) error {
	if a == nil || listener == nil || a.routes == nil {
		return core.ErrInvalid
	}
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !address.IP.IsLoopback() {
		return errors.Join(core.ErrInvalid, a.Close())
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(err, a.Close())
	}
	logger := logging.OrNop(a.logger)
	logger.Info("serving", zap.String("address", listener.Addr().String()))
	server := &http.Server{Handler: a.Handler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	workerCtx, stopWorker := context.WithCancel(context.Background())
	workerDone := make(chan error, 1)
	publisherFailed := make(chan struct{})
	go func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		gcTicker := time.NewTicker(15 * time.Minute)
		defer gcTicker.Stop()
		for {
			select {
			case <-workerCtx.Done():
				workerDone <- nil
				return
			case <-gcTicker.C:
				if a.blobs != nil {
					if _, err := a.blobs.CollectSystem(workerCtx); err != nil && workerCtx.Err() == nil {
						logger.Warn("blob collection failed", zap.Error(err))
					}
				}
			case <-ticker.C:
				if err := a.drain(workerCtx); err != nil {
					if workerCtx.Err() == nil {
						logger.Error("publisher failed", zap.Error(err))
						a.unhealthy.Store(true)
						close(publisherFailed)
						workerDone <- err
					} else {
						workerDone <- nil
					}
					return
				}
			}
		}
	}()
	stopWatch := make(chan struct{})
	shutdownDone := make(chan error, 1)
	go func() {
		select {
		case <-ctx.Done():
		case <-stopWatch:
		case <-publisherFailed:
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownDone <- server.Shutdown(shutdownCtx)
	}()
	serveErr := server.Serve(listener)
	close(stopWatch)
	shutdownErr := <-shutdownDone
	if shutdownErr != nil {
		_ = server.Close()
	} // cancel request contexts before retained-resource drain
	stopWorker()
	workerErr := <-workerDone
	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Closing WebSocket sessions precedes adapter closure. net/http Shutdown
	// itself does not wait for hijacked connections.
	websocketErr := a.websocket.Close(closeCtx)
	var publicationErr error
	if workerErr == nil && websocketErr == nil {
		publicationErr = a.drain(closeCtx)
	}
	closeErr := a.Close()
	if errors.Is(serveErr, http.ErrServerClosed) {
		serveErr = nil
	}
	err := errors.Join(serveErr, shutdownErr, workerErr, websocketErr, publicationErr, closeErr)
	if err != nil {
		logger.Error("server stopped with errors", zap.Error(err))
	} else {
		logger.Info("server stopped")
	}
	return err
}
