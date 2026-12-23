package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	chclient "github.com/jpillora/chisel/client"
)

const (
	defaultRefreshInterval = 60 * time.Second
	defaultMaxRetries      = 8
	stableConnDuration     = 5 * time.Second
	minReconnectBackoff    = time.Second
	maxReconnectBackoff    = 30 * time.Second
)

// configStore keeps the latest control-plane user attributes and POP lists in
// memory so periodic refreshes update future reconnects without touching disk.
type configStore struct {
	cc *controlClient

	mu       sync.RWMutex
	userAttr json.RawMessage
	iaGA     []POP
	pa       []POP
}

func newConfigStore(cc *controlClient) *configStore {
	return &configStore{cc: cc}
}

func (s *configStore) fetchInitial(ctx context.Context, needIAGA, needPA bool) (iaErr, paErr, attrErr error) {
	var (
		userAttr json.RawMessage
		ia, pa   []POP
		wg       sync.WaitGroup
	)
	wg.Go(func() { userAttr, attrErr = s.cc.fetchUserAttr(ctx) })
	if needIAGA {
		wg.Go(func() { ia, iaErr = s.cc.fetchIAAndGAPOPs(ctx) })
	}
	if needPA {
		wg.Go(func() { pa, paErr = s.cc.fetchPAPOPs(ctx) })
	}
	wg.Wait()

	if attrErr != nil {
		return iaErr, paErr, attrErr
	}

	s.mu.Lock()
	s.userAttr = slices.Clone(userAttr)
	if iaErr == nil {
		s.iaGA = slices.Clone(ia)
	}
	if paErr == nil {
		s.pa = slices.Clone(pa)
	}
	s.mu.Unlock()
	return iaErr, paErr, nil
}

func (s *configStore) refresh(ctx context.Context, needIAGA, needPA bool) {
	var (
		userAttr              json.RawMessage
		ia, pa                []POP
		attrErr, iaErr, paErr error
		wg                    sync.WaitGroup
	)
	wg.Go(func() { userAttr, attrErr = s.cc.fetchUserAttr(ctx) })
	if needIAGA {
		wg.Go(func() { ia, iaErr = s.cc.fetchIAAndGAPOPs(ctx) })
	}
	if needPA {
		wg.Go(func() { pa, paErr = s.cc.fetchPAPOPs(ctx) })
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}

	if attrErr != nil {
		log.Printf("config refresh warning (attributes): %v", attrErr)
	}
	if needIAGA && iaErr != nil {
		log.Printf("config refresh warning (ia/ga): %v", iaErr)
	} else if needIAGA && len(ia) == 0 {
		log.Printf("config refresh warning (ia/ga): control plane returned 0 POPs; keeping previous list")
	}
	if needPA && paErr != nil {
		log.Printf("config refresh warning (pa): %v", paErr)
	} else if needPA && len(pa) == 0 {
		log.Printf("config refresh warning (pa): control plane returned 0 POPs; keeping previous list")
	}

	s.mu.Lock()
	if attrErr == nil {
		s.userAttr = slices.Clone(userAttr)
	}
	if needIAGA && iaErr == nil && len(ia) > 0 {
		s.iaGA = slices.Clone(ia)
	}
	if needPA && paErr == nil && len(pa) > 0 {
		s.pa = slices.Clone(pa)
	}
	s.mu.Unlock()
}

func (s *configStore) runRefreshLoop(ctx context.Context, interval time.Duration, needIAGA, needPA bool) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.refresh(ctx, needIAGA, needPA)
		}
	}
}

func (s *configStore) snapshot(line string) (json.RawMessage, []POP) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	switch line {
	case "ia", "ga":
		return s.userAttr, s.iaGA
	case "pa":
		return s.userAttr, s.pa
	default:
		return s.userAttr, nil
	}
}

// managedTunnel manages a single (line, server) Chisel client lifecycle:
// racing TLS handshakes across the latest in-memory POP list on each attempt,
// exposing a dynamic DialContext to all listeners in its group, and giving up
// after maxRetries consecutive failures.
type managedTunnel struct {
	key            tunnelKey
	token          string
	upstreamProxy  string
	verbose        bool
	store          *configStore
	maxRetries     int
	minBackoff     time.Duration
	maxBackoff     time.Duration
	stableDuration time.Duration

	mu      sync.Mutex
	active  *chclient.Client
	ready   chan struct{}
	dead    bool
	deadErr error
}

func newManagedTunnel(key tunnelKey, token string, store *configStore, opts listenOptions) *managedTunnel {
	minBackoff := cmp.Or(opts.minBackoff, minReconnectBackoff)
	maxBackoff := cmp.Or(opts.maxBackoff, maxReconnectBackoff)
	if maxBackoff < minBackoff {
		maxBackoff = minBackoff
	}
	stableDur := opts.stableDuration
	if stableDur <= 0 {
		stableDur = stableConnDuration
	}
	return &managedTunnel{
		key:            key,
		token:          token,
		upstreamProxy:  opts.UpstreamProxy,
		verbose:        opts.Verbose,
		store:          store,
		maxRetries:     opts.MaxRetries,
		minBackoff:     minBackoff,
		maxBackoff:     maxBackoff,
		stableDuration: stableDur,
		ready:          make(chan struct{}),
	}
}

func (mt *managedTunnel) label() string {
	if mt.key.server != "" {
		return mt.key.line + "@" + mt.key.server
	}
	return mt.key.line
}

func (mt *managedTunnel) setActive(c *chclient.Client) {
	mt.mu.Lock()
	if !mt.dead {
		mt.active = c
		select {
		case <-mt.ready:
		default:
			close(mt.ready)
		}
	}
	mt.mu.Unlock()
}

func (mt *managedTunnel) clearActive(c *chclient.Client) {
	mt.mu.Lock()
	if mt.active == c {
		mt.active = nil
		if !mt.dead {
			mt.ready = make(chan struct{})
		}
	}
	mt.mu.Unlock()
}

func (mt *managedTunnel) setDead(err error) {
	mt.mu.Lock()
	mt.active = nil
	mt.dead = true
	mt.deadErr = err
	select {
	case <-mt.ready:
	default:
		close(mt.ready)
	}
	mt.mu.Unlock()
}

func (mt *managedTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	for {
		mt.mu.Lock()
		client := mt.active
		dead := mt.dead
		deadErr := mt.deadErr
		ready := mt.ready
		mt.mu.Unlock()

		if client != nil {
			return client.DialContext(ctx, network, address)
		}
		if dead {
			if deadErr != nil {
				return nil, deadErr
			}
			return nil, fmt.Errorf("[%s] tunnel closed", mt.label())
		}
		select {
		case <-ready:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (mt *managedTunnel) run(ctx context.Context) error {
	var (
		failures int
		backoff  = mt.minBackoff
	)
	for {
		stable, err := mt.connectOnce(ctx)
		if ctx.Err() != nil {
			mt.setDead(ctx.Err())
			return nil
		}
		if stable {
			failures = 0
			backoff = mt.minBackoff
			log.Printf("[%s] disconnected (%v); reconnecting in %s", mt.label(), err, backoff)
		} else {
			failures++
			if failures > mt.maxRetries {
				finalErr := fmt.Errorf("[%s] gave up after %d retries (last error: %w)", mt.label(), mt.maxRetries, err)
				mt.setDead(finalErr)
				return finalErr
			}
			log.Printf("[%s] connection failed (%v); retrying in %s (retry %d/%d)", mt.label(), err, backoff, failures, mt.maxRetries)
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			mt.setDead(ctx.Err())
			return nil
		case <-timer.C:
		}
		backoff = min(backoff*2, mt.maxBackoff)
	}
}

func (mt *managedTunnel) connectOnce(ctx context.Context) (stable bool, err error) {
	userAttr, pops := mt.store.snapshot(mt.key.line)

	var (
		pop        POP
		dialTLSCtx func(context.Context, string, string) (net.Conn, error)
	)
	if mt.key.server != "" || mt.upstreamProxy != "" {
		pop, err = selectPOP(pops, mt.key.line, mt.key.server)
		if err != nil {
			return false, err
		}
	} else {
		if len(pops) == 0 {
			return false, fmt.Errorf("no %s POP servers available", mt.key.line)
		}
		var firstConn net.Conn
		pop, firstConn, err = racePOPs(ctx, pops)
		if err != nil {
			return false, err
		}
		var closeUnused func()
		dialTLSCtx, closeUnused = reuseFirstConn(firstConn, func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("pre-dialed TLS connection already consumed")
		})
		defer closeUnused()
	}

	server := strings.TrimSpace(pop.Server)
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	client, err := chclient.NewClient(&chclient.Config{
		Server:         server,
		KeepAlive:      10 * time.Second,
		MaxRetryCount:  0,
		Proxy:          mt.upstreamProxy,
		DialTLSContext: dialTLSCtx,
		TLS: chclient.TLSConfig{
			SkipVerify: true,
			ServerName: pop.SNI,
		},
		Yunshu: &chclient.YunshuConfig{
			Token:    mt.token,
			Line:     mt.key.line,
			UserAttr: userAttr,
		},
	})
	if err != nil {
		return false, err
	}
	client.Debug = mt.verbose

	log.Printf("[%s] connecting to %s", mt.label(), server)
	if err := client.Start(ctx); err != nil {
		return false, err
	}

	waitCh := make(chan error, 1)
	go func() { waitCh <- client.Wait() }()

	readyCtx, cancelReady := context.WithCancel(ctx)
	readyCh := make(chan bool, 1)
	go func() { readyCh <- client.Ready(readyCtx) }()

	select {
	case err = <-waitCh:
		cancelReady()
		<-readyCh
		return false, cmp.Or(err, errors.New("tunnel exited before ready"))
	case ok := <-readyCh:
		cancelReady()
		if !ok {
			_ = client.Close()
			err = <-waitCh
			return false, cmp.Or(ctx.Err(), err, errors.New("tunnel readiness timed out"))
		}
	}

	connectedAt := time.Now()
	log.Printf("[%s] connected to %s", mt.label(), server)
	mt.setActive(client)
	err = <-waitCh
	mt.clearActive(client)
	return time.Since(connectedAt) > mt.stableDuration, err
}

func runListen(ctx context.Context, opts listenOptions) error {
	if len(opts.Specs) == 0 {
		return errors.New("at least one listen spec is required")
	}
	if opts.RefreshInterval <= 0 {
		return errors.New("--refresh-interval must be positive")
	}
	if opts.MaxRetries < 0 {
		return errors.New("--max-retries must be non-negative")
	}

	auth, err := loadAuth(opts.AuthPath)
	if err != nil {
		return err
	}
	cc, err := auth.controlClient()
	if err != nil {
		return err
	}

	type boundListener struct {
		ln   net.Listener
		spec listenSpec
	}
	type tunnelGroup struct {
		key       tunnelKey
		listeners []boundListener
	}

	var (
		groups   []*tunnelGroup
		byKey    = make(map[tunnelKey]*tunnelGroup)
		needIAGA bool
		needPA   bool
	)
	closeGroupListeners := func(grp *tunnelGroup) {
		for _, b := range grp.listeners {
			_ = b.ln.Close()
		}
	}
	closeAll := func() {
		for _, grp := range groups {
			closeGroupListeners(grp)
		}
	}
	for _, s := range opts.Specs {
		ln, err := net.Listen("tcp", s.Listen)
		if err != nil {
			closeAll()
			return fmt.Errorf("listen %s (%s): %w", s.Listen, s.Line, err)
		}
		key := tunnelKey{line: s.Line, server: s.Server}
		grp, ok := byKey[key]
		if !ok {
			grp = &tunnelGroup{key: key}
			byKey[key] = grp
			groups = append(groups, grp)
			if s.Line == "pa" {
				needPA = true
			} else {
				needIAGA = true
			}
		}
		grp.listeners = append(grp.listeners, boundListener{ln: ln, spec: s})
	}

	store := newConfigStore(cc)
	iaErr, paErr, attrErr := store.fetchInitial(ctx, needIAGA, needPA)
	if attrErr != nil {
		closeAll()
		return attrErr
	}

	var (
		active     []*tunnelGroup
		startupErr []error
	)
	for _, grp := range groups {
		var fetchErr error
		if grp.key.line == "pa" {
			fetchErr = paErr
		} else {
			fetchErr = iaErr
		}
		_, pops := store.snapshot(grp.key.line)
		if grp.key.server == "" && (fetchErr != nil || len(pops) == 0) {
			reason := fetchErr
			if reason == nil {
				reason = fmt.Errorf("no %s POP servers returned by control plane", grp.key.line)
			}
			log.Printf("[%s] unavailable: %v; closing %d listener(s)", grp.key.line, reason, len(grp.listeners))
			closeGroupListeners(grp)
			startupErr = append(startupErr, fmt.Errorf("[%s] %w", grp.key.line, reason))
			continue
		}
		if grp.key.server != "" && fetchErr != nil {
			log.Printf("[%s@%s] warning: initial POP fetch failed (%v); using explicit server override", grp.key.line, grp.key.server, fetchErr)
		}
		active = append(active, grp)
	}
	if len(active) == 0 {
		return errors.Join(startupErr...)
	}

	var refreshIAGA, refreshPA bool
	for _, grp := range active {
		if grp.key.line == "pa" {
			refreshPA = true
		} else {
			refreshIAGA = true
		}
	}

	refreshCtx, stopRefresh := context.WithCancel(ctx)
	defer stopRefresh()
	refreshDone := make(chan struct{})
	go func() {
		defer close(refreshDone)
		store.runRefreshLoop(refreshCtx, opts.RefreshInterval, refreshIAGA, refreshPA)
	}()

	logger := log.New(io.Discard, "", 0)
	if opts.Verbose {
		logger = log.Default()
	}

	var (
		wg        sync.WaitGroup
		errMu     sync.Mutex
		groupErrs = append([]error(nil), startupErr...)
	)
	for _, grp := range active {
		mt := newManagedTunnel(grp.key, auth.Token, store, opts)
		groupCtx, cancelGroup := context.WithCancel(ctx)

		wg.Go(func() {
			defer cancelGroup()

			var (
				lnWG    sync.WaitGroup
				lnErrMu sync.Mutex
				lnErrs  []error
			)
			for _, b := range grp.listeners {
				if b.spec.Remote == "" {
					log.Printf("[%s] listening on %s (SOCKS5+HTTP)", mt.label(), b.ln.Addr())
				} else {
					log.Printf("[%s] listening on %s -> %s", mt.label(), b.ln.Addr(), b.spec.Remote)
				}
				lnWG.Go(func() {
					var err error
					if b.spec.Remote == "" {
						err = serveMixedProxy(groupCtx, b.ln, mt.DialContext, logger)
					} else {
						err = serveTCPForward(groupCtx, b.ln, mt.DialContext, b.spec.Remote, logger)
					}
					if err != nil {
						log.Printf("[%s] listener %s error: %v", mt.label(), b.ln.Addr(), err)
						lnErrMu.Lock()
						lnErrs = append(lnErrs, err)
						lnErrMu.Unlock()
						cancelGroup()
					}
				})
			}

			tunnelErr := mt.run(groupCtx)
			if tunnelErr != nil {
				log.Printf("%v; closing %d listener(s)", tunnelErr, len(grp.listeners))
				cancelGroup()
			}
			lnWG.Wait()

			if combined := errors.Join(append([]error{tunnelErr}, lnErrs...)...); combined != nil && ctx.Err() == nil {
				errMu.Lock()
				groupErrs = append(groupErrs, combined)
				errMu.Unlock()
			}
		})
	}

	wg.Wait()
	stopRefresh()
	<-refreshDone
	if ctx.Err() != nil {
		return nil
	}
	return errors.Join(groupErrs...)
}
