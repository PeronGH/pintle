package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	icmpEchoRequestType = 8
	icmpEchoReplyType   = 0
	icmpHeaderSize      = 8
	icmpPayloadSize     = 56
)

type pingOptions struct {
	AuthPath      string
	Line          string
	Groups        []string
	Server        string
	Host          string
	Count         int
	Interval      time.Duration
	Timeout       time.Duration
	UpstreamProxy string
	Verbose       bool
	Out           io.Writer
}

func runPing(ctx context.Context, opts pingOptions) error {
	if opts.Count < 0 {
		return errors.New("count must be non-negative")
	}
	if opts.Interval <= 0 {
		return errors.New("interval must be positive")
	}
	if opts.Timeout <= 0 {
		return errors.New("timeout must be positive")
	}

	auth, err := loadAuth(opts.AuthPath)
	if err != nil {
		return err
	}
	cc, err := auth.controlClient()
	if err != nil {
		return err
	}

	userAttr, extraInfo, pops, fetchPOPs, err := fetchTunnelConfig(ctx, cc, opts.Line, opts.Groups)
	if err != nil {
		return err
	}
	client, err := newTunnelClient(auth.Token, userAttr, extraInfo, opts.Line, opts.Groups, opts.Server, opts.UpstreamProxy, opts.Verbose, pops, fetchPOPs)
	if err != nil {
		return err
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := client.Start(runCtx); err != nil {
		return err
	}
	defer func() {
		_ = client.Close()
		_ = client.Wait()
	}()

	if !client.Ready(runCtx) {
		return errors.New("tunnel not connected")
	}
	conn, err := client.DialContext(runCtx, "icmp4", opts.Host)
	if err != nil {
		return err
	}
	return runPingLoop(ctx, conn, opts)
}

func runPingLoop(ctx context.Context, conn net.Conn, opts pingOptions) error {
	defer conn.Close()

	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	id := binary.BigEndian.Uint16(idBytes[:])

	fmt.Fprintf(opts.Out, "PING %s via %s: %d data bytes\n", opts.Host, formatLineLabel(opts.Line, opts.Groups), icmpPayloadSize)

	var (
		mu      sync.Mutex
		pending = make(map[uint16]time.Time)
		sent    int
		recv    int
		minRTT  time.Duration
		maxRTT  time.Duration
		sumRTT  time.Duration
		allDone = make(chan struct{})
		doneSet bool
	)

	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		buf := make([]byte, 1500)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			seq, ok := parseICMPEchoReply(buf[:n], id)
			if !ok {
				continue
			}
			now := time.Now()
			mu.Lock()
			sentAt, match := pending[seq]
			if match {
				delete(pending, seq)
				rtt := now.Sub(sentAt)
				recv++
				if recv == 1 || rtt < minRTT {
					minRTT = rtt
				}
				if rtt > maxRTT {
					maxRTT = rtt
				}
				sumRTT += rtt
				if opts.Count > 0 && recv >= opts.Count && !doneSet {
					doneSet = true
					close(allDone)
				}
			}
			mu.Unlock()
			if match {
				fmt.Fprintf(opts.Out, "%d bytes from %s: icmp_seq=%d time=%s\n",
					n, opts.Host, seq, now.Sub(sentAt).Round(10*time.Microsecond))
			}
		}
	}()

	ticker := time.NewTicker(opts.Interval)
	defer ticker.Stop()

	for seq := uint16(1); ; seq++ {
		pkt := buildICMPEchoRequest(id, seq)
		mu.Lock()
		pending[seq] = time.Now()
		sent++
		mu.Unlock()
		if _, err := conn.Write(pkt); err != nil {
			if ctx.Err() != nil {
				break
			}
			_ = conn.Close()
			<-readerDone
			return err
		}
		if opts.Count > 0 && sent >= opts.Count {
			break
		}
		select {
		case <-ctx.Done():
			goto summary
		case <-ticker.C:
		}
	}

	if opts.Count > 0 {
		timer := time.NewTimer(opts.Timeout)
		select {
		case <-allDone:
		case <-timer.C:
		case <-ctx.Done():
		}
		timer.Stop()
	}

summary:
	_ = conn.Close()
	<-readerDone

	mu.Lock()
	defer mu.Unlock()
	loss := 0.0
	if sent > 0 {
		loss = float64(sent-recv) * 100 / float64(sent)
	}
	fmt.Fprintf(opts.Out, "\n--- %s ping statistics ---\n", opts.Host)
	fmt.Fprintf(opts.Out, "%d packets transmitted, %d received, %.1f%% packet loss\n", sent, recv, loss)
	if recv > 0 {
		avg := sumRTT / time.Duration(recv)
		fmt.Fprintf(opts.Out, "rtt min/avg/max = %s/%s/%s\n",
			minRTT.Round(10*time.Microsecond),
			avg.Round(10*time.Microsecond),
			maxRTT.Round(10*time.Microsecond))
	}
	if sent > 0 && recv == 0 && ctx.Err() == nil {
		return errors.New("100% packet loss")
	}
	return nil
}

func buildICMPEchoRequest(id, seq uint16) []byte {
	pkt := make([]byte, icmpHeaderSize+icmpPayloadSize)
	pkt[0] = icmpEchoRequestType
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	for i := icmpHeaderSize; i < len(pkt); i++ {
		pkt[i] = byte(i - icmpHeaderSize)
	}
	binary.BigEndian.PutUint16(pkt[2:4], icmpChecksum(pkt))
	return pkt
}

func parseICMPEchoReply(pkt []byte, id uint16) (seq uint16, ok bool) {
	if len(pkt) < icmpHeaderSize || pkt[0] != icmpEchoReplyType || pkt[1] != 0 {
		return 0, false
	}
	if binary.BigEndian.Uint16(pkt[4:6]) != id {
		return 0, false
	}
	return binary.BigEndian.Uint16(pkt[6:8]), true
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
