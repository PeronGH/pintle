package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func TestICMPEchoPacket(t *testing.T) {
	req := buildICMPEchoRequest(0x1234, 7)
	if len(req) != icmpHeaderSize+icmpPayloadSize {
		t.Fatalf("len = %d, want %d", len(req), icmpHeaderSize+icmpPayloadSize)
	}
	if icmpChecksum(req) != 0 {
		t.Fatalf("checksum verification failed: got %#x", icmpChecksum(req))
	}

	reply := append([]byte(nil), req...)
	reply[0] = icmpEchoReplyType
	binary.BigEndian.PutUint16(reply[2:4], 0)
	binary.BigEndian.PutUint16(reply[2:4], icmpChecksum(reply))

	seq, ok := parseICMPEchoReply(reply, 0x1234)
	if !ok || seq != 7 {
		t.Fatalf("parseICMPEchoReply = (%d, %v), want (7, true)", seq, ok)
	}
	if _, ok := parseICMPEchoReply(reply, 0x9999); ok {
		t.Fatal("expected mismatched ID to be rejected")
	}
	if _, ok := parseICMPEchoReply(req, 0x1234); ok {
		t.Fatal("expected Echo Request to be rejected as reply")
	}
}

func TestRunPingLoop(t *testing.T) {
	t.Run("receives replies", func(t *testing.T) {
		client, server := net.Pipe()
		defer server.Close()
		go func() {
			buf := make([]byte, 256)
			for {
				n, err := server.Read(buf)
				if err != nil {
					return
				}
				reply := append([]byte(nil), buf[:n]...)
				reply[0] = icmpEchoReplyType
				binary.BigEndian.PutUint16(reply[2:4], 0)
				binary.BigEndian.PutUint16(reply[2:4], icmpChecksum(reply))
				if _, err := server.Write(reply); err != nil {
					return
				}
			}
		}()

		var out bytes.Buffer
		err := runPingLoop(context.Background(), client, pingOptions{
			Target:   tunnelTarget{Line: "ga"},
			Host:     "8.8.8.8",
			Count:    3,
			Interval: 10 * time.Millisecond,
			Timeout:  time.Second,
			Out:      &out,
		})
		if err != nil {
			t.Fatalf("runPingLoop: %v", err)
		}
		got := out.String()
		for _, want := range []string{"PING 8.8.8.8 via ga", "icmp_seq=1", "icmp_seq=3", "3 packets transmitted, 3 received, 0.0% packet loss", "rtt min/avg/max"} {
			if !strings.Contains(got, want) {
				t.Errorf("output missing %q:\n%s", want, got)
			}
		}
	})

	t.Run("100 percent loss returns error", func(t *testing.T) {
		client, server := net.Pipe()
		defer server.Close()
		go func() {
			buf := make([]byte, 256)
			for {
				if _, err := server.Read(buf); err != nil {
					return
				}
			}
		}()

		var out bytes.Buffer
		err := runPingLoop(context.Background(), client, pingOptions{
			Target:   tunnelTarget{Line: "pa"},
			Host:     "192.0.2.1",
			Count:    1,
			Interval: 10 * time.Millisecond,
			Timeout:  30 * time.Millisecond,
			Out:      &out,
		})
		if err == nil {
			t.Fatal("expected error on 100% packet loss")
		}
		if !strings.Contains(out.String(), "1 packets transmitted, 0 received, 100.0% packet loss") {
			t.Fatalf("unexpected output:\n%s", out.String())
		}
	})
}
