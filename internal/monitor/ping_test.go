package monitor

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"
)

// oversizedConn is a socket whose kernel refuses every write: the probe is
// larger than the outgoing interface's MTU and the Don't-Fragment bit is set.
type oversizedConn struct {
	fakeConn
}

func (c *oversizedConn) WriteTo([]byte, net.Addr) (int, error) {
	return 0, syscall.EMSGSIZE
}

type oversizedDialer struct{}

func (oversizedDialer) Listen(string) (PacketConn, error) {
	return &oversizedConn{fakeConn: *newFakeConn()}, nil
}

func TestATooLargeProbeEndsTheRunInsteadOfRepeatingIt(t *testing.T) {
	result, err := Ping(context.Background(), oversizedDialer{}, PingRequest{
		TunnelID: 1, Source: "192.0.2.1", Target: "192.0.2.2",
		Count: 4, Interval: 10 * time.Millisecond, Timeout: time.Second,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !result.TooLargeToSend {
		t.Fatal("the kernel refused the packet, but the run did not record it")
	}
	if result.Sent != 1 {
		t.Fatalf("every further packet of the same size is refused identically, so one probe must be attempted: Sent = %d", result.Sent)
	}
	tooLarge := 0
	for _, packet := range result.Packets {
		if packet.Kind == "too_large" {
			tooLarge++
		}
	}
	if tooLarge != 1 {
		t.Fatalf("the packet list must carry the single definite answer: %d too_large packets", tooLarge)
	}
}
