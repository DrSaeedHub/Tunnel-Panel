package monitor

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)
func TestARefusalIsRecognisedStructurallyNotByText(t *testing.T) {
	if isConnRefused(errors.New("connection refused by an intermediate host")) {
		t.Fatal("the message text alone is not an answer")
	}
	if isConnRefused(context.DeadlineExceeded) {
		t.Fatal("a timeout is not a refusal")
	}
}

func TestAnsweredReportsARefusedConnection(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()

	checker := TCPPeerChecker{Port: port}
	if !checker.Answered(context.Background(), "", "127.0.0.1", time.Second) {
		t.Fatal("a refusal is an answer from the far end's stack, but Answered reported none")
	}
}

func TestAnsweredReportsAnOpenConnection(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port

	checker := TCPPeerChecker{Port: port}
	if !checker.Answered(context.Background(), "", "127.0.0.1", time.Second) {
		t.Fatal("the far end accepted the connection, but Answered reported no answer")
	}
}

func TestAnsweredRejectsErrorsThatAreNotRefusals(t *testing.T) {
	checker := TCPPeerChecker{Port: 1}
	if checker.Answered(context.Background(), "203.0.113.1", "127.0.0.1", 200*time.Millisecond) {
		t.Fatal("a dial that could not even bind its source address is not a refusal")
	}
}
