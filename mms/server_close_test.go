package mms

import (
	"errors"
	"net"
	"sync"
	"testing"
)

// A report producer can still be running when the association or server
// closes. Sending to a closed queue must return an error instead of panicking.
func TestServerCloseConcurrentWithReports(t *testing.T) {
	for range 50 {
		raw, peer := net.Pipe()
		sc := &ServerConn{raw: raw, unconf: make(chan outboundReport, 8)}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for range 100 {
					err := sc.queueReport([]byte{1}, false)
					if err != nil && !errors.Is(err, ErrReportQueueFull) && !errors.Is(err, net.ErrClosed) {
						t.Errorf("enqueue: %v", err)
					}
				}
			}()
		}
		wg.Add(1)
		go func() { defer wg.Done(); <-start; sc.Close() }()
		close(start)
		wg.Wait()
		if err := sc.queueReport([]byte{1}, false); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("after Close: %v", err)
		}
		peer.Close()
	}
}

// A full queue must be reported during the request, while the producer
// can still set BufOvfl on the next buffered report.
func TestHeldReportQueueFull(t *testing.T) {
	sc := &ServerConn{unconf: make(chan outboundReport, 1)}
	defer sc.stop()
	if err := sc.queueReport([]byte{1}, false); err != nil {
		t.Fatal(err)
	}
	sc.beginRequest()
	if err := sc.queueReport([]byte{2}, false); !errors.Is(err, ErrReportQueueFull) {
		t.Fatalf("held report: %v, want queue full", err)
	}
	_, after, held := sc.endRequest()
	if held != nil || len(after) != 0 {
		t.Fatal("rejected report was retained")
	}
}
