package client_test

import (
	"context"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dscsystems/go-iec61850/asn1"
	"github.com/dscsystems/go-iec61850/client"
	"github.com/dscsystems/go-iec61850/mms"
)

// recordingPeer accepts every write and records it as "attr=value"; with
// ed1 set it has no ResvTms, as an Edition 1 server. A non-zero refuse is
// its answer to a ResvTms write, on a ResvTms it does serve.
type recordingPeer struct {
	ed1    bool
	refuse mms.DataAccessError
	mu     sync.Mutex
	writes []string
}

func (h *recordingPeer) Handle(req *mms.Request) (*asn1.Element, error) {
	if req.Service == 4 {
		return asn1.Cons(asn1.ContextConstructed(4),
			asn1.Cons(asn1.ContextConstructed(1), mms.DataElement(mms.NewVisibleString("brcb")))), nil
	}
	if req.Service != 5 {
		return nil, &mms.ServiceError{Rejected: true, Class: 1, Code: 1}
	}
	item, value, err := writeRequest(req)
	if err != nil {
		return nil, err
	}
	attr := item[strings.LastIndexByte(item, '$')+1:]
	if attr == "ResvTms" && h.ed1 {
		return asn1.Cons(asn1.ContextConstructed(5), asn1.UintElem(asn1.ContextPrimitive(0), uint64(mms.AccessObjectNonExistent))), nil
	}
	if attr == "ResvTms" && h.refuse != 0 {
		return asn1.Cons(asn1.ContextConstructed(5), asn1.UintElem(asn1.ContextPrimitive(0), uint64(h.refuse))), nil
	}
	h.mu.Lock()
	h.writes = append(h.writes, attr+"="+value.String())
	h.mu.Unlock()
	return asn1.Cons(asn1.ContextConstructed(5), asn1.Prim(asn1.ContextPrimitive(1), nil)), nil
}

func (h *recordingPeer) recorded() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.writes...)
}

func dialPeer(t *testing.T, h mms.Handler) *client.Client {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		sc, err := mms.AcceptConn(raw)
		if err != nil {
			raw.Close()
			return
		}
		defer sc.Close()
		_ = sc.Serve(h)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := client.Dial(ctx, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func enableBRCB(t *testing.T, c *client.Client, resvTms int16) *client.ReportSubscription {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rcb, err := c.GetRCB(ctx, "IEDLD0/LLN0.BR.brcb")
	if err != nil {
		t.Fatal(err)
	}
	rcb.ResvTms = resvTms
	sub, err := c.EnableReporting(ctx, rcb, func(*client.Report) {})
	if err != nil {
		t.Fatalf("EnableReporting: %v", err)
	}
	if err := sub.Disable(ctx); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	return sub
}

// A buffered block is reserved with ResvTms before it is enabled, and the
// reservation is given up after it is disabled.
func TestEnableReportingReservesBRCBWithResvTms(t *testing.T) {
	for _, tc := range []struct {
		name    string
		resvTms int16
		want    []string
	}{
		{"default", 0, []string{"ResvTms=60", "RptEna=true", "RptEna=false", "ResvTms=0"}},
		{"chosen", 15, []string{"ResvTms=15", "RptEna=true", "RptEna=false", "ResvTms=0"}},
		{"not written", -1, []string{"RptEna=true", "RptEna=false"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := &recordingPeer{}
			enableBRCB(t, dialPeer(t, peer), tc.resvTms)
			if got := peer.recorded(); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("writes = %q, want %q", got, tc.want)
			}
		})
	}
}

// A server that serves ResvTms but refuses the write as mistyped, as
// iec61850-rust does, still has its block enabled, without a reservation.
func TestEnableReportingBRCBRefusingResvTmsType(t *testing.T) {
	for _, code := range []mms.DataAccessError{mms.AccessTypeInconsistent, mms.AccessTypeUnsupported} {
		t.Run(code.Error(), func(t *testing.T) {
			peer := &recordingPeer{refuse: code}
			enableBRCB(t, dialPeer(t, peer), 0)
			if got, want := peer.recorded(), []string{"RptEna=true", "RptEna=false"}; !reflect.DeepEqual(got, want) {
				t.Errorf("writes = %q, want %q", got, want)
			}
		})
	}
}

// An Edition 1 server has no ResvTms: the block is enabled without a
// reservation, and Disable has none to release.
func TestEnableReportingBRCBWithoutResvTms(t *testing.T) {
	peer := &recordingPeer{ed1: true}
	enableBRCB(t, dialPeer(t, peer), 0)
	if got, want := peer.recorded(), []string{"RptEna=true", "RptEna=false"}; !reflect.DeepEqual(got, want) {
		t.Errorf("writes = %q, want %q", got, want)
	}
}
