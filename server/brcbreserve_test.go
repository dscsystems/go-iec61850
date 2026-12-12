package server_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/dscsystems/go-iec61850/client"
	"github.com/dscsystems/go-iec61850/model"
)

var loopback = []byte{127, 0, 0, 1}

// EnableReporting reserves a BRCB with ResvTms, so the block and its buffer
// are kept for the client across a dropped connection, and a clean Disable
// gives the reservation up.
func TestEnableReportingReservesBRCB(t *testing.T) {
	addr, _ := startServer(t)
	a, watcher := dialDemo(t, addr), dialDemo(t, addr)

	subscribe(t, a, brcbRef, model.TrgDataChange, model.OptFldsDefault, 0)
	if got := readRCB(t, watcher, brcb, "ResvTms").Int64(); got != client.DefaultResvTms {
		t.Errorf("ResvTms = %d, want %d", got, client.DefaultResvTms)
	}

	// The connection drops: the block is disabled but stays held.
	a.Close()
	deadline := time.Now().Add(3 * time.Second)
	for readRCB(t, watcher, brcb, "RptEna").Bool() {
		if time.Now().After(deadline) {
			t.Fatal("block still enabled after its client left")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := readRCB(t, watcher, brcb, "Owner").Bytes(); !bytes.Equal(got, loopback) {
		t.Fatalf("Owner after the drop = %x, want the departed client kept", got)
	}

	// The client comes back, sees itself as Owner, and takes the block again.
	b := dialDemo(t, addr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rcb, err := b.GetRCB(ctx, brcbRef)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rcb.Owner, loopback) || rcb.ResvTms != client.DefaultResvTms {
		t.Errorf("GetRCB Owner %x ResvTms %d, want %x and %d", rcb.Owner, rcb.ResvTms, loopback, client.DefaultResvTms)
	}
	rcb.TrgOps, rcb.OptFlds = model.TrgDataChange, model.OptFldsDefault
	sub, err := b.EnableReporting(ctx, rcb, func(*client.Report) {})
	if err != nil {
		t.Fatalf("re-enabling the kept block: %v", err)
	}
	if err := sub.Disable(ctx); err != nil {
		t.Fatal(err)
	}
	if got := readRCB(t, watcher, brcb, "ResvTms").Int64(); got != 0 {
		t.Errorf("ResvTms after Disable = %d, want 0", got)
	}
	if got := readRCB(t, watcher, brcb, "Owner").Bytes(); len(got) != 0 {
		t.Errorf("Owner after Disable = %x, want the block free", got)
	}
}
