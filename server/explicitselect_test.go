package server_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dscsystems/go-iec61850/client"
	"github.com/dscsystems/go-iec61850/mms"
	"github.com/dscsystems/go-iec61850/model"
	"github.com/dscsystems/go-iec61850/server"
)

// Operate must use a select the caller already made: a strict server refuses
// the second one (object-already-selected). Without one it selects itself.
func TestOperateUsesAnExplicitSelect(t *testing.T) {
	addr, srv := serveModel(t, sboCheckModel(model.CtlSBOEnhanced))
	var selects atomic.Int32
	srv.OnControl(selRef, func(cc *server.ControlCtx) model.AddCause {
		if cc.Select {
			selects.Add(1)
		}
		return model.AddCauseNone
	})
	c := dialSel(t, addr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	co, err := c.ControlFor(ctx, selRef)
	if err != nil {
		t.Fatal(err)
	}
	on := mms.NewBool(true)
	if err := co.SelectWithValue(ctx, on); err != nil {
		t.Fatal(err)
	}
	if err := co.Operate(ctx, on); err != nil {
		t.Fatal(err)
	}
	if n := selects.Load(); n != 1 {
		t.Errorf("select then operate selected %d times, want 1", n)
	}
	if err := co.Operate(ctx, on); err != nil {
		t.Fatal(err)
	}
	if n := selects.Load(); n != 2 {
		t.Errorf("a new operate brought the selects to %d, want 2", n)
	}
	// A cancelled select is spent: the next operate selects again.
	if err := co.SelectWithValue(ctx, on); err != nil {
		t.Fatal(err)
	}
	if err := co.Cancel(ctx); err != nil {
		t.Fatal(err)
	}
	if err := co.Operate(ctx, on); err != nil {
		t.Fatal(err)
	}
	if n := selects.Load(); n != 4 {
		t.Errorf("an operate after a cancel brought the selects to %d, want 4", n)
	}
}

func TestControlErrorWithoutCause(t *testing.T) {
	got := (&client.ControlError{Stage: "termination"}).Error()
	if want := "client: control termination failed: refused with no cause given"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
