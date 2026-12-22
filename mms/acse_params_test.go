package mms

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/dscsystems/go-iec61850/internal/osi/acse"
	"github.com/dscsystems/go-iec61850/internal/osi/cotp"
	"github.com/dscsystems/go-iec61850/internal/osi/presentation"
	"github.com/dscsystems/go-iec61850/internal/osi/session"
	"github.com/dscsystems/go-iec61850/internal/osi/tpkt"
)

type capturedHandshake struct {
	srcTSAP, dstTSAP        []byte
	hasSrcTSAP, hasDstTSAP  bool
	callingSSEL, calledSSEL []byte
	hasCallingSSEL          bool
	hasCalledSSEL           bool
	callingPSel, calledPSel []byte
	areq                    acse.Request
}

func captureClientHandshake(t *testing.T, opts Options) capturedHandshake {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	resCh := make(chan capturedHandshake, 1)
	errCh := make(chan error, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()

		var cap capturedHandshake

		// Read raw COTP CR so we can inspect exact TSAP presence and bytes.
		cr, err := tpkt.ReadPacket(conn)
		if err != nil {
			errCh <- err
			return
		}
		if len(cr) < 7 {
			errCh <- err
			return
		}
		li := int(cr[0])
		params := cr[7 : 1+li]
		for len(params) >= 2 {
			code := params[0]
			plen := int(params[1])
			val := append([]byte(nil), params[2:2+plen]...)
			switch code {
			case 0xc1:
				cap.hasSrcTSAP = true
				cap.srcTSAP = val
			case 0xc2:
				cap.hasDstTSAP = true
				cap.dstTSAP = val
			}
			params = params[2+plen:]
		}

		// Reply with minimal COTP CC answering srcRef.
		srcRef := cr[4:6]
		cc := []byte{0x09, 0xd0, srcRef[0], srcRef[1], 0x00, 0x02, 0x00, 0xc0, 0x01, 0x0a}
		if err := tpkt.WritePacket(conn, cc); err != nil {
			errCh <- err
			return
		}

		// Read session CONNECT SPDU inside COTP DT.
		dt, err := tpkt.ReadPacket(conn)
		if err != nil {
			errCh <- err
			return
		}
		tsdu := dt[1+int(dt[0]):]
		// Parse session CONNECT parameters manually to verify presence.
		spduLen := int(tsdu[1])
		off := 2
		if tsdu[1] == 0xff {
			spduLen = int(binary.BigEndian.Uint16(tsdu[2:4]))
			off = 4
		}
		sparams := tsdu[off : off+spduLen]
		var cpBytes []byte
		for len(sparams) >= 2 {
			code := sparams[0]
			plen := int(sparams[1])
			poff := 2
			if sparams[1] == 0xff {
				plen = int(binary.BigEndian.Uint16(sparams[2:4]))
				poff = 4
			}
			val := append([]byte(nil), sparams[poff:poff+plen]...)
			switch code {
			case 0x33:
				cap.hasCallingSSEL = true
				cap.callingSSEL = val
			case 0x34:
				cap.hasCalledSSEL = true
				cap.calledSSEL = val
			case 0xc1, 0xc2:
				cpBytes = val
			}
			sparams = sparams[poff+plen:]
		}

		cp, err := presentation.ParseCP(cpBytes)
		if err != nil {
			errCh <- err
			return
		}
		cap.callingPSel = cp.CallingPSel
		cap.calledPSel = cp.CalledPSel

		areq, err := acse.ParseAARQFull(cp.UserData)
		if err != nil {
			errCh <- err
			return
		}
		cap.areq = areq
		resCh <- cap
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	opts.ConnectTimeout = 2 * time.Second
	// Server closes after capturing AARQ, so Dial returns EOF.
	_, _ = Dial(ctx, ln.Addr().String(), opts)

	select {
	case err := <-errCh:
		t.Fatalf("capture failed: %v", err)
	case cap := <-resCh:
		return cap
	case <-ctx.Done():
		t.Fatal("timed out waiting for handshake")
	}
	return capturedHandshake{}
}

func TestClientDefaultACSEAndSelectors(t *testing.T) {
	cap := captureClientHandshake(t, Options{})

	if !cap.hasSrcTSAP || !bytes.Equal(cap.srcTSAP, []byte{0x00, 0x01}) {
		t.Errorf("calling T-selector = %x (present %v), want 0001", cap.srcTSAP, cap.hasSrcTSAP)
	}
	if !cap.hasDstTSAP || !bytes.Equal(cap.dstTSAP, []byte{0x00, 0x01}) {
		t.Errorf("called T-selector = %x (present %v), want 0001", cap.dstTSAP, cap.hasDstTSAP)
	}
	if !cap.hasCallingSSEL || !bytes.Equal(cap.callingSSEL, []byte{0x00, 0x01}) {
		t.Errorf("calling S-selector = %x (present %v), want 0001", cap.callingSSEL, cap.hasCallingSSEL)
	}
	if !cap.hasCalledSSEL || !bytes.Equal(cap.calledSSEL, []byte{0x00, 0x01}) {
		t.Errorf("called S-selector = %x (present %v), want 0001", cap.calledSSEL, cap.hasCalledSSEL)
	}
	if !bytes.Equal(cap.callingPSel, []byte{0x00, 0x00, 0x00, 0x01}) {
		t.Errorf("calling P-selector = %x, want 00000001", cap.callingPSel)
	}
	if !bytes.Equal(cap.calledPSel, []byte{0x00, 0x00, 0x00, 0x01}) {
		t.Errorf("called P-selector = %x, want 00000001", cap.calledPSel)
	}
	if got := cap.areq.Called.APTitle.String(); got != "1.1.1.999.1" {
		t.Errorf("called AP-title = %q, want 1.1.1.999.1", got)
	}
	if !cap.areq.Called.HasAEQual || cap.areq.Called.AEQualifier != 12 {
		t.Errorf("called AE-qualifier = %d (present %v), want 12", cap.areq.Called.AEQualifier, cap.areq.Called.HasAEQual)
	}
	if got := cap.areq.Calling.APTitle.String(); got != "1.1.1.999" {
		t.Errorf("calling AP-title = %q, want 1.1.1.999", got)
	}
	if !cap.areq.Calling.HasAEQual || cap.areq.Calling.AEQualifier != 12 {
		t.Errorf("calling AE-qualifier = %d (present %v), want 12", cap.areq.Calling.AEQualifier, cap.areq.Calling.HasAEQual)
	}
}

func TestClientCustomACSEAndSelectors(t *testing.T) {
	cap := captureClientHandshake(t, Options{
		Called: ACSEIdentity{
			APTitle:     []uint32{1, 2, 3, 4},
			AEQualifier: 7,
			HasAEQual:   true,
		},
		Calling: ACSEIdentity{
			APTitle:     []uint32{1, 2, 3, 5},
			AEQualifier: 9,
			HasAEQual:   true,
		},
		CalledPSelector:  []byte{0x00, 0x00, 0x00, 0x02},
		CallingPSelector: []byte{0x00, 0x00, 0x00, 0x03},
		CalledSSelector:  []byte{0x00, 0x04},
		CallingSSelector: []byte{0x00, 0x05},
		CalledTSelector:  []byte{0x00, 0x06},
		CallingTSelector: []byte{0x00, 0x07},
	})

	if !bytes.Equal(cap.srcTSAP, []byte{0x00, 0x07}) || !bytes.Equal(cap.dstTSAP, []byte{0x00, 0x06}) {
		t.Errorf("T-selectors calling/called = %x/%x, want 0007/0006", cap.srcTSAP, cap.dstTSAP)
	}
	if !bytes.Equal(cap.callingSSEL, []byte{0x00, 0x05}) || !bytes.Equal(cap.calledSSEL, []byte{0x00, 0x04}) {
		t.Errorf("S-selectors calling/called = %x/%x, want 0005/0004", cap.callingSSEL, cap.calledSSEL)
	}
	if !bytes.Equal(cap.callingPSel, []byte{0x00, 0x00, 0x00, 0x03}) || !bytes.Equal(cap.calledPSel, []byte{0x00, 0x00, 0x00, 0x02}) {
		t.Errorf("P-selectors calling/called = %x/%x, want 00000003/00000002", cap.callingPSel, cap.calledPSel)
	}
	if got := cap.areq.Called.APTitle.String(); got != "1.2.3.4" || cap.areq.Called.AEQualifier != 7 {
		t.Errorf("called AE = %s / %d, want 1.2.3.4 / 7", got, cap.areq.Called.AEQualifier)
	}
	if got := cap.areq.Calling.APTitle.String(); got != "1.2.3.5" || cap.areq.Calling.AEQualifier != 9 {
		t.Errorf("calling AE = %s / %d, want 1.2.3.5 / 9", got, cap.areq.Calling.AEQualifier)
	}
}

func TestClientOmitIdentity(t *testing.T) {
	custom := ACSEIdentity{APTitle: []uint32{1, 2, 3, 4}}
	tests := []struct {
		name                    string
		called, calling         ACSEIdentity
		wantCalled, wantCalling ACSEIdentity
	}{
		{"both", OmitIdentity(), OmitIdentity(), ACSEIdentity{}, ACSEIdentity{}},
		{"called only", OmitIdentity(), ACSEIdentity{}, ACSEIdentity{}, DefaultCallingIdentity()},
		{"calling only", ACSEIdentity{}, OmitIdentity(), DefaultCalledIdentity(), ACSEIdentity{}},
		{"AP-title without AE-qualifier", custom, custom, custom, custom},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cap := captureClientHandshake(t, Options{Called: tt.called, Calling: tt.calling})
			if got := identityFromACSE(cap.areq.Called); !reflect.DeepEqual(got, tt.wantCalled) {
				t.Errorf("called identity = %+v, want %+v", got, tt.wantCalled)
			}
			if got := identityFromACSE(cap.areq.Calling); !reflect.DeepEqual(got, tt.wantCalling) {
				t.Errorf("calling identity = %+v, want %+v", got, tt.wantCalling)
			}
		})
	}
}

func TestClientOmitSelectorsWithEmptySlice(t *testing.T) {
	cap := captureClientHandshake(t, Options{
		CalledPSelector:  []byte{},
		CallingPSelector: []byte{},
		CalledSSelector:  []byte{},
		CallingSSelector: []byte{},
		CalledTSelector:  []byte{},
		CallingTSelector: []byte{},
	})
	if cap.hasSrcTSAP || cap.hasDstTSAP {
		t.Errorf("expected T-selectors omitted, got present src=%v dst=%v", cap.hasSrcTSAP, cap.hasDstTSAP)
	}
	if cap.hasCallingSSEL || cap.hasCalledSSEL {
		t.Errorf("expected S-selectors omitted, got present calling=%v called=%v", cap.hasCallingSSEL, cap.hasCalledSSEL)
	}
	if len(cap.callingPSel) != 0 || len(cap.calledPSel) != 0 {
		t.Errorf("expected P-selectors omitted, got calling=%x called=%x", cap.callingPSel, cap.calledPSel)
	}

	// Ensure unused default variables match expected package defaults.
	if !bytes.Equal(DefaultCalledTSelector, cotp.DefaultCalledTSAP) ||
		!bytes.Equal(DefaultCallingTSelector, cotp.DefaultCallingTSAP) ||
		!bytes.Equal(DefaultCalledSSelector, session.DefaultCalledSSEL) ||
		!bytes.Equal(DefaultCallingSSelector, session.DefaultCallingSSEL) ||
		!bytes.Equal(DefaultCalledPSelector, presentation.DefaultCalledPSel) ||
		!bytes.Equal(DefaultCallingPSelector, presentation.DefaultCallingPSel) {
		t.Fatal("default selector aliases do not match OSI package defaults")
	}
}
