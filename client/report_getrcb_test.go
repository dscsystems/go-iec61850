package client_test

import (
	"bytes"
	"context"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dscsystems/go-iec61850/asn1"
	"github.com/dscsystems/go-iec61850/client"
	"github.com/dscsystems/go-iec61850/mms"
)

// rcbPeer serves one buffered block attribute by attribute: a multi-item
// read gets one result per item, an attribute it lacks an access error. It
// counts read requests and records writes; a ResvTms write, on a block
// without ResvTms, is answered type-inconsistent, as some Ed1 servers do.
type rcbPeer struct {
	attrs map[string]*mms.Value

	mu     sync.Mutex
	reads  int
	writes []string
}

func (h *rcbPeer) Handle(req *mms.Request) (*asn1.Element, error) {
	switch req.Service {
	case 4:
		items, err := readRequestItems(req)
		if err != nil {
			return nil, err
		}
		h.mu.Lock()
		h.reads++
		h.mu.Unlock()
		results := asn1.Cons(asn1.ContextConstructed(1))
		for _, item := range items {
			attr := item[strings.LastIndexByte(item, '$')+1:]
			if v, ok := h.attrs[attr]; ok {
				results.Add(mms.DataElement(v))
			} else {
				results.Add(asn1.UintElem(asn1.ContextPrimitive(0), uint64(mms.AccessObjectNonExistent)))
			}
		}
		return asn1.Cons(asn1.ContextConstructed(4), results), nil
	case 5:
		item, value, err := writeRequest(req)
		if err != nil {
			return nil, err
		}
		attr := item[strings.LastIndexByte(item, '$')+1:]
		if _, ok := h.attrs[attr]; !ok && attr == "ResvTms" {
			return asn1.Cons(asn1.ContextConstructed(5), asn1.UintElem(asn1.ContextPrimitive(0), uint64(mms.AccessTypeInconsistent))), nil
		}
		h.mu.Lock()
		h.writes = append(h.writes, attr+"="+value.String())
		h.mu.Unlock()
		return asn1.Cons(asn1.ContextConstructed(5), asn1.Prim(asn1.ContextPrimitive(1), nil)), nil
	}
	return nil, &mms.ServiceError{Rejected: true, Class: 1, Code: 1}
}

func (h *rcbPeer) counts() (int, []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.reads, append([]string(nil), h.writes...)
}

// readRequestItems decodes the item names of an MMS Read request.
func readRequestItems(req *mms.Request) ([]string, error) {
	vas, err := asn1.NewDecoder(req.Content).Expect(asn1.ContextConstructed(1))
	if err != nil {
		return nil, err
	}
	list, err := asn1.NewDecoder(vas).Expect(asn1.ContextConstructed(0))
	if err != nil {
		return nil, err
	}
	var items []string
	ld := asn1.NewDecoder(list)
	for ld.More() {
		entry, err := ld.Expect(asn1.TagSequence)
		if err != nil {
			return nil, err
		}
		spec, err := asn1.NewDecoder(entry).Expect(asn1.ContextConstructed(0))
		if err != nil {
			return nil, err
		}
		name, err := asn1.NewDecoder(spec).Expect(asn1.ContextConstructed(1))
		if err != nil {
			return nil, err
		}
		nd := asn1.NewDecoder(name)
		if _, err := nd.Expect(asn1.TagVisibleString); err != nil {
			return nil, err
		}
		item, err := nd.Expect(asn1.TagVisibleString)
		if err != nil {
			return nil, err
		}
		items = append(items, string(item))
	}
	return items, nil
}

func brcbAttrs(ed2 bool) map[string]*mms.Value {
	attrs := map[string]*mms.Value{
		"RptID":   mms.NewVisibleString("brcb"),
		"DatSet":  mms.NewVisibleString("IEDLD0/LLN0$ds"),
		"ConfRev": mms.NewUint32(3),
		"IntgPd":  mms.NewUint32(5000),
		"BufTm":   mms.NewUint32(0),
	}
	if ed2 {
		attrs["ResvTms"] = mms.NewInt16(0)
		attrs["Owner"] = mms.NewOctetString([]byte{10, 0, 0, 9})
	}
	return attrs
}

// GetRCB reads every attribute of a block in one request, ResvTms and
// Owner included.
func TestGetRCBReadsInOneRequest(t *testing.T) {
	peer := &rcbPeer{attrs: brcbAttrs(true)}
	c := dialPeer(t, peer)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rcb, err := c.GetRCB(ctx, "IEDLD0/LLN0.BR.brcb")
	if err != nil {
		t.Fatal(err)
	}
	reads, _ := peer.counts()
	if reads != 1 {
		t.Errorf("read requests = %d, want 1", reads)
	}
	if rcb.RptID != "brcb" || rcb.DataSet != "IEDLD0/LLN0$ds" || rcb.ConfRev != 3 || rcb.IntgPd != 5*time.Second {
		t.Errorf("rcb = %+v", rcb)
	}
	if !bytes.Equal(rcb.Owner, []byte{10, 0, 0, 9}) {
		t.Errorf("Owner = %x, want 0a000009", rcb.Owner)
	}
	sub, err := c.EnableReporting(ctx, rcb, func(*client.Report) {})
	if err != nil {
		t.Fatalf("EnableReporting: %v", err)
	}
	_ = sub.Disable(ctx)
	_, writes := peer.counts()
	if len(writes) == 0 || writes[0] != "ResvTms=60" {
		t.Errorf("writes = %q, want the ResvTms reservation first", writes)
	}
}

// A block whose ResvTms cannot be read is enabled without writing it, even
// where the server would refuse that write with an error noResvTms does not
// know (type-inconsistent here).
func TestEnableReportingSkipsUnreadableResvTms(t *testing.T) {
	peer := &rcbPeer{attrs: brcbAttrs(false)}
	c := dialPeer(t, peer)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rcb, err := c.GetRCB(ctx, "IEDLD0/LLN0.BR.brcb")
	if err != nil {
		t.Fatal(err)
	}
	if rcb.Owner != nil {
		t.Errorf("Owner = %x, want none on an Ed1 block", rcb.Owner)
	}
	sub, err := c.EnableReporting(ctx, rcb, func(*client.Report) {})
	if err != nil {
		t.Fatalf("EnableReporting: %v", err)
	}
	if err := sub.Disable(ctx); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	_, writes := peer.counts()
	want := []string{"IntgPd=5000", "RptEna=true", "RptEna=false"}
	if !reflect.DeepEqual(writes, want) {
		t.Errorf("writes = %q, want %q", writes, want)
	}
}
