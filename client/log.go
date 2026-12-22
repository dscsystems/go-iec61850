package client

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/dscsystems/go-iec61850/mms"
	"github.com/dscsystems/go-iec61850/model"
)

// LogEntry is one entry returned by a log query.
type LogEntry = mms.JournalEntry

// Logs returns the references of the logs of a logical device, ready for
// QueryLogByTime: the ones its log control blocks write, by their LogRef
// attributes, and any others the server lists for the device. LogRef may name
// a log outside the device's MMS domain, "/LogName", which Browse does not
// find.
func (c *Client) Logs(ctx context.Context, ld string) ([]model.ObjectReference, error) {
	lcbs, err := c.Browse(ctx, ld, ACSILCB)
	if err != nil {
		return nil, err
	}
	var refs []model.ObjectReference
	add := func(ref model.ObjectReference) {
		if ref != "" && !slices.Contains(refs, ref) {
			refs = append(refs, ref)
		}
	}
	for _, e := range lcbs {
		p := e.Ref.Path() // LN, LG, block
		v, err := c.Read(ctx, model.ObjectReference(ld+"/"+p[0]+"."+p[2]+".LogRef"), model.LG)
		if err != nil {
			continue // a block without a log, or one this client may not read
		}
		add(model.ObjectReference(strings.ReplaceAll(v.Text(), "$", ".")))
	}
	// Servers without logs may refuse the journal list.
	if logs, err := c.Browse(ctx, ld, ACSILog); err == nil {
		for _, e := range logs {
			add(e.Ref)
		}
	}
	return refs, ctx.Err()
}

// QueryLogByTime returns log entries in the inclusive time range from the
// log referenced as "LD/LN.LogName", or "/LogName" for one outside any logical
// device; see Logs. The log control block, "LD/LN.LG.LCBName", is a different
// object.
func (c *Client) QueryLogByTime(ctx context.Context, logRef model.ObjectReference, start, end time.Time) ([]LogEntry, error) {
	domain, item := logRefToMMS(logRef)
	return c.mc.ReadJournalByTime(ctx, domain, item, start, end)
}

// QueryLogAfter returns log entries after the given time and entry id, for
// gap-free continuation of a previous query.
func (c *Client) QueryLogAfter(ctx context.Context, logRef model.ObjectReference, after time.Time, entryID []byte) ([]LogEntry, error) {
	domain, item := logRefToMMS(logRef)
	return c.mc.ReadJournalAfter(ctx, domain, item, after, entryID)
}

// logRefToMMS converts "LD/LN.LogName" (or an already-$-joined item) to
// domain and MMS journal name "LN$LogName".
func logRefToMMS(ref model.ObjectReference) (domain, item string) {
	domain = ref.LD()
	return domain, strings.Join(ref.Path(), "$")
}
