package client

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/dscsystems/go-iec61850/mms"
	"github.com/dscsystems/go-iec61850/model"
)

// RCB holds the configuration of a report control block. Fields read from
// the server are populated by GetRCB; fields set before EnableReporting
// are written to the server.
type RCB struct {
	Ref      model.ObjectReference // "LD/LN.RP.name" or "LD/LN.BR.name"
	Buffered bool                  // a BRCB (FC BR), else a URCB (FC RP)

	RptID   string        // the report identifier carried in each report
	DataSet string        // MMS notation, e.g. "LD/LN$DataSet"
	ConfRev uint32        // configuration revision; reports carry it
	OptFlds model.OptFlds // optional fields included in each report
	TrgOps  model.TrgOps  // the triggers that cause a report
	BufTm   uint32        // ms, integrity/dchg buffering
	IntgPd  time.Duration // integrity period

	// ResyncEntryID, when set on a buffered RCB before EnableReporting,
	// requests delivery of buffered reports after this EntryID.
	ResyncEntryID []byte

	// ResvTms is a buffered RCB's reservation time in seconds (IEC 61850-7-2
	// Ed2): how long the server keeps the block, and the reports it buffers,
	// for this client's address after the association is lost. GetRCB reads
	// it; -1 there means the configuration reserves the block. Before
	// enabling a buffered RCB, EnableReporting writes it, or DefaultResvTms
	// when it is 0, so a short reconnect finds the block and its buffer
	// still held for this client. A negative value is not written, nor is
	// ResvTms on a block where GetRCB could not read it: servers without
	// ResvTms (Ed1) are enabled without a reservation.
	ResvTms int16

	// Owner is the address of the client that holds the block (IEC 61850-8-1
	// Ed2: four octets for IPv4, sixteen for IPv6), as GetRCB read it. It is
	// empty when the block is free or the server does not report it.
	Owner []byte

	// hasResvTms is set when GetRCB could read ResvTms. Only then does
	// EnableReporting write it: an Ed1 server has none, and may answer the
	// write with an error that would fail the whole enable.
	hasResvTms bool

	domain string
	item   string // "LN$RP$name"
}

// reportID is the RptID the block's reports carry: its RptID attribute,
// or when that is empty the block's own reference in MMS form, which a
// server substitutes (IEC 61850-7-2).
func (rcb *RCB) reportID() string {
	if rcb.RptID != "" {
		return rcb.RptID
	}
	return rcb.domain + "/" + rcb.item
}

// rcbRefToMMS converts "LD/LN.RP.name" to domain "LD" and item
// "LN$RP$name".
func rcbRefToMMS(ref model.ObjectReference) (domain, item string) {
	domain = ref.LD()
	return domain, strings.Join(ref.Path(), "$")
}

// GetRCB reads a report control block's current configuration. RptID is
// mandatory in every RCB, so failing to read it fails GetRCB: the block
// does not exist or is not accessible. The other attributes are filled in
// as far as the server returns them.
func (c *Client) GetRCB(ctx context.Context, ref model.ObjectReference) (*RCB, error) {
	domain, item := rcbRefToMMS(ref)
	rcb := &RCB{Ref: ref, domain: domain, item: item, Buffered: strings.Contains(item, "$BR$")}

	// All attributes are read in one request: a block costs one round trip,
	// and an attribute the server lacks (ResvTms and Owner on Ed1) comes back
	// as a per-item access error. A server that refuses the multi-item read,
	// or answers it with the wrong number of results, is read one attribute
	// at a time instead.
	attrs := []string{"RptID", "DatSet", "ConfRev", "OptFlds", "TrgOps", "IntgPd", "BufTm", "Owner"}
	if rcb.Buffered {
		attrs = append(attrs, "ResvTms")
	}
	items := make([]string, len(attrs))
	for i, attr := range attrs {
		items[i] = item + "$" + attr
	}
	var all map[string]*mms.Value
	if vals, err := c.mc.Read(ctx, domain, items...); err == nil && len(vals) == len(attrs) {
		all = make(map[string]*mms.Value, len(attrs))
		for i, attr := range attrs {
			all[attr] = vals[i]
		}
	}

	read := func(attr string) (*mms.Value, error) {
		v, ok := all[attr]
		if !ok {
			vals, err := c.mc.Read(ctx, domain, item+"$"+attr)
			if err != nil {
				return nil, err
			}
			if len(vals) == 0 {
				return nil, fmt.Errorf("client: RCB attribute %s missing", attr)
			}
			v = vals[0]
		}
		if code, isErr := v.AccessError(); isErr {
			return nil, code
		}
		return v, nil
	}

	v, err := read("RptID")
	if err != nil {
		return nil, fmt.Errorf("client: GetRCB %s: %w", ref, err)
	}
	rcb.RptID = v.Text()
	if v, err := read("DatSet"); err == nil {
		rcb.DataSet = v.Text()
	}
	if v, err := read("ConfRev"); err == nil {
		rcb.ConfRev = uint32(v.Uint64())
	}
	if v, err := read("OptFlds"); err == nil {
		rcb.OptFlds = model.OptFldsFromValue(v)
	}
	if v, err := read("TrgOps"); err == nil {
		rcb.TrgOps = model.TrgOpsFromValue(v)
	}
	if v, err := read("IntgPd"); err == nil {
		rcb.IntgPd = time.Duration(v.Uint64()) * time.Millisecond
	}
	if v, err := read("BufTm"); err == nil {
		rcb.BufTm = uint32(v.Uint64())
	}
	if rcb.Buffered {
		if v, err := read("ResvTms"); err == nil {
			rcb.ResvTms = int16(v.Int64())
			rcb.hasResvTms = true
		}
	}
	if v, err := read("Owner"); err == nil {
		rcb.Owner = append([]byte(nil), v.Bytes()...)
	}
	return rcb, nil
}

// Report is one decoded report delivered to a subscriber.
//
// A field the RCB's OptFlds did not include is left at its zero value.
type Report struct {
	RptID       string    // the RCB's RptID
	SeqNum      uint32    // sequence number (OptFlds seq-num)
	DataSet     string    // dataset reference (OptFlds data-set)
	ConfRev     uint32    // the RCB's ConfRev (OptFlds conf-revision)
	EntryID     []byte    // a BRCB report's entry ID, for ResyncEntryID (OptFlds entryID)
	BufOvfl     bool      // the BRCB discarded reports (OptFlds buffer-overflow)
	SubSeqNum   uint32    // segment number of a report split over several messages
	MoreFollows bool      // further segments of this report follow
	TimeOfEntry time.Time // when the report was generated (OptFlds report-time-stamp)
	Entries     []ReportEntry
}

// ReportEntry is one included dataset member in a report.
type ReportEntry struct {
	Index  int                   // position in the dataset
	Ref    model.ObjectReference // resolved from the dataset, if known
	FC     model.FC              // the member's functional constraint, if known
	Reason model.ReasonCode      // why it was included (OptFlds reason-for-inclusion)
	Value  *mms.Value
}

// DefaultResvTms is the reservation time, in seconds, EnableReporting
// writes to a buffered RCB whose ResvTms is 0.
const DefaultResvTms = 60

// ReportSubscription is an active report subscription. Several may be live
// on one connection at a time; each holds its own report handler, released
// by Disable.
type ReportSubscription struct {
	c      *Client
	rcb    *RCB
	remove func() // unregisters this subscription's report handler

	mu       sync.Mutex // serialises Disable
	removed  bool       // the handler is unregistered
	disabled bool       // RptEna false was written
	released bool       // the reservation was released, or there is nothing to release
	reserved bool       // EnableReporting wrote a BRCB's ResvTms
}

// EnableReporting configures and enables the report control block, then
// delivers decoded reports to cb until the subscription is disabled. The
// RCB's OptFlds, TrgOps, BufTm and IntgPd are written to the server if
// non-zero. The RCB is reserved first: an unbuffered one with Resv, a
// buffered one with ResvTms (see RCB.ResvTms) where the server has it. If
// enabling then fails, the reservation is released again.
//
// Several report control blocks may be enabled concurrently on one
// connection; each subscription keeps its own callback and receives only
// the reports whose RptID matches its RCB. A report carries no other
// identification, so RCBs configured with the same RptID — which the
// standard permits — cannot be told apart, and both callbacks see both
// streams. Populate the RCB with GetRCB so its RptID is known.
//
// The callback runs on the connection's reader goroutine and must not
// block; hand heavy work to another goroutine.
func (c *Client) EnableReporting(ctx context.Context, rcb *RCB, cb func(*Report)) (sub *ReportSubscription, err error) {
	// Learn the dataset members so report entries can be labelled.
	members, _ := c.datasetMembersForRCB(ctx, rcb)

	// Reserve the RCB and push configuration.
	reserved := false
	if !rcb.Buffered {
		if err := c.writeRCB(ctx, rcb, "Resv", mms.NewBool(true)); err != nil {
			return nil, err
		}
		reserved = true
	} else if tms := rcb.ResvTms; tms >= 0 && rcb.hasResvTms {
		if tms == 0 {
			tms = DefaultResvTms
		}
		switch err := c.writeRCB(ctx, rcb, "ResvTms", mms.NewInt16(tms)); {
		case err == nil:
			reserved = true
		case !noResvTms(err):
			return nil, err
		}
	}
	if reserved {
		defer func() {
			if err != nil {
				c.releaseRCB(ctx, rcb)
			}
		}()
	}
	if rcb.BufTm != 0 {
		if err := c.writeRCB(ctx, rcb, "BufTm", mms.NewUint32(rcb.BufTm)); err != nil {
			return nil, err
		}
	}
	if rcb.OptFlds != 0 {
		if err := c.writeRCB(ctx, rcb, "OptFlds", rcb.OptFlds.Value()); err != nil {
			return nil, err
		}
	}
	if rcb.TrgOps != 0 {
		if err := c.writeRCB(ctx, rcb, "TrgOps", rcb.TrgOps.Value()); err != nil {
			return nil, err
		}
	}
	if rcb.IntgPd > 0 {
		if err := c.writeRCB(ctx, rcb, "IntgPd", mms.NewUint32(uint32(rcb.IntgPd.Milliseconds()))); err != nil {
			return nil, err
		}
	}

	// For buffered RCBs, a resync EntryID requests redelivery of buffered
	// reports after that point; it must be written before enabling.
	if rcb.Buffered && len(rcb.ResyncEntryID) > 0 {
		if err := c.writeRCB(ctx, rcb, "EntryID", mms.NewOctetString(rcb.ResyncEntryID)); err != nil {
			return nil, err
		}
	}

	// Register the report handler before enabling. The registration is
	// additive, so other subscriptions on this connection keep theirs; each
	// handler filters on its own RptID and drops reports for the others.
	rptID := rcb.reportID()
	remove := c.mc.OnInformationReport(func(ir *mms.InformationReport) {
		rep := decodeReport(ir, rcb, members)
		if rep != nil && rep.RptID == rptID {
			cb(rep)
		}
	})

	if err := c.writeRCB(ctx, rcb, "RptEna", mms.NewBool(true)); err != nil {
		remove()
		return nil, err
	}
	return &ReportSubscription{c: c, rcb: rcb, remove: remove, reserved: reserved, released: !reserved}, nil
}

// TriggerGI requests a general interrogation: the server sends a report
// containing all dataset members.
func (c *Client) TriggerGI(ctx context.Context, rcb *RCB) error {
	return c.writeRCB(ctx, rcb, "GI", mms.NewBool(true))
}

// Disable turns the report control block off, releases the reservation
// EnableReporting took (Resv false, or ResvTms 0 so the server does not
// keep a buffered block for this client), and unregisters the
// subscription's callback, which stops receiving reports even if the
// writes to the server fail. The release is sent only once the block is
// off, as a server refuses it while enabled. A write that fails is retried
// by the next Disable; once both have succeeded, Disable does nothing.
func (s *ReportSubscription) Disable(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.removed {
		if s.remove != nil {
			s.remove()
		}
		s.removed = true
	}
	var err error
	if !s.disabled {
		if err = s.c.writeRCB(ctx, s.rcb, "RptEna", mms.NewBool(false)); err == nil {
			s.disabled = true
		}
	}
	if s.disabled && !s.released {
		if rerr := s.c.releaseReservation(ctx, s.rcb); rerr == nil {
			s.released = true
		} else if err == nil {
			err = rerr
		}
	}
	return err
}

// releaseReservation gives up the reservation EnableReporting took: Resv false on an
// unbuffered RCB, ResvTms 0 on a buffered one.
func (c *Client) releaseReservation(ctx context.Context, rcb *RCB) error {
	if rcb.Buffered {
		return c.writeRCB(ctx, rcb, "ResvTms", mms.NewInt16(0))
	}
	return c.writeRCB(ctx, rcb, "Resv", mms.NewBool(false))
}

// releaseRCB gives up the reservation after a failed enable. It is best
// effort, and runs even when ctx is what failed.
func (c *Client) releaseRCB(ctx context.Context, rcb *RCB) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	c.releaseReservation(ctx, rcb)
}

// noResvTms reports whether a ResvTms write failed because the block has
// no writable ResvTms: an Ed1 server, one that serves ResvTms and then
// refuses its own type (iec61850-rust), or one whose ResvTms is fixed by
// configuration. Reporting then goes ahead without a reservation.
func noResvTms(err error) bool {
	var dae mms.DataAccessError
	if !errors.As(err, &dae) {
		return false
	}
	switch dae {
	case mms.AccessObjectNonExistent, mms.AccessObjectUndefined, mms.AccessInvalidAddress,
		mms.AccessObjectAccessUnsupported, mms.AccessObjectAccessDenied,
		mms.AccessTypeInconsistent, mms.AccessTypeUnsupported:
		return true
	}
	return false
}

func (c *Client) writeRCB(ctx context.Context, rcb *RCB, attr string, v *mms.Value) error {
	results, err := c.mc.Write(ctx, rcb.domain, []string{rcb.item + "$" + attr}, []*mms.Value{v})
	if err != nil {
		return err
	}
	if len(results) > 0 && results[0] != nil {
		return fmt.Errorf("client: RCB write %s: %w", attr, results[0])
	}
	return nil
}

func (c *Client) datasetMembersForRCB(ctx context.Context, rcb *RCB) ([]mms.VarRef, error) {
	ds := rcb.DataSet
	if ds == "" {
		if v, err := c.mc.Read(ctx, rcb.domain, rcb.item+"$DatSet"); err == nil && len(v) > 0 {
			ds = v[0].Text()
		}
	}
	// DatSet is "LD/LN$Name"; convert to (domain, "LN$Name").
	domain, list, ok := strings.Cut(ds, "/")
	if !ok {
		return nil, fmt.Errorf("client: RCB dataset reference %q", ds)
	}
	return c.mc.GetNamedVariableListAttributes(ctx, domain, list)
}

// decodeReport interprets a flat InformationReport value list per the
// IEC 61850-8-1 report format, driven by the OptFlds present in the
// report itself (field 1).
func decodeReport(ir *mms.InformationReport, rcb *RCB, members []mms.VarRef) *Report {
	v := ir.Values
	if len(v) < 3 {
		return nil
	}
	i := 0
	next := func() *mms.Value {
		if i < len(v) {
			val := v[i]
			i++
			return val
		}
		return nil
	}

	rep := &Report{}
	rep.RptID = next().Text()
	opt := model.OptFldsFromValue(next())

	if opt&model.OptSeqNum != 0 {
		rep.SeqNum = uint32(next().Uint64())
	}
	if opt&model.OptTimeOfEntry != 0 {
		rep.TimeOfEntry = next().Time()
	}
	if opt&model.OptDataSetName != 0 {
		rep.DataSet = next().Text()
	}
	if opt&model.OptBufOvfl != 0 {
		rep.BufOvfl = next().Bool()
	}
	if opt&model.OptEntryID != 0 {
		rep.EntryID = append([]byte(nil), next().Bytes()...)
	}
	if opt&model.OptConfRev != 0 {
		rep.ConfRev = uint32(next().Uint64())
	}
	if opt&model.OptSegmentation != 0 {
		rep.SubSeqNum = uint32(next().Uint64())
		rep.MoreFollows = next().Bool()
	}

	inclusion := next()
	if inclusion == nil {
		return rep
	}
	// Collect indices of included members.
	var included []int
	for b := 0; b < inclusion.BitLen(); b++ {
		if inclusion.Bit(b) {
			included = append(included, b)
		}
	}

	// Optional data-reference strings precede the values.
	var dataRefs []string
	if opt&model.OptDataRef != 0 {
		for range included {
			dataRefs = append(dataRefs, next().Text())
		}
	}
	// Values, one per included member.
	entries := make([]ReportEntry, 0, len(included))
	for k, idx := range included {
		e := ReportEntry{Index: idx, Value: next()}
		if idx < len(members) {
			e.Ref, e.FC = model.FromMMS(members[idx].Domain, members[idx].Item)
		} else if k < len(dataRefs) {
			if domain, item, ok := strings.Cut(dataRefs[k], "/"); ok {
				e.Ref, e.FC = model.FromMMS(domain, item)
			}
		}
		entries = append(entries, e)
	}
	// Reason codes, one per included member.
	if opt&model.OptReasonCode != 0 {
		for k := range entries {
			entries[k].Reason = model.ReasonFromValue(next())
		}
	}
	rep.Entries = entries
	return rep
}
