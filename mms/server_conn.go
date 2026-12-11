package mms

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/dscsystems/go-iec61850/asn1"
	"github.com/dscsystems/go-iec61850/iec62351/aprofile"
	"github.com/dscsystems/go-iec61850/iec62351/e2e"
	"github.com/dscsystems/go-iec61850/iec62351/pki"
	"github.com/dscsystems/go-iec61850/internal/osi/acse"
	"github.com/dscsystems/go-iec61850/internal/osi/cotp"
	"github.com/dscsystems/go-iec61850/internal/osi/presentation"
	"github.com/dscsystems/go-iec61850/internal/osi/session"
	"github.com/dscsystems/go-iec61850/secevent"
)

// ErrReportQueueFull is returned by SendUnconfirmed when the outbound queue is
// saturated and the report was dropped.
var ErrReportQueueFull = errors.New("mms: unconfirmed queue full")

// An outbound report is either one live PDU or a place in the queue
// reserved for the reports held until a confirmed response is sent.
type outboundReport struct {
	pdu  []byte
	held chan [][]byte
}

// ServerConn is one accepted MMS association on the server side. It reads
// confirmed requests and dispatches them to a Handler, sending the
// responses the handler returns. It is used by the server package; most
// applications use that higher-level API instead.
type ServerConn struct {
	fr      *framing
	raw     net.Conn
	writeMu sync.Mutex
	// writeTimeout bounds each PDU written (AcceptOptions.WriteTimeout).
	writeTimeout time.Duration
	Password     string // ACSE authentication value presented by the client
	Peer         net.Addr

	unconf    chan outboundReport // async queue for unconfirmed PDUs (reports)
	closeOnce sync.Once

	// MaxPDU is the negotiated maximum MMS PDU size in octets (the
	// localDetail of the Initiate exchange). Nothing this end sends may
	// exceed it: longer responses become a resource error, and longer
	// reports are segmented by the caller.
	MaxPDU int

	// While a confirmed request is being handled, unconfirmed PDUs are
	// held so they reach the wire in the order the protocol requires
	// relative to its response: before holds what must precede it (a
	// LastApplError), after what must follow it (CommandTermination, the
	// reports a write provokes). See SendUnconfirmed.
	reqMu  sync.Mutex
	inReq  bool
	before [][]byte
	after  [][]byte
	held   chan [][]byte

	// Called and Calling are the ACSE identities from the client's AARQ: who
	// it addressed and who it claims to be. A client that fills in Called is
	// checking which application entity it reached and will compare the
	// responding identity in the AARE against it.
	Called  ACSEIdentity
	Calling ACSEIdentity

	// AProfilePeer is the certificate the client authenticated with under
	// the IEC 62351-4 A-security profile, nil without it.
	AProfilePeer *x509.Certificate

	serverConnExt
	ev serverConnEvents
}

// ACSEIdentity is an application-entity identity: the AP-title and
// AE-qualifier exchanged in the association APDUs.
type ACSEIdentity struct {
	APTitle     []uint32 // ap-title-form2 object identifier
	AEQualifier int32
	HasAEQual   bool

	APInvocationID  int32
	HasAPInvocation bool
	AEInvocationID  int32
	HasAEInvocation bool
}

// Empty reports whether the identity carries nothing to encode.
func (id ACSEIdentity) Empty() bool {
	return len(id.APTitle) == 0 && !id.HasAEQual && !id.HasAPInvocation && !id.HasAEInvocation
}

func (id ACSEIdentity) toACSE() acse.Identity {
	return acse.Identity{
		APTitle:         asn1.OID(id.APTitle),
		AEQualifier:     id.AEQualifier,
		HasAEQual:       id.HasAEQual,
		APInvocationID:  id.APInvocationID,
		HasAPInvocation: id.HasAPInvocation,
		AEInvocationID:  id.AEInvocationID,
		HasAEInvocation: id.HasAEInvocation,
	}
}

func identityFromACSE(id acse.Identity) ACSEIdentity {
	return ACSEIdentity{
		APTitle:         []uint32(id.APTitle),
		AEQualifier:     id.AEQualifier,
		HasAEQual:       id.HasAEQual,
		APInvocationID:  id.APInvocationID,
		HasAPInvocation: id.HasAPInvocation,
		AEInvocationID:  id.AEInvocationID,
		HasAEInvocation: id.HasAEInvocation,
	}
}

// Handler processes a decoded confirmed request and returns the encoded
// confirmed-response service element (the CHOICE element, e.g. an A4 read
// response), or an error to send a confirmed-error/reject.
type Handler interface {
	Handle(req *Request) (*asn1.Element, error)
}

// Request is a decoded confirmed-request service.
type Request struct {
	InvokeID uint32
	Service  int    // confirmed service CHOICE tag number
	Content  []byte // service-specific content octets
	Conn     *ServerConn

	deferred func(ctx context.Context) (*asn1.Element, error)
}

// AcceptOptions configures the server-side association handshake.
type AcceptOptions struct {
	// Initiate, when non-nil, supplies the parameters to answer with; nil
	// answers with DefaultServerInitiate. The servicesSupported bitmap
	// states what this end implements and is never the client's own
	// reflected back. A proxy sets it to the parameters the real device
	// advertised, raw bitmaps included, so its clients see the device.
	//
	// The values are still bounded by the client's proposal where the
	// protocol requires it: neither side may be asked to accept a larger PDU
	// or more outstanding services than it offered.
	Initiate *InitiateRequest

	// Responding, when non-nil, is the identity to answer with in the AARE.
	// A proxy sets it to the device's identity: a client configured with the
	// device's AP-title checks it and refuses an association that omits it or
	// answers with the wrong one. Nil keeps the bare acceptance, which is
	// legal and is what a server with no identity of its own sends.
	Responding *ACSEIdentity

	// Trace, when non-nil, is called with each handshake APDU as it is read
	// or written, before any interpretation. A peer that aborts the
	// association gives no reason, so these bytes are the only way to see
	// what it objected to.
	Trace func(event string, data []byte)

	// Authenticate, when non-nil, decides whether to accept the client.
	// An error rejects the association (ACSE AARE result rejected, in a
	// presentation CPR in a session REFUSE), with the diagnostic
	// authentication-required for ErrAuthenticationRequired and
	// authentication-failure otherwise; AcceptConnOpts then returns
	// ErrRejected.
	Authenticate func(AssociationRequest) error

	// E2E, when non-nil, accepts IEC 62351-4 native-mode associations (the
	// client proposes the e2eMmsAC application context): the handshake is
	// verified before the MMS Initiate is processed and before Authenticate,
	// which sees the authenticated peer in AssociationRequest.Security.
	E2E *e2e.ServerConfig
	// E2ERequired refuses plain (non-E2E) associations when E2E is set.
	E2ERequired bool

	// AProfile, when non-nil, verifies clients that authenticate with the
	// IEC 62351-4 A-security profile and answers them with this end's own
	// authentication value. Clients that send none are still accepted
	// unless AProfileRequired. Verification failures abort the association
	// (P-ABORT, IEC 62351-4 11.2.3.2). Without TLS it is refused unless
	// AProfile.AllowWithoutTLS.
	AProfile         *aprofile.Config
	AProfileRequired bool

	// HandshakeTimeout bounds the association handshake (zero: none).
	HandshakeTimeout time.Duration

	// WriteTimeout bounds each PDU written to the client (zero: none). A
	// client that stops reading would otherwise hold its goroutine, and the
	// request behind it, for as long as it keeps the connection open. A
	// write that times out ends the association.
	WriteTimeout time.Duration

	// FrameTimeout bounds how long a client may take to send the rest of a
	// TPKT once it has started one (zero: no limit). A client that stalls
	// mid-frame is disconnected with ErrFrameTimeout, so it cannot hold
	// its connection by trickling octets.
	FrameTimeout time.Duration

	// IdleTimeout disconnects an association with no traffic in either
	// direction for that long, with ErrIdleTimeout (zero: never). Reports
	// count as traffic, so a client that only listens to reports stays
	// connected while they flow.
	IdleTimeout time.Duration

	// Events, when non-nil, receives the security events of the
	// association: setup failures (assoc.setup_failed, conn.no_data,
	// conn.never_associated), assoc.established, and conn.closed when
	// Serve returns.
	Events *secevent.Emitter
	// SessionID correlates the events of this connection with those the
	// caller emitted before (conn.accepted); zero takes a new one.
	SessionID uint64
	// TLSVerifiesPeer says the transport's TLS refuses a client whose
	// certificate it has not verified, though it may not record a
	// verified chain: an IEC 62351-3 profile checking certificates in
	// tls.Config.VerifyConnection does that. Events then report a client
	// that presented a certificate as verified. Without it only a
	// verified chain in the connection state counts.
	TLSVerifiesPeer bool

	// stage is where the handshake is, for the setup failure event.
	stage *string
}

// at records the handshake stage reached.
func (o AcceptOptions) at(stage string) {
	if o.stage != nil {
		*o.stage = stage
	}
}

func (o AcceptOptions) trace(event string, data []byte) {
	if o.Trace != nil {
		o.Trace(event, data)
	}
}

// AcceptConn performs the server-side association handshake over an
// already-accepted transport (TCP or TLS) and returns the association.
func AcceptConn(raw net.Conn) (*ServerConn, error) {
	return AcceptConnOpts(raw, AcceptOptions{})
}

// AcceptConnOpts is AcceptConn with explicit control over the response
// parameters.
func AcceptConnOpts(raw net.Conn, opts AcceptOptions) (*ServerConn, error) {
	start := time.Now()
	if opts.HandshakeTimeout > 0 {
		raw.SetDeadline(start.Add(opts.HandshakeTimeout))
	}
	if opts.Events.Enabled() && opts.SessionID == 0 {
		opts.SessionID = secevent.NextSessionID()
	}
	stage := StageCOTP
	opts.stage = &stage
	// COTP reads and writes through the guard, which supervises framing
	// and idleness once the association is up; until then the handshake
	// deadline above governs.
	guard := newFrameGuard(raw, opts.FrameTimeout, opts.IdleTimeout)
	sc, err := acceptConn(raw, guard, opts)
	if err != nil {
		err = &SetupError{Stage: stage, Err: err}
		emitSetupFailure(raw, guard, opts, start, err.(*SetupError))
		return nil, err
	}
	if opts.HandshakeTimeout > 0 {
		raw.SetDeadline(time.Time{})
	}
	sc.writeTimeout = opts.WriteTimeout
	sc.ev = serverConnEvents{events: opts.Events, sessionID: opts.SessionID, started: start, guard: guard,
		tlsVerifies: opts.TLSVerifiesPeer}
	guard.enable()
	sc.emitEstablished()
	return sc, nil
}

func acceptConn(raw net.Conn, tr io.ReadWriteCloser, opts AcceptOptions) (*ServerConn, error) {
	ct, err := cotp.Accept(tr)
	if err != nil {
		return nil, fmt.Errorf("mms: COTP accept: %w", err)
	}
	// Session CONNECT carrying the presentation CP with the ACSE AARQ.
	opts.at(StageSession)
	res, err := session.AcceptServer(ct)
	if err != nil {
		return nil, fmt.Errorf("mms: session accept: %w", err)
	}
	opts.trace("rx CP", res.UserData)
	opts.at(StagePresentation)
	cp, err := presentation.ParseCP(res.UserData)
	if err != nil {
		return nil, fmt.Errorf("mms: presentation CP: %w", err)
	}
	aarq := cp.UserData
	opts.trace("rx AARQ", aarq)
	opts.at(StageACSE)
	areq, err := acse.ParseAARQFull(aarq)
	if err != nil {
		return nil, fmt.Errorf("mms: ACSE AARQ: %w", err)
	}
	if isE2EContext(areq.ApplicationContext, opts.E2E) {
		opts.at(StageE2E)
		return acceptE2E(raw, ct, res, cp, areq, opts)
	}
	if opts.E2E != nil && opts.E2ERequired {
		opts.at(StageE2E)
		var responding acse.Identity
		if opts.Responding != nil {
			responding = opts.Responding.toACSE()
		}
		e2eServerRefuse(ct, cp, areq.ApplicationContext, acse.ResultRejectedPermanent, acse.DiagAppContextNotSupported, responding, nil, opts.trace)
		return nil, fmt.Errorf("%w: plain association refused, IEC 62351-4 E2E required", ErrRejected)
	}
	mmsInit, password := areq.UserData, areq.Password
	refuse := func(diag int) {
		aare := acse.AARERejectFor(areq.ApplicationContext, diag)
		opts.trace("tx AARE", aare)
		sel := cp.CalledPSel
		if len(sel) == 0 {
			sel = presentation.DefaultCalledPSel
		}
		session.Refuse(ct, presentation.BuildCPR(sel, cp.Contexts, aare))
	}
	opts.at(StageAProfile)
	apPeer, respAuth, err := acceptAProfile(raw, ct, areq, opts, refuse)
	if err != nil {
		return nil, err
	}
	if opts.Authenticate != nil {
		opts.at(StageAuth)
		ar := AssociationRequest{Peer: raw.RemoteAddr(), Password: password,
			Called: identityFromACSE(areq.Called), Calling: identityFromACSE(areq.Calling), AProfile: apPeer}
		if tc, ok := raw.(tlsConn); ok {
			st := tc.ConnectionState()
			ar.TLS = &st
		}
		if aerr := opts.Authenticate(ar); aerr != nil {
			diag := acse.DiagAuthenticationFailure
			if errors.Is(aerr, ErrAuthenticationRequired) {
				diag = acse.DiagAuthenticationRequired
			}
			refuse(diag)
			return nil, fmt.Errorf("%w: %v", ErrRejected, aerr)
		}
	}
	opts.trace("rx InitiateRequest", mmsInit)
	opts.at(StageInitiate)
	negotiated, err := ParseInitiateRequest(mmsInit)
	if err != nil {
		return nil, fmt.Errorf("mms: initiate request: %w", err)
	}

	// Build the InitiateResponse -> AARE -> CPA -> session ACCEPT.
	want := DefaultServerInitiate()
	if opts.Initiate != nil {
		want = *opts.Initiate
	}
	answer := clampInitiate(want, negotiated)
	initResp := EncodeInitiateResponse(answer)
	opts.trace("tx InitiateResponse", initResp)
	var responding acse.Identity
	if opts.Responding != nil {
		responding = opts.Responding.toACSE()
	}
	// The contexts are settled before the AARE, which names the MMS one
	// by the identifier the peer chose for it.
	opts.at(StageContext)
	negotiatedCtx := presentation.Negotiate(cp.Contexts)
	if !negotiatedCtx.HasMMS() {
		// Without an agreed MMS context nothing sent after the
		// association can be understood, so refuse here rather than
		// accepting and then going silent.
		return nil, fmt.Errorf("mms: peer proposed no usable MMS presentation "+
			"context (%d contexts proposed)", len(cp.Contexts))
	}
	aare := acse.AAREAuth(initResp, responding, areq.ApplicationContext, negotiatedCtx.MMS, respAuth)
	opts.trace("tx AARE", aare)
	// The responder's selector is the one the peer addressed, so it sees the
	// entity it dialled answer rather than a stack default.
	respondingPSel := cp.CalledPSel
	if len(respondingPSel) == 0 {
		respondingPSel = presentation.DefaultCalledPSel
	}
	_, cpa := presentation.BuildCPA(respondingPSel, cp.Contexts, aare)
	opts.trace("tx CPA", cpa)
	opts.at(StageReply)
	if err := session.Reply(ct, res.CalledSSEL, cpa); err != nil {
		return nil, fmt.Errorf("mms: session reply: %w", err)
	}
	sc := &ServerConn{
		fr: &framing{cotp: ct, mmsContext: negotiatedCtx.MMS, acseContext: negotiatedCtx.ACSE}, raw: raw,
		Password: password, Peer: raw.RemoteAddr(),
		MaxPDU:  int(answer.LocalDetail),
		unconf:  make(chan outboundReport, 512),
		Called:  identityFromACSE(areq.Called),
		Calling: identityFromACSE(areq.Calling),

		AProfilePeer: apPeer,
	}
	// A dedicated writer drains unconfirmed PDUs (reports) so callers never
	// block on the socket while holding the model lock.
	go sc.pumpUnconfirmed()
	return sc, nil
}

// acceptAProfile applies the A-security profile to an AARQ (IEC 62351-4
// 11.2.3.2): it returns the authenticated client certificate and the
// authentication to answer with, both nil when the profile does not apply.
// A refusal is sent with refuse (an AARE); a verification failure with a
// P-ABORT.
func acceptAProfile(raw net.Conn, ct *cotp.Conn, areq acse.Request, opts AcceptOptions,
	refuse func(diag int)) (*x509.Certificate, *acse.Auth, error) {
	ap := opts.AProfile
	sent := areq.AuthValue != nil && aprofile.IsValue(areq.AuthValue)
	if ap == nil || (!sent && !opts.AProfileRequired) {
		return nil, nil, nil
	}
	if _, isTLS := raw.(tlsConn); !isTLS && !ap.AllowWithoutTLS {
		refuse(acse.DiagAuthenticationFailure)
		return nil, nil, fmt.Errorf("%w: the A-profile requires TLS", ErrRejected)
	}
	switch {
	case areq.Mechanism == nil:
		refuse(acse.DiagAuthMechanismRequired)
		return nil, nil, fmt.Errorf("%w: no authentication mechanism-name", ErrRejected)
	case !sent:
		refuse(acse.DiagAuthenticationRequired)
		return nil, nil, fmt.Errorf("%w: A-profile authentication required", ErrRejected)
	}
	val, err := aprofile.Parse(areq.AuthValue)
	var cert *pki.Certificate
	if err == nil {
		cert, err = ap.Verifier.Verify(val)
	}
	if err != nil {
		opts.trace("tx P-ABORT", nil)
		session.Abort(ct, nil)
		return nil, nil, fmt.Errorf("%w: %w", ErrRejected, &AProfileError{Err: err})
	}
	own, err := ap.Value()
	if err != nil {
		session.Abort(ct, nil)
		return nil, nil, err
	}
	// The mechanism-name is echoed: peers built on the 2007 TS may expect
	// the one they sent.
	return cert.Certificate, &acse.Auth{Mechanism: areq.Mechanism, Value: own.Encode()}, nil
}

// DefaultServerInitiate is the answer of a server that names no
// parameters: the services every IEC 61850 MMS server provides, and the
// mandatory parameter CBB. A server offering more (datasets defined by
// clients, files, journals) passes its own InitiateRequest.
func DefaultServerInitiate() InitiateRequest {
	return InitiateRequest{
		LocalDetail:        MMSmax,
		MaxServOutstanding: 10,
		NestingLevel:       10,
		Services: NewServiceSupport(
			ServiceGetNameList, ServiceIdentify, ServiceRead, ServiceWrite,
			ServiceGetVariableAccessAttributes, ServiceGetNamedVariableListAttributes,
			ServiceInformationReport, ServiceConclude,
		),
	}
}

// clampInitiate limits the parameters we answer with to what the client
// proposed, where the protocol requires the responder not to exceed the
// initiator's offer. The servicesSupported bitmap is ours to state and
// passes through untouched: it describes what this end implements. The
// parameter CBB is negotiated (ISO 9506-2): the answer is what both ends
// support, unless want carries raw octets to reproduce verbatim.
func clampInitiate(want, proposed InitiateRequest) InitiateRequest {
	out := want
	if want.ParameterCBBRaw == nil && proposed.ParameterCBBRaw != nil {
		out.ParameterCBBRaw = intersectParameterCBB(parameterCBB(), proposed.ParameterCBBRaw)
	}
	if proposed.LocalDetail > 0 && (out.LocalDetail == 0 || out.LocalDetail > proposed.LocalDetail) {
		out.LocalDetail = proposed.LocalDetail
	}
	// Calling and called default to the single value, so a caller naming
	// only MaxServOutstanding is not overruled by a larger proposal.
	if out.MaxServOutstandingCalling == 0 {
		out.MaxServOutstandingCalling = out.MaxServOutstanding
	}
	if out.MaxServOutstandingCalled == 0 {
		out.MaxServOutstandingCalled = out.MaxServOutstanding
	}
	clamp := func(ours, theirs int) int {
		if theirs > 0 && (ours == 0 || ours > theirs) {
			return theirs
		}
		return ours
	}
	out.MaxServOutstanding = clamp(out.MaxServOutstanding, proposed.MaxServOutstanding)
	out.MaxServOutstandingCalling = clamp(out.MaxServOutstandingCalling, proposed.MaxServOutstandingCalling)
	out.MaxServOutstandingCalled = clamp(out.MaxServOutstandingCalled, proposed.MaxServOutstandingCalled)
	if proposed.NestingLevel > 0 && (out.NestingLevel == 0 || out.NestingLevel > proposed.NestingLevel) {
		out.NestingLevel = proposed.NestingLevel
	}
	return out
}

func (sc *ServerConn) pumpUnconfirmed() {
	done := sc.ctx().Done()
	defer sc.stop() // wake a waiting request on writer failure
	for {
		var report outboundReport
		select {
		case <-done:
			return
		case report = <-sc.unconf:
		}
		pdus := [][]byte{report.pdu}
		if report.held != nil {
			// Wait outside writeMu so the response can go first.
			select {
			case pdus = <-report.held:
			case <-done:
				return
			}
		}
		for _, pdu := range pdus {
			if err := sc.send(pdu); err != nil {
				sc.raw.Close()
				return
			}
		}
	}
}

// Serve reads confirmed requests until the association ends, dispatching
// each to h. It returns when the peer concludes, the connection closes, or
// a fatal transport error occurs.
func (sc *ServerConn) Serve(h Handler) (err error) {
	sc.ev.serving.Store(true)
	defer func() { sc.emitClosed(err) }()
	for {
		pdu, err := sc.fr.recvMMS()
		if err != nil {
			var rs *releaseSignal
			if errors.As(err, &rs) && !rs.response {
				if cerr := sc.fr.checkRelease(rs); cerr != nil {
					sc.writeMu.Lock()
					sc.fr.sendAbort()
					sc.writeMu.Unlock()
					return cerr
				}
				sc.writeMu.Lock()
				err := sc.fr.sendRelease(true)
				sc.writeMu.Unlock()
				if err != nil {
					return err
				}
				return net.ErrClosed
			}
			return err
		}
		if err := sc.handlePDU(pdu, h); err != nil {
			return err
		}
	}
}

func (sc *ServerConn) handlePDU(pdu []byte, h Handler) error {
	dec := asn1.NewDecoder(pdu)
	tag, content, err := dec.ReadTLV()
	if err != nil {
		return sc.sendReject(nil, rejectPDUError, rejectInvalidPDU)
	}
	switch tag {
	case tagConfirmedRequest:
		return sc.handleConfirmed(content, h)
	case tagConfirmedResponse, tagConfirmedError, tagRejectPDU:
		// The client's answer to a request this server sent (Call).
		sc.deliverCall(tag, content)
		return nil
	case tagCancelRequest:
		return sc.handleCancel(content)
	case tagConcludeRequest, tagConcludeRequestLegacy:
		// Accept the conclude and end the association.
		sc.send(asn1.Prim(tagConcludeResponse, nil).Encode())
		if sc.fr.sec != nil {
			// Under E2E the signed ACSE release follows (IEC 62351-4
			// 13.1.10); Serve answers it.
			return nil
		}
		return net.ErrClosed
	case tagUnconfirmed, tagCancelResponse, tagCancelError, tagConcludeResponse,
		tagConcludeResponseLegacy, tagConcludeError:
		// Valid MMS PDUs this server has no use for.
		return nil
	default:
		return sc.sendReject(nil, rejectPDUError, rejectUnknownPDUType)
	}
}

// RejectPDU categories and codes this server sends (ISO 9506-2 RejectPDU).
const (
	rejectConfirmedRequest = 1 // confirmed-requestPDU [1]
	rejectPDUError         = 5 // pdu-error [5]

	rejectUnrecognizedService = 1 // confirmed-requestPDU
	rejectInvalidInvokeID     = 3 // confirmed-requestPDU

	rejectUnknownPDUType = 0 // pdu-error
	rejectInvalidPDU     = 1 // pdu-error
)

// sendReject answers a PDU the server cannot process with a RejectPDU, so
// the peer learns of it at once rather than at its own timeout.
// originalInvokeID is nil when the request's invokeID could not be read.
func (sc *ServerConn) sendReject(originalInvokeID *uint32, category uint32, code int64) error {
	rej := asn1.Cons(tagRejectPDU)
	if originalInvokeID != nil {
		rej.Add(asn1.UintElem(asn1.ContextPrimitive(0), uint64(*originalInvokeID)))
	}
	rej.Add(asn1.IntElem(asn1.ContextPrimitive(category), code))
	return sc.send(rej.Encode())
}

func (sc *ServerConn) handleConfirmed(content []byte, h Handler) error {
	dec := asn1.NewDecoder(content)
	idBytes, err := dec.Expect(asn1.TagInteger)
	if err != nil {
		return sc.sendReject(nil, rejectConfirmedRequest, rejectInvalidInvokeID)
	}
	id64, err := asn1.DecodeUint(idBytes)
	if err != nil || id64 > 0xffffffff {
		return sc.sendReject(nil, rejectConfirmedRequest, rejectInvalidInvokeID)
	}
	invokeID := uint32(id64)

	// The service is the next element; its tag number is the service id.
	serviceTag, serviceContent, err := dec.ReadTLV()
	if err != nil {
		return sc.sendReject(&invokeID, rejectConfirmedRequest, rejectUnrecognizedService)
	}
	sc.ev.requests.Add(1)
	req := &Request{
		InvokeID: invokeID,
		Service:  int(serviceTag.Number),
		Content:  serviceContent,
		Conn:     sc,
	}
	sc.beginRequest()
	resp, herr := h.Handle(req)
	before, after, held := sc.endRequest()
	for _, pdu := range before {
		if err := sc.send(pdu); err != nil {
			return err
		}
	}
	err = nil
	switch {
	case herr == errDeferred && req.deferred != nil:
		sc.runDeferred(invokeID, req.deferred)
	case herr != nil:
		err = sc.sendError(invokeID, herr)
	default:
		// ConfirmedResponsePDU ::= [1] SEQUENCE { invokeID, service };
		// one the peer cannot accept becomes a resource error (ISO 9506).
		err = sc.sendResponse(invokeID, resp)
	}
	if err != nil {
		return err
	}
	// Transfer the whole replay in order. Only the serving goroutine
	// waits for the writer, after the handler has released the model lock.
	if held != nil {
		select {
		case held <- after:
		case <-sc.ctx().Done():
			return net.ErrClosed
		}
	}
	return nil
}

// errClassResource is the resource errorClass of an MMS ServiceError
// (ISO 9506-2); code 0 within it is "other".
const errClassResource = 3

func (sc *ServerConn) beginRequest() {
	sc.reqMu.Lock()
	sc.inReq = true
	sc.reqMu.Unlock()
}

func (sc *ServerConn) endRequest() (before, after [][]byte, held chan [][]byte) {
	sc.reqMu.Lock()
	defer sc.reqMu.Unlock()
	sc.inReq = false
	before, after, held = sc.before, sc.after, sc.held
	sc.before, sc.after, sc.held = nil, nil, nil
	return
}

func (sc *ServerConn) sendError(invokeID uint32, herr error) error {
	return sc.send(encodeError(invokeID, herr))
}

// encodeError builds the PDU answering request invokeID with herr: a
// RejectPDU for a rejected request, else a ConfirmedErrorPDU.
func encodeError(invokeID uint32, herr error) []byte {
	if se, ok := herr.(*ServiceError); ok && se.Rejected {
		return asn1.Cons(tagRejectPDU,
			asn1.UintElem(asn1.ContextPrimitive(0), uint64(invokeID)),             // originalInvokeID [0]
			asn1.IntElem(asn1.ContextPrimitive(uint32(se.Class)), int64(se.Code)), // rejectReason [category]
		).Encode()
	}
	// ConfirmedErrorPDU ::= [2] SEQUENCE {
	//   invokeID     [0] IMPLICIT Unsigned32,
	//   serviceError [2] SEQUENCE { errorClass [0] CHOICE { [class] value } } }
	return asn1.Cons(tagConfirmedError,
		asn1.Prim(asn1.ContextPrimitive(0), asn1.AppendUint(nil, uint64(invokeID))),
		asn1.Cons(asn1.ContextConstructed(2), serviceErrorBody(herr)),
	).Encode()
}

// serviceErrorBody is the errorClass [0] of a ServiceError for err.
func serviceErrorBody(err error) *asn1.Element {
	classTag, value := errorClassChoice(err)
	return asn1.Cons(asn1.ContextConstructed(0),
		asn1.IntElem(asn1.ContextPrimitive(classTag), int64(value)))
}

// errorClassChoice maps a handler error to the errorClass CHOICE tag
// number and value used in a ServiceError (IEC 61850 MMS profile). The
// access-class enum (0..3) differs from the DataAccessError enum used
// inline in read results.
func errorClassChoice(err error) (tagNum uint32, value int64) {
	if dae, ok := err.(DataAccessError); ok {
		switch dae {
		case AccessObjectAccessUnsupported:
			return 7, 1 // access: object-access-unsupported
		case AccessObjectNonExistent:
			return 7, 2 // access: object-non-existent
		case AccessObjectAccessDenied:
			return 7, 3 // access: object-access-denied
		default:
			return 7, 2
		}
	}
	if se, ok := err.(*ServiceError); ok && se.Class != 0 {
		return uint32(se.Class), int64(se.Code)
	}
	return 4, 0 // service: other
}

// SendUnconfirmed queues an unconfirmed PDU (an information report) for
// asynchronous transmission. It never blocks the caller: if the outbound
// queue is full (a slow or stalled client), the report is dropped rather
// than stalling the server, which is the buffer-overflow condition the
// protocol already models for reporting.
//
// While a confirmed request is being handled the PDU is held and sent
// after that request's response: a CommandTermination follows the operate
// it terminates (IEC 61850-8-1), and reports provoked by a write follow the
// write's response. Reports from other activity are delayed only by the
// time the request takes.
func (sc *ServerConn) SendUnconfirmed(service *asn1.Element) error {
	pdu := asn1.Cons(tagUnconfirmed, service).Encode()
	return sc.queueReport(pdu, false)
}

// SendUnconfirmedFirst is SendUnconfirmed for a PDU that must precede the
// response of the request being handled, as a LastApplError precedes the
// negative response to the control it explains (IEC 61850-8-1). Outside a
// request it behaves as SendUnconfirmed.
func (sc *ServerConn) SendUnconfirmedFirst(service *asn1.Element) error {
	pdu := asn1.Cons(tagUnconfirmed, service).Encode()
	return sc.queueReport(pdu, true)
}

func (sc *ServerConn) queueReport(pdu []byte, first bool) error {
	sc.reqMu.Lock()
	defer sc.reqMu.Unlock()
	if sc.ctx().Err() != nil {
		return net.ErrClosed
	}
	if !sc.inReq {
		return sc.enqueue(outboundReport{pdu: pdu})
	}
	if first {
		sc.before = append(sc.before, pdu)
		return nil
	}
	// Reserve a single slot before accepting the first held PDU. This
	// reports saturation to the caller and keeps later live updates behind
	// the entire replay, even when it exceeds the queue capacity.
	if sc.held == nil {
		held := make(chan [][]byte)
		if err := sc.enqueue(outboundReport{held: held}); err != nil {
			return err
		}
		sc.held = held
	}
	sc.after = append(sc.after, pdu)
	return nil
}

func (sc *ServerConn) enqueue(report outboundReport) error {
	select {
	case sc.unconf <- report:
		return nil
	default:
		return ErrReportQueueFull
	}
}

func (sc *ServerConn) send(pdu []byte) error {
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	return sc.sendLocked(pdu)
}

// sendLocked writes pdu within the write timeout; writeMu is held. A write
// that timed out may have sent part of the PDU, so the transport is closed.
func (sc *ServerConn) sendLocked(pdu []byte) error {
	if sc.writeTimeout <= 0 {
		return sc.fr.sendMMS(pdu)
	}
	sc.raw.SetWriteDeadline(time.Now().Add(sc.writeTimeout))
	err := sc.fr.sendMMS(pdu)
	if err != nil {
		sc.raw.Close()
		return err
	}
	return sc.raw.SetWriteDeadline(time.Time{})
}

// Close closes the transport and stops the unconfirmed writer.
func (sc *ServerConn) Close() error {
	sc.closeOnce.Do(func() {
		sc.ev.localClose.Store(true)
		// Stop the writer and any pending handoff together.
		sc.stop()
		if sc.fr != nil && sc.fr.sec != nil {
			// Also release the identifier when the transport ended abruptly.
			sc.fr.sec.Close()
		}
		// Closed without being served: nothing else reports its end.
		if !sc.ev.serving.Load() {
			sc.emitClosed(net.ErrClosed)
		}
	})
	return sc.raw.Close()
}

// acceptE2E completes a native-mode (IEC 62351-4 E2E) association.
func acceptE2E(raw net.Conn, ct *cotp.Conn, sres *session.AcceptResult, cp presentation.CP, areq acse.Request, opts AcceptOptions) (*ServerConn, error) {
	r, err := e2eServerHandshake(ct, cp, areq, opts)
	if err != nil {
		return nil, err
	}
	// Every refusal from here on releases the association: its identifier
	// and key material stay registered otherwise.
	accepted := false
	defer func() {
		if !accepted {
			r.assoc.Close()
		}
	}()
	if opts.Authenticate != nil {
		opts.at(StageAuth)
		ar := AssociationRequest{Peer: raw.RemoteAddr(), Called: identityFromACSE(areq.Called),
			Calling: identityFromACSE(areq.Calling), Security: r.assoc.Peer()}
		if tc, ok := raw.(tlsConn); ok {
			st := tc.ConnectionState()
			ar.TLS = &st
		}
		if aerr := opts.Authenticate(ar); aerr != nil {
			e2eServerApplReject(ct, cp, areq, r, opts.trace)
			return nil, fmt.Errorf("%w: %v", ErrRejected, aerr)
		}
	}
	opts.trace("rx InitiateRequest", r.mmsInit)
	opts.at(StageInitiate)
	negotiated, err := ParseInitiateRequest(r.mmsInit)
	if err != nil {
		e2eServerApplReject(ct, cp, areq, r, opts.trace)
		return nil, fmt.Errorf("mms: initiate request: %w", err)
	}
	want := DefaultServerInitiate()
	if opts.Initiate != nil {
		want = *opts.Initiate
	}
	answer := clampInitiate(want, negotiated)
	initResp := EncodeInitiateResponse(answer)
	opts.trace("tx InitiateResponse", initResp)
	opts.at(StageReply)
	if err := e2eServerAccept(ct, cp, areq, r, initResp, sres.CalledSSEL, opts.trace); err != nil {
		return nil, fmt.Errorf("mms: session reply: %w", err)
	}
	accepted = true
	sc := &ServerConn{
		fr: r.fr, raw: raw, Peer: raw.RemoteAddr(),
		MaxPDU:  int(answer.LocalDetail),
		unconf:  make(chan outboundReport, 512),
		Called:  identityFromACSE(areq.Called),
		Calling: identityFromACSE(areq.Calling),
	}
	go sc.pumpUnconfirmed()
	return sc, nil
}

// PeerSecurity returns the authenticated E2E peer; the zero value when the
// association is not E2E-secured.
func (sc *ServerConn) PeerSecurity() E2EPeer {
	if sc.fr == nil || sc.fr.sec == nil {
		return E2EPeer{}
	}
	return sc.fr.sec.Peer()
}

// E2E reports an IEC 62351-4 E2E-secured association.
func (sc *ServerConn) E2E() bool { return sc.fr != nil && sc.fr.sec != nil }
