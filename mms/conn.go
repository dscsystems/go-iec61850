package mms

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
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
)

// Options configures an MMS client connection.
type Options struct {
	// TLS, when non-nil, wraps the TCP connection per IEC 62351-3. The
	// default MMS-over-TLS port is 3782.
	TLS *tls.Config
	// TLSHandshake, when non-nil and TLS is nil, secures the TCP connection
	// with another TLS engine: it completes the handshake on raw under ctx
	// and returns the secured connection, which must offer
	// ConnectionState() tls.ConnectionState (package iec62351/ossltls's
	// Context.Handshake, for the cipher suites crypto/tls lacks).
	TLSHandshake func(ctx context.Context, raw net.Conn) (net.Conn, error)
	// Password, when non-empty, is sent as an ACSE authentication value.
	Password string
	// Initiate overrides the negotiated MMS parameters.
	Initiate *InitiateRequest
	// ConnectTimeout bounds the whole establishment — TCP, TLS and the
	// association handshake — as one budget. Zero means no explicit
	// deadline beyond the context, which is honoured throughout.
	ConnectTimeout time.Duration
	// Logger receives protocol diagnostics; nil discards them.
	Logger *slog.Logger
	// Called and Calling are the ACSE identities (AP-title, AE-qualifier,
	// and optional invocation IDs) addressed and claimed in the AARQ.
	// In plain associations, an empty Called or Calling defaults to
	// DefaultCalledIdentity() / DefaultCallingIdentity(); OmitIdentity()
	// sends none. In E2E mode, where the identities are mandatory, both an
	// empty and an omitted one stand for E2E.Peer and E2E.Local.AE.
	Called  ACSEIdentity
	Calling ACSEIdentity
	// CalledPSelector and CallingPSelector are the presentation selectors
	// sent in the CP PDU. Nil uses DefaultCalledPSelector /
	// DefaultCallingPSelector ({0x00, 0x00, 0x00, 0x01}); a non-nil empty
	// slice omits the selector.
	CalledPSelector  []byte
	CallingPSelector []byte
	// CalledSSelector and CallingSSelector are the session selectors sent
	// in the session CONNECT SPDU. Nil uses DefaultCalledSSelector /
	// DefaultCallingSSelector ({0x00, 0x01}); a non-nil empty slice omits
	// the selector.
	CalledSSelector  []byte
	CallingSSelector []byte
	// CalledTSelector and CallingTSelector are the transport selectors
	// (TSAPs) sent in the COTP CR TPDU. Nil uses DefaultCalledTSelector /
	// DefaultCallingTSelector ({0x00, 0x01}); a non-nil empty slice omits
	// the selector.
	CalledTSelector  []byte
	CallingTSelector []byte
	// ApplicationContext is the application-context-name the AARQ
	// proposes. The zero value, ContextMMS, is what most servers expect;
	// ContextACSI is for a server that accepts only the IEC 61850 one.
	ApplicationContext ApplicationContext

	// E2E, when non-nil, runs the association in IEC 62351-4 native mode
	// with end-to-end security: the MMS Initiate is carried in a signed
	// handshake, every MMS PDU in an integrity-protected ClearTransfer, and
	// Close performs the signed release. The called and calling identities
	// default to E2E.Peer and E2E.Local.AE. A password cannot be combined
	// with it, and a refused native-mode association is never retried in
	// plain mode.
	E2E *e2e.ClientConfig

	// AProfile, when non-nil, authenticates the association with the IEC
	// 62351-4 A-security profile (compatibility mode): the AARQ carries this
	// end's certificate and a signed time, and the server's AARE must carry
	// its own, which is verified before the association is used. It
	// requires TLS unless AProfile.AllowWithoutTLS, and cannot be combined
	// with a password or E2E.
	AProfile *aprofile.Config
	// ReleaseTimeout bounds the release exchange of Close under E2E
	// (default 10 s).
	ReleaseTimeout time.Duration

	// KeepAlive configures TCP keep-alive. Nil uses Go's default, except
	// under E2E, where probes start after 30 s and fail after about a minute
	// (IEC 62351-4 H.3.4).
	KeepAlive *net.KeepAliveConfig
}

// tlsConn is a TLS connection of any engine: crypto/tls or ossltls.
type tlsConn interface {
	ConnectionState() tls.ConnectionState
}

// Default ACSE and OSI selector parameters for client associations.
var (
	DefaultCalledAPTitle      = []uint32{1, 1, 1, 999, 1}
	DefaultCalledAEQualifier  = int32(12)
	DefaultCallingAPTitle     = []uint32{1, 1, 1, 999}
	DefaultCallingAEQualifier = int32(12)

	DefaultCalledPSelector  = presentation.DefaultCalledPSel
	DefaultCallingPSelector = presentation.DefaultCallingPSel
	DefaultCalledSSelector  = session.DefaultCalledSSEL
	DefaultCallingSSelector = session.DefaultCallingSSEL
	DefaultCalledTSelector  = cotp.DefaultCalledTSAP
	DefaultCallingTSelector = cotp.DefaultCallingTSAP
)

// DefaultCalledIdentity returns a copy of the default called (remote) ACSE
// identity sent by clients in plain associations.
func DefaultCalledIdentity() ACSEIdentity {
	ap := make([]uint32, len(DefaultCalledAPTitle))
	copy(ap, DefaultCalledAPTitle)
	return ACSEIdentity{
		APTitle:     ap,
		AEQualifier: DefaultCalledAEQualifier,
		HasAEQual:   true,
	}
}

// DefaultCallingIdentity returns a copy of the default calling (local) ACSE
// identity sent by clients in plain associations.
func DefaultCallingIdentity() ACSEIdentity {
	ap := make([]uint32, len(DefaultCallingAPTitle))
	copy(ap, DefaultCallingAPTitle)
	return ACSEIdentity{
		APTitle:     ap,
		AEQualifier: DefaultCallingAEQualifier,
		HasAEQual:   true,
	}
}

// OmitIdentity returns the identity that, as Options.Called or
// Options.Calling, leaves the AP-title and AE-qualifier out of the AARQ
// instead of sending the default ones. It is an ACSEIdentity with a non-nil
// empty APTitle and nothing else set, following the convention of the
// selectors. To send an AP-title alone, set APTitle and leave HasAEQual
// false.
func OmitIdentity() ACSEIdentity {
	return ACSEIdentity{APTitle: []uint32{}}
}

// resolveIdentity returns def for an identity left unset, and id as it is
// when it has contents or is OmitIdentity().
func resolveIdentity(id ACSEIdentity, def func() ACSEIdentity) ACSEIdentity {
	if id.Empty() && id.APTitle == nil {
		return def()
	}
	return id
}

type osiSelectors struct {
	calledPSel, callingPSel []byte
	calledSSel, callingSSel []byte
	calledTSel, callingTSel []byte
}

func resolveSelector(v, def []byte) []byte {
	if v == nil {
		return def
	}
	return v
}

func resolveSelectors(opts Options) osiSelectors {
	return osiSelectors{
		calledPSel:  resolveSelector(opts.CalledPSelector, DefaultCalledPSelector),
		callingPSel: resolveSelector(opts.CallingPSelector, DefaultCallingPSelector),
		calledSSel:  resolveSelector(opts.CalledSSelector, DefaultCalledSSelector),
		callingSSel: resolveSelector(opts.CallingSSelector, DefaultCallingSSelector),
		calledTSel:  resolveSelector(opts.CalledTSelector, DefaultCalledTSelector),
		callingTSel: resolveSelector(opts.CallingTSelector, DefaultCallingTSelector),
	}
}

// ApplicationContext names the ACSE application context an association
// proposes (IEC 61850-8-1).
type ApplicationContext uint8

const (
	// ContextMMS is the plain ISO 9506-2 MMS context, 1.0.9506.2.3, which
	// interoperates with the widest set of servers.
	ContextMMS ApplicationContext = iota
	// ContextACSI is the IEC 61850 ACSI context, 1.0.61850.4.0.2, which
	// some servers require.
	ContextACSI
)

func (c ApplicationContext) acse() acse.ApplicationContext {
	if c == ContextACSI {
		return acse.ACSIContext
	}
	return acse.MMSContext
}

// Conn is an established MMS association. It is safe for concurrent use:
// multiple goroutines may issue confirmed requests, which are matched to
// responses by invoke ID. Unconfirmed PDUs (information reports) are
// delivered to every handler registered with OnInformationReport.
type Conn struct {
	// served bounds the server-initiated requests answered at once (the
	// negotiated maxServOutstandingCalled); see serveRequest.
	served chan struct{}

	fr        *framing
	raw       net.Conn
	log       *slog.Logger
	negotiate InitiateRequest
	// responding is the identity the peer answered with, which a proxy
	// replays to its own clients.
	responding ACSEIdentity
	// aprofilePeer is the server's A-profile certificate.
	aprofilePeer *x509.Certificate

	// wlock serialises PDUs onto the transport. It is a channel rather
	// than a mutex so that a request can stop waiting for it when its
	// context ends (send).
	wlock chan struct{}

	mu       sync.Mutex
	nextID   uint32
	pending  map[uint32]chan result
	cancels  map[uint32]chan error // Cancel requests awaiting their answer
	state    State
	closeErr error

	// files serves the file reads of the ObtainFile in progress, nil when
	// none is; obtainMu runs one ObtainFile at a time.
	files    *fileServer
	obtainMu sync.Mutex

	// Unconfirmed-PDU handlers are additive: several independent
	// subscriptions may share one association, so registering a handler
	// must not displace the ones already there. Each entry carries the id
	// its remove func closes over.
	nextHandlerID     uint64
	reportHandlers    []reportHandler
	rawUnconfHandlers []rawUnconfHandler
	readerDone        chan struct{}

	// Release under E2E: the reader signals the conclude response and the
	// verified release response.
	releaseTimeout time.Duration
	concluded      chan struct{}
	released       chan error
}

type reportHandler struct {
	id uint64
	fn func(*InformationReport)
}

type rawUnconfHandler struct {
	id uint64
	fn func(pdu []byte)
}

type result struct {
	pdu []byte
	err error
}

// State is the lifecycle state of an association.
type State uint8

const (
	// StateClosed is a connection that is not established: never dialled,
	// concluded, or dropped by the peer or the transport.
	StateClosed State = iota
	// StateConnecting is a handshake in progress. Dial is synchronous and
	// returns nothing until the association is up, so a *Conn is never
	// observed in this state; it exists for parity and for callers that
	// track their own connect attempt.
	StateConnecting
	// StateConnected is an established association that can carry requests.
	StateConnected
	// StateClosing is a Close that has begun: the conclude has been sent
	// and the transport is being torn down.
	StateClosing
)

func (s State) String() string {
	switch s {
	case StateClosed:
		return "closed"
	case StateConnecting:
		return "connecting"
	case StateConnected:
		return "connected"
	case StateClosing:
		return "closing"
	}
	return fmt.Sprintf("State(%d)", uint8(s))
}

// Dial establishes an MMS association to a "host:port" address.
func Dial(ctx context.Context, addr string, opts Options) (*Conn, error) {
	if opts.ConnectTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.ConnectTimeout)
		defer cancel()
	}
	d := net.Dialer{}
	if opts.KeepAlive != nil {
		d.KeepAliveConfig = *opts.KeepAlive
	} else if opts.E2E != nil {
		d.KeepAliveConfig = E2EKeepAlive
	}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if opts.TLS != nil {
		tlsConn := tls.Client(raw, opts.TLS)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, fmt.Errorf("mms: TLS handshake: %w", err)
		}
		raw = tlsConn
	} else if opts.TLSHandshake != nil {
		sec, err := opts.TLSHandshake(ctx, raw)
		if err != nil {
			raw.Close()
			return nil, fmt.Errorf("mms: TLS handshake: %w", err)
		}
		raw = sec
	}
	c, err := newClientConn(ctx, raw, opts)
	if err != nil {
		raw.Close()
		if _, ok := ctx.Deadline(); ok && errors.Is(err, os.ErrDeadlineExceeded) {
			// The transport deadline is ctx's, and may expire a moment
			// before ctx reports it: wait for ctx to catch up.
			<-ctx.Done()
		}
		if cerr := ctx.Err(); cerr != nil && !errors.Is(err, cerr) {
			err = fmt.Errorf("%w (%w)", err, cerr)
		}
		return nil, err
	}
	return c, nil
}

// aLongTimeAgo is a deadline in the past: setting it interrupts a blocked
// read or write at once.
var aLongTimeAgo = time.Unix(1, 0)

func newClientConn(ctx context.Context, raw net.Conn, opts Options) (*Conn, error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	// The handshake's reads and writes are bounded by ctx: by its deadline,
	// and by its cancellation, which interrupts them.
	if dl, ok := ctx.Deadline(); ok {
		raw.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { raw.SetDeadline(aLongTimeAgo) })
	defer stop()
	// handshakeDone lifts the handshake's bounds from the established
	// connection, failing if ctx ended in the meantime.
	handshakeDone := func() error {
		if !stop() {
			return ctx.Err()
		}
		return raw.SetDeadline(time.Time{})
	}

	sels := resolveSelectors(opts)

	// COTP handshake.
	ct, err := cotp.Connect(raw, cotp.Options{
		SrcTSAP: sels.callingTSel,
		DstTSAP: sels.calledTSel,
	})
	if err != nil {
		return nil, fmt.Errorf("mms: COTP connect: %w", err)
	}

	init := DefaultInitiate()
	if opts.Initiate != nil {
		init = *opts.Initiate
	}

	if opts.E2E != nil {
		if opts.Password != "" {
			return nil, errors.New("mms: a password cannot be combined with IEC 62351-4 E2E security")
		}
		if opts.AProfile != nil {
			return nil, errors.New("mms: the A-profile cannot be combined with IEC 62351-4 E2E security")
		}
		fr, negotiated, responding, err := e2eClientAssociate(ct, opts, init)
		if err != nil {
			return nil, err
		}
		if err := handshakeDone(); err != nil {
			fr.sec.Close()
			return nil, err
		}
		return startConn(raw, fr, logger, negotiated, responding, opts), nil
	}

	// Build ACSE AARQ wrapping the MMS InitiateRequest, wrap in
	// presentation CP, exchange via the session CONNECT.
	var auth *acse.Auth
	if opts.Password != "" {
		auth = acse.PasswordAuth(opts.Password)
	}
	if ap := opts.AProfile; ap != nil {
		if opts.Password != "" {
			return nil, errors.New("mms: a password cannot be combined with the A-profile")
		}
		if _, isTLS := raw.(tlsConn); !isTLS && !ap.AllowWithoutTLS {
			return nil, errors.New("mms: the IEC 62351-4 A-profile requires TLS (set AllowWithoutTLS for lab use)")
		}
		val, err := ap.Value()
		if err != nil {
			return nil, err
		}
		auth = &acse.Auth{Mechanism: ap.MechanismName(), Value: val.Encode()}
	}
	called := resolveIdentity(opts.Called, DefaultCalledIdentity)
	calling := resolveIdentity(opts.Calling, DefaultCallingIdentity)
	aarq := acse.AARQAuth(EncodeInitiateRequest(init), auth,
		called.toACSE(), calling.toACSE(), opts.ApplicationContext.acse())
	cp := presentation.BuildCP(sels.callingPSel, sels.calledPSel, aarq)
	cpaUserData, err := session.ConnectClient(ct, sels.callingSSel, sels.calledSSel, cp)
	var refused *session.RefusedError
	if errors.As(err, &refused) {
		// A refused association: the CPR carries the AARE saying why, or,
		// from some servers, an A-ABORT.
		if apdu, perr := presentation.ParseCPRUserData(refused.UserData); perr == nil {
			if res, perr := acse.ParseAARE(apdu); perr == nil && !res.Accepted {
				return nil, &RejectedError{Diagnostic: res.Diagnostic}
			}
			if a, perr := acse.ParseABRTFull(apdu); perr == nil {
				return nil, &AbortedError{Source: a.Source, Diagnostic: a.Diagnostic}
			}
		}
		return nil, fmt.Errorf("mms: association refused: %w", err)
	}
	if errors.Is(err, session.ErrAborted) && opts.AProfile != nil {
		// IEC 62351-4 11.2.3.2 c) to f): the server refused the certificate,
		// the time or the signature.
		return nil, fmt.Errorf("mms: the server aborted the association, refusing the A-profile authentication "+
			"(certificate not trusted, clock more than 10 minutes off, or signature): %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("mms: session connect: %w", err)
	}
	aare, err := presentation.ParseCPUserData(cpaUserData)
	if err != nil {
		return nil, fmt.Errorf("mms: presentation CPA: %w", err)
	}
	res, err := acse.ParseAARE(aare)
	if err != nil {
		return nil, fmt.Errorf("mms: ACSE AARE: %w", err)
	}
	if !res.Accepted {
		return nil, &RejectedError{Diagnostic: res.Diagnostic}
	}
	var peerCert *x509.Certificate
	if opts.AProfile != nil {
		if peerCert, err = verifyAProfileAARE(ct, res, opts.AProfile); err != nil {
			return nil, err
		}
	}
	negotiated, err := ParseInitiateResponse(res.UserData)
	if err != nil {
		return nil, fmt.Errorf("mms: initiate response: %w", err)
	}

	if err := handshakeDone(); err != nil {
		return nil, err
	}

	c := startConn(raw, &framing{cotp: ct, mmsContext: presentation.ContextMMS, acseContext: presentation.ContextACSE},
		logger, negotiated, identityFromACSE(res.Responding), opts)
	c.aprofilePeer = peerCert
	return c, nil
}

// verifyAProfileAARE checks the server's authentication in an accepted
// AARE (IEC 62351-4 11.2.4.2): a missing mechanism-name is answered with
// an ABRT, an authentication value that fails verification with a
// P-ABORT.
func verifyAProfileAARE(ct *cotp.Conn, res *acse.Result, ap *aprofile.Config) (*x509.Certificate, error) {
	if res.Mechanism == nil {
		session.Abort(ct, presentation.WrapAbort(presentation.ContextACSE,
			acse.ABRTWithDiagnostic(acse.AbortSourceProvider, acse.AbortDiagMechanismRequired)))
		return nil, &AProfileError{Err: errors.New("the server's AARE names no authentication mechanism")}
	}
	if res.AuthValue == nil || !aprofile.IsValue(res.AuthValue) {
		session.Abort(ct, nil)
		return nil, &AProfileError{Err: errors.New("the server's AARE carries no A-profile authentication value")}
	}
	val, err := aprofile.Parse(res.AuthValue)
	if err == nil {
		var cert *pki.Certificate
		if cert, err = ap.Verifier.Verify(val); err == nil {
			return cert.Certificate, nil
		}
	}
	session.Abort(ct, nil) // P-ABORT
	return nil, &AProfileError{Err: err}
}

// AProfileError is an association abandoned because the peer's IEC
// 62351-4 A-profile authentication failed verification. Err wraps the
// aprofile error (ErrCertificate, ErrTime, ErrReplay, ErrSignature, ...).
type AProfileError struct{ Err error }

func (e *AProfileError) Error() string {
	return "mms: A-profile authentication of the peer failed: " + e.Err.Error()
}
func (e *AProfileError) Unwrap() error { return e.Err }

// PeerAProfileCertificate returns the certificate the server authenticated
// with under the A-profile, nil without it.
func (c *Conn) PeerAProfileCertificate() *x509.Certificate { return c.aprofilePeer }

func startConn(raw net.Conn, fr *framing, logger *slog.Logger, negotiated InitiateRequest, responding ACSEIdentity, opts Options) *Conn {
	rt := opts.ReleaseTimeout
	if rt <= 0 {
		rt = 10 * time.Second
	}
	called := negotiated.MaxServOutstandingCalled
	if called < 1 {
		called = 1
	}
	if called > 16 {
		called = 16
	}
	c := &Conn{
		served:         make(chan struct{}, called),
		fr:             fr,
		raw:            raw,
		log:            logger,
		negotiate:      negotiated,
		responding:     responding,
		state:          StateConnected,
		nextID:         1,
		pending:        make(map[uint32]chan result),
		readerDone:     make(chan struct{}),
		wlock:          make(chan struct{}, 1),
		releaseTimeout: rt,
		concluded:      make(chan struct{}, 1),
		released:       make(chan error, 1),
	}
	go c.readLoop()
	if fr.sec != nil {
		go c.rekeyLoop(30 * time.Second)
	}
	return c
}

// RespondingIdentity returns the ACSE identity the peer answered with in its
// AARE. It is zero when the peer omitted it, which is legal — and which a
// proxy has to reproduce faithfully rather than inventing one.
func (c *Conn) RespondingIdentity() ACSEIdentity { return c.responding }

// MaxServOutstanding returns the negotiated maximum outstanding services.
func (c *Conn) MaxServOutstanding() int { return c.negotiate.MaxServOutstanding }

// State reports the lifecycle state of the association.
// It becomes StateClosed as soon as
// the reader goroutine sees the transport end, so a peer that drops the
// association is visible without issuing a request first.
func (c *Conn) State() State {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

// closedChan is already closed, and stands in for the reader's channel on a
// connection that was never dialled: such a connection is closed, and a
// caller waiting on it must not block forever.
var closedChan = func() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

// Done returns a channel closed when the association ends, whether from
// Close, a peer disconnect or a transport error — the push counterpart to
// polling State.
// By the time it fires, State reports StateClosed and Err reports
// the cause. The channel is never reopened; a Conn is not redialled.
func (c *Conn) Done() <-chan struct{} {
	// readerDone is fixed at construction, so no lock is needed.
	if c.readerDone == nil {
		return closedChan
	}
	return c.readerDone
}

// Err returns the error that ended the association, or nil while it is
// still up. A conclude issued by Close reports net.ErrClosed; a peer
// disconnect reports the transport error (io.EOF for a clean close).
func (c *Conn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == StateConnected || c.state == StateConnecting {
		return nil
	}
	return c.closeErr
}

// OnInformationReport registers a handler for unconfirmed information
// reports (used by ACSI reporting) and returns a function that removes it
// again. Handlers are additive and are called in registration order: an
// association carrying several report subscriptions delivers every report
// to all of them, so a later registration never silences an earlier one.
//
// Handlers must be registered before enabling any report; they run on the
// connection's reader goroutine and must not block. The returned remove
// func is idempotent and safe to call from any goroutine, including from
// within a handler.
func (c *Conn) OnInformationReport(h func(*InformationReport)) (remove func()) {
	if h == nil {
		return func() {}
	}
	c.mu.Lock()
	c.nextHandlerID++
	id := c.nextHandlerID
	c.reportHandlers = append(c.reportHandlers, reportHandler{id: id, fn: h})
	c.mu.Unlock()
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		for i, e := range c.reportHandlers {
			if e.id == id {
				// Copy rather than shift in place: the reader goroutine may
				// be iterating a snapshot backed by this array.
				c.reportHandlers = append(c.reportHandlers[:i:i], c.reportHandlers[i+1:]...)
				return
			}
		}
	}
}

// OnRawUnconfirmed registers a handler receiving the undecoded content of
// every unconfirmed PDU, before the decoded report handlers run, and returns a
// function that removes it again. It exists for proxies and diagnostics that
// must reproduce or record exactly what arrived. Like OnInformationReport,
// handlers are additive, run on the reader goroutine and must not block.
func (c *Conn) OnRawUnconfirmed(h func(pdu []byte)) (remove func()) {
	if h == nil {
		return func() {}
	}
	c.mu.Lock()
	c.nextHandlerID++
	id := c.nextHandlerID
	c.rawUnconfHandlers = append(c.rawUnconfHandlers, rawUnconfHandler{id: id, fn: h})
	c.mu.Unlock()
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		for i, e := range c.rawUnconfHandlers {
			if e.id == id {
				c.rawUnconfHandlers = append(c.rawUnconfHandlers[:i:i], c.rawUnconfHandlers[i+1:]...)
				return
			}
		}
	}
}

// Negotiated returns the association parameters agreed during the initiate
// exchange. A proxy replays these so its own clients see the capabilities the
// real device advertised, in particular the servicesSupported bit-string that
// clients gate feature use on.
func (c *Conn) Negotiated() InitiateRequest { return c.negotiate }

func (c *Conn) readLoop() {
	defer close(c.readerDone)
	if c.fr.sec != nil {
		// A dropped transport skips the signed release exchange.
		defer c.fr.sec.Close()
	}
	for {
		pdu, err := c.fr.recvMMS()
		if err != nil {
			var rs *releaseSignal
			if errors.As(err, &rs) {
				err = c.handleRelease(rs)
				if err == nil {
					continue
				}
			}
			c.failAll(err)
			return
		}
		c.dispatch(pdu)
	}
}

func (c *Conn) dispatch(pdu []byte) {
	dec := asn1.NewDecoder(pdu)
	tag, content, err := dec.ReadTLV()
	if err != nil {
		c.log.Warn("mms: bad PDU", "err", err)
		return
	}
	if c.log.Enabled(context.Background(), slog.LevelDebug) {
		c.log.Debug("mms: rx PDU", "tag", tag.String(), "len", len(pdu), "hex", fmt.Sprintf("%x", pdu))
	}
	switch tag {
	case tagConfirmedResponse, tagConfirmedError:
		id, body, err := splitInvoke(content)
		if err != nil {
			c.log.Warn("mms: bad confirmed PDU", "err", err)
			return
		}
		var r result
		if tag == tagConfirmedResponse {
			r.pdu = body
		} else {
			r.err = decodeServiceError(tag, body)
		}
		c.deliver(id, r)
	case tagRejectPDU:
		id, err := c.deliverReject(content)
		if err != nil {
			c.log.Warn("mms: bad reject PDU", "err", err)
			return
		}
		_ = id
	case tagUnconfirmed:
		c.handleUnconfirmed(content)
	case tagConcludeResponse, tagConcludeResponseLegacy:
		// Peer accepted our conclude; the reader will see EOF next, or the
		// release under E2E.
		select {
		case c.concluded <- struct{}{}:
		default:
		}
	case tagCancelResponse, tagCancelError:
		c.deliverCancel(tag, content)
	case tagConfirmedRequest:
		// A request from the server: the file reads of an ObtainFile this
		// end asked for. Served off the reader, which has to keep
		// delivering the responses the ObtainFile is waiting on. A server
		// past the negotiated maxServOutstandingCalled is not answered:
		// that would grow without bound behind a stalled transport.
		select {
		case c.served <- struct{}{}:
			go func() {
				defer func() { <-c.served }()
				c.serveRequest(content)
			}()
		default:
			c.log.Debug("mms: server exceeds maxServOutstandingCalled; request dropped")
		}
	default:
		c.log.Debug("mms: unhandled PDU tag", "tag", tag.String())
	}
}

// splitInvoke reads the leading invokeID of a confirmed PDU and returns
// the invoke id plus the remaining service-specific content. The invokeID
// is a universal INTEGER in ConfirmedResponsePDU but is context-tagged
// [0] in ConfirmedErrorPDU in the MMS module 61850 uses, so accept either.
func splitInvoke(content []byte) (uint32, []byte, error) {
	dec := asn1.NewDecoder(content)
	tag, idBytes, err := dec.ReadTLV()
	if err != nil {
		return 0, nil, err
	}
	if tag != asn1.TagInteger && tag != asn1.ContextPrimitive(0) {
		return 0, nil, fmt.Errorf("mms: unexpected invokeID tag %v: %w", tag, asn1.ErrUnexpected)
	}
	id, err := asn1.DecodeUint(idBytes)
	if err != nil {
		return 0, nil, err
	}
	return uint32(id), dec.Rest(), nil
}

// deliverReject parses a RejectPDU (originalInvokeID [0] IMPLICIT
// Unsigned32 OPTIONAL, rejectReason CHOICE) and delivers a ServiceError.
func (c *Conn) deliverReject(content []byte) (uint32, error) {
	dec := asn1.NewDecoder(content)
	var id uint32
	if idBytes, ok, err := dec.Optional(asn1.ContextPrimitive(0)); err != nil {
		return 0, err
	} else if ok {
		n, _ := asn1.DecodeUint(idBytes)
		id = uint32(n)
	}
	se := &ServiceError{Rejected: true}
	if dec.More() {
		tag, rr, err := dec.ReadTLV()
		if err == nil {
			se.Class = uint8(tag.Number)
			if n, err := asn1.DecodeInt(rr); err == nil {
				se.Code = uint8(n)
			}
			se.Detail = rejectReasonName(tag.Number, se.Code)
		}
	}
	c.deliver(id, result{err: se})
	return id, nil
}

func rejectReasonName(category uint32, code uint8) string {
	if category == 1 { // confirmed-requestPDU
		names := map[uint8]string{
			0: "other", 1: "unrecognized-service", 2: "unrecognized-modifier",
			3: "invalid-invokeID", 4: "invalid-argument", 5: "invalid-modifier",
			6: "max-serv-outstanding-exceeded", 8: "max-recursion-exceeded",
			9: "value-out-of-range",
		}
		if s, ok := names[code]; ok {
			return s
		}
	}
	return fmt.Sprintf("reject category %d code %d", category, code)
}

func (c *Conn) deliver(id uint32, r result) {
	c.mu.Lock()
	ch, ok := c.pending[id]
	if ok {
		delete(c.pending, id)
	}
	c.mu.Unlock()
	if ok {
		ch <- r
	} else {
		c.log.Warn("mms: response for unknown invoke id", "id", id)
	}
}

func (c *Conn) failAll(err error) {
	c.mu.Lock()
	if c.state == StateConnected {
		c.closeErr = err // first cause wins; Close records its own
	} else {
		err = c.closeErr
	}
	c.state = StateClosed
	pending := c.pending
	c.pending = make(map[uint32]chan result)
	cancels := c.cancels
	c.cancels = nil
	c.mu.Unlock()
	for _, ch := range pending {
		ch <- result{err: err}
	}
	for _, ch := range cancels {
		// A response may already be buffered while Cancel is returning.
		select {
		case ch <- err:
		default:
		}
	}
}

// call sends a confirmed request wrapping the fully-encoded service
// element and waits for the matching response, both bounded by ctx.
func (c *Conn) call(ctx context.Context, service *asn1.Element) ([]byte, error) {
	o, err := c.StartContext(ctx, service)
	if err != nil {
		return nil, err
	}
	return o.Wait(ctx)
}

// closeWriteGrace bounds the conclude, release or abort that Close and Abort
// try to send. Closing the transport is what ends a writer stalled on the
// socket, so it must not wait behind one.
const closeWriteGrace = 2 * time.Second

// send writes one PDU under the write lock, bounded by ctx. Nothing is sent
// once ctx has ended; waiting for another writer stops when ctx ends; and a
// write still blocked on the socket when ctx ends is interrupted. An
// interrupted write may have sent part of its PDU, after which the stream
// cannot be trusted, so the transport is then closed and every outstanding
// request fails.
func (c *Conn) send(ctx context.Context, write func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case c.wlock <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-c.wlock }()
	if ctx.Done() == nil {
		return write()
	}
	fired := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		c.raw.SetWriteDeadline(aLongTimeAgo)
		close(fired)
	})
	err := write()
	if stop() {
		return err
	}
	<-fired
	if err != nil {
		c.raw.Close() // the reader then fails every outstanding request
		return fmt.Errorf("mms: write interrupted, association closed: %w", ctx.Err())
	}
	c.raw.SetWriteDeadline(time.Time{})
	return nil
}

// sendClosing is send for the PDUs that end an association, bounded by
// closeWriteGrace.
func (c *Conn) sendClosing(write func() error) error {
	ctx, cancel := context.WithTimeout(context.Background(), closeWriteGrace)
	defer cancel()
	return c.send(ctx, write)
}

// Close releases the association (best-effort MMS conclude) and closes
// the transport.
func (c *Conn) Close() error {
	c.mu.Lock()
	if c.state != StateConnected {
		c.mu.Unlock()
		return nil
	}
	// Concurrent callers see StateClosing until the reader has drained.
	c.state = StateClosing
	c.closeErr = net.ErrClosed
	c.mu.Unlock()

	// Best-effort conclude, then ACSE/session release. Ignore errors.
	if c.fr.sec != nil {
		c.closeE2E()
	} else {
		conclude := asn1.Prim(tagConcludeRequest, nil).Encode()
		c.sendClosing(func() error { return c.fr.sendMMS(conclude) })
	}

	err := c.raw.Close()
	<-c.readerDone // the reader's failAll moves the state to StateClosed
	c.mu.Lock()
	c.state = StateClosed
	c.mu.Unlock()
	return err
}

func decodeServiceError(tag asn1.Tag, body []byte) error {
	if tag == tagRejectPDU {
		return &ServiceError{Rejected: true, Detail: "rejectPDU"}
	}
	// ConfirmedErrorPDU carries serviceError { errorClass [n] CHOICE }.
	// The nesting varies by module (serviceError [2] { errorClass [0] {
	// class [n] value } }), so drill to the innermost primitive
	// context-specific element: its tag number is the error class and its
	// content is the code.
	se := &ServiceError{}
	class, code, ok := drillErrorClass(body, 0)
	if ok {
		se.Class = class
		se.Code = code
	}
	return se
}

// drillErrorClass descends constructed context-specific elements to the
// first primitive context-specific element, returning its tag number and
// integer value.
func drillErrorClass(body []byte, depth int) (class, code uint8, ok bool) {
	if depth > 8 {
		return 0, 0, false
	}
	dec := asn1.NewDecoder(body)
	for dec.More() {
		tag, content, err := dec.ReadTLV()
		if err != nil {
			return 0, 0, false
		}
		if tag.Class != asn1.ClassContextSpecific {
			continue
		}
		if tag.Constructed {
			if c, v, found := drillErrorClass(content, depth+1); found {
				return c, v, true
			}
			continue
		}
		n, _ := asn1.DecodeInt(content)
		return uint8(tag.Number), uint8(n), true
	}
	return 0, 0, false
}

// handleRelease processes a release APDU received by the client. A release
// response ends the association (nil is never returned for it); a release
// request from the server is answered.
func (c *Conn) handleRelease(rs *releaseSignal) error {
	err := c.fr.checkRelease(rs)
	if rs.response {
		select {
		case c.released <- err:
		default:
		}
		if err != nil {
			return err
		}
		return net.ErrClosed
	}
	if err != nil {
		c.fr.sendAbort()
		return err
	}
	if err := c.fr.sendRelease(true); err != nil {
		return err
	}
	return net.ErrClosed
}

// PeerSecurity returns the authenticated E2E peer; the zero value when the
// association is not E2E-secured.
func (c *Conn) PeerSecurity() E2EPeer {
	if c.fr == nil || c.fr.sec == nil {
		return E2EPeer{}
	}
	return c.fr.sec.Peer()
}

// closeE2E performs the orderly end of an E2E association: MMS conclude,
// then the signed ACSE release (IEC 62351-4 13.1.10, 15.3.5).
func (c *Conn) closeE2E() {
	timer := time.NewTimer(c.releaseTimeout)
	defer timer.Stop()
	conclude := asn1.Prim(tagConcludeRequest, nil).Encode()
	if err := c.sendClosing(func() error { return c.fr.sendMMS(conclude) }); err != nil {
		return
	}
	select {
	case <-c.concluded:
	case <-c.readerDone:
		return
	case <-timer.C:
		return
	}
	if err := c.sendClosing(func() error { return c.fr.sendRelease(false) }); err != nil {
		return
	}
	select {
	case err := <-c.released:
		if err != nil {
			c.log.Warn("mms: e2e release response not verified", "err", err)
		}
	case <-c.readerDone:
	case <-timer.C:
		c.log.Warn("mms: e2e release timed out")
	}
}

// rekeyLoop keeps an idle E2E association within its rekey interval: when a
// rekey is due and no PDU has carried it, it sends an Identify request to
// carry it (IEC 62351-4 13.3.2 f)), and it aborts an association whose
// rekey was never acknowledged.
func (c *Conn) rekeyLoop(interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-c.readerDone:
			return
		case <-tick.C:
		}
		sec := c.fr.sec
		if sec.RekeyOverdue(2 * c.releaseTimeout) {
			c.log.Warn("mms: e2e rekey not acknowledged; aborting")
			c.Abort()
			return
		}
		if sec.RekeyDue() {
			ctx, cancel := context.WithTimeout(context.Background(), c.releaseTimeout)
			c.call(ctx, asn1.Prim(asn1.ContextPrimitive(svcIdentify), nil))
			cancel()
		}
	}
}
