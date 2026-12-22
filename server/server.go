// Package server is the high-level IEC 61850 ACSI server. It serves a
// data model (built from SCL or programmatically) over MMS to clients,
// with hooks for write access and control, and an atomic Update API for
// the process side to drive value changes.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dscsystems/go-iec61850/iec62351/aprofile"
	"github.com/dscsystems/go-iec61850/iec62351/e2e"
	"github.com/dscsystems/go-iec61850/internal/netretry"
	"github.com/dscsystems/go-iec61850/mms"
	"github.com/dscsystems/go-iec61850/model"
	"github.com/dscsystems/go-iec61850/secevent"
)

// Server serves one IED data model over MMS.
type Server struct {
	model *model.Model
	log   *slog.Logger
	tls   *tls.Config

	mu       sync.RWMutex // guards model values
	writeH   func(*model.DataAttribute, *mms.Value) error
	identity Identity
	reports  *reportManager
	logs     *logManager
	// svcbs are the sampled-value control blocks (svcb.go).
	svcbs map[string]*svcbState
	// tracker finds the LTRK service tracking objects (tracking.go).
	tracker   *tracker
	svMu      sync.Mutex // guards svH and svQueue
	svH       func(SVControlEvent)
	svQueue   []SVControlEvent
	svDeliver sync.Mutex // serialises OnSVControl calls

	// logCapacity is how many entries each log keeps; see WithLogCapacity.
	logCapacity int

	ctlMu    sync.RWMutex
	controls map[model.ObjectReference]ControlHandler

	files *fileStore

	numOfSG uint8
	sgs     map[string]*sgManager // by logical device name

	// reportBufSize is the default buffered-report depth; see
	// WithReportBufferSize.
	reportBufSize int

	// authenticate decides on associations (WithAuthenticator).
	authenticate func(mms.AssociationRequest) error
	// e2e enables IEC 62351-4 native mode (WithE2E).
	e2e         *e2e.ServerConfig
	e2eRequired bool
	aprofile    *aprofile.Config
	apRequired  bool
	// aeIdentity is the responding ACSE identity (WithAEIdentity).
	aeIdentity *mms.ACSEIdentity
	// handshakeTimeout bounds association setup (WithHandshakeTimeout).
	handshakeTimeout time.Duration
	// writeTimeout bounds each PDU written to a client (WithWriteTimeout).
	writeTimeout time.Duration
	// frameTimeout bounds the completion of a frame a client started
	// (WithFrameTimeout); idleTimeout disconnects a silent association
	// (WithIdleTimeout).
	frameTimeout time.Duration
	idleTimeout  time.Duration
	// secPolicy configures the security events (WithSecurityPolicy);
	// secDisp delivers them, and is closed by Close when secOwned.
	secPolicy secevent.Policy
	secDisp   *secevent.Dispatcher
	secOwned  bool
	events    *secevent.Emitter
	// connWG counts the connection goroutines, so Close can let them
	// report their end before closing the dispatcher.
	connWG sync.WaitGroup
	// deletableLogs lets clients delete log entries (WithDeletableLogs).
	deletableLogs bool
	// status is the Status service's answer: logical<<8 | physical.
	status atomic.Uint32

	// writable is the set of functional constraints clients may write
	// with SetDataValues; see WithWritableFCs.
	writable map[model.FC]bool

	selMu      sync.Mutex
	selections map[model.ObjectReference]*selection

	lnMu sync.Mutex
	lns  net.Listener

	connMu sync.Mutex
	conns  map[*mms.ServerConn]struct{}
	// closed is set by Close under connMu: an association whose handshake
	// completes afterwards is closed at once instead of registered.
	closed bool
	// setup holds the transports of connections still setting up, which
	// Close interrupts.
	setup    map[net.Conn]struct{}
	open     int // slots taken: established associations and those setting up
	maxConns int
	connH    func(ConnectionEvent)

	// timeQuality is the quality of the server's clock, stamped on every
	// time the server produces. It holds the quality plus one, so that
	// zero means "not set" and every quality octet, 0 included, can be
	// stored. See SetTimeQuality.
	timeQuality atomic.Uint32
}

// ConnectionState is what happened to a client connection.
type ConnectionState uint8

const (
	// ConnectionOpened is an association that completed its handshake.
	ConnectionOpened ConnectionState = iota
	// ConnectionClosed is an association that has ended, by either side.
	ConnectionClosed
	// ConnectionRefused is a connection dropped without an association
	// because the server was already at its maximum.
	ConnectionRefused
)

// String returns "opened", "closed" or "refused".
func (c ConnectionState) String() string {
	switch c {
	case ConnectionOpened:
		return "opened"
	case ConnectionClosed:
		return "closed"
	case ConnectionRefused:
		return "refused"
	}
	return fmt.Sprintf("ConnectionState(%d)", uint8(c))
}

// ConnectionEvent describes a change in the server's client connections.
type ConnectionEvent struct {
	// Peer is the client's transport address in text.
	Peer string
	// Addr is the same address as a net.Addr, so a *net.TCPAddr yields the
	// client's IP on its own. It is set for every event, a refused
	// connection included — that one has no association to read it from.
	Addr net.Addr
	// State says what happened to it.
	State ConnectionState
	// Open is the number of connections held just after the event,
	// counting associations still setting up.
	Open int
	// Conn is the association. It is nil for a refused connection, which
	// never became one. Closing it disconnects the client.
	Conn *mms.ServerConn
}

// Identity is returned by the Identify service.
type Identity struct {
	Vendor   string // vendorName
	Model    string // modelName
	Revision string // revision
}

// Option configures a Server.
type Option func(*Server)

// WithLogger sets the diagnostic logger.
func WithLogger(l *slog.Logger) Option { return func(s *Server) { s.log = l } }

// WithTLS enables TLS per IEC 62351-3.
//
// A server given a TLS listener of its own through Serve should be given
// the listener's config here too when that config verifies clients in a
// hook (VerifyConnection or VerifyPeerCertificate, as
// iec62351.ServerConfig's does): security events then report a client
// with a certificate as verified, which the connection state alone does
// not show.
func WithTLS(cfg *tls.Config) Option { return func(s *Server) { s.tls = cfg } }

// WithIdentity sets the Identify response.
func WithIdentity(id Identity) Option { return func(s *Server) { s.identity = id } }

// WithFileStore enables MMS file services backed by fsys (for example
// os.DirFS("/var/comtrade")).
func WithFileStore(fsys fs.FS) Option {
	return func(s *Server) { s.files = newFileStore(fsys) }
}

// WithWritableFCs sets the functional constraints whose data attributes
// clients may write, replacing the default of SP, SV and SE. CF, DC and BL
// are writable in IEC 61850-7-2 but change configuration, descriptions
// and blocking, so a server opts in to them.
//
// ST, MX, OR, EX and SG are never writable: IEC 61850-7-2 makes status,
// measurements, originators, extensions and active settings read-only,
// and a listed one is ignored. Control (CO), report (RP, BR) and setting
// group control block attributes have their own services and rules.
func WithWritableFCs(fcs ...model.FC) Option {
	return func(s *Server) { s.writable = fcSet(fcs...) }
}

func fcSet(fcs ...model.FC) map[model.FC]bool {
	set := make(map[model.FC]bool, len(fcs))
	for _, fc := range fcs {
		switch fc {
		case model.ST, model.MX, model.OR, model.EX, model.SG:
			continue
		}
		set[fc] = true
	}
	return set
}

// WithMaxConnections caps the number of client connections served at once.
// A client arriving at the cap is dropped at the transport, before any
// association is set up, and reported as ConnectionRefused. Zero, the
// default, is unlimited.
func WithMaxConnections(n int) Option {
	return func(s *Server) { s.maxConns = n }
}

// WithReportBufferSize sets how many reports a buffered control block
// retains while no subscriber is enabled. It is the default for the blocks
// that do not set a MaxQueueSize of their own; zero keeps the library's
// default of 256.
func WithReportBufferSize(n int) Option {
	return func(s *Server) { s.reportBufSize = n }
}

// WithTimeQuality sets the initial quality of the server's clock. See
// SetTimeQuality.
func WithTimeQuality(q mms.TimeQuality) Option {
	return func(s *Server) { s.SetTimeQuality(q) }
}

// SetTimeQuality states the quality of the server's clock: whether leap
// seconds are known, whether the clock has failed or lost synchronisation,
// and how many bits of the fraction are accurate. Every time the server
// stamps from then on carries it — Tx.SetTimestampNow and Tx.Now, and the
// setting group's LActTm — so a device whose time source is lost can say so
// rather than serve times that look synchronised. It is safe to call while
// serving. Until it is called the server uses mms.DefaultTimeQuality.
func (s *Server) SetTimeQuality(q mms.TimeQuality) {
	s.timeQuality.Store(uint32(q) + 1)
}

// TimeQuality returns the quality the server stamps its times with.
func (s *Server) TimeQuality() mms.TimeQuality {
	if v := s.timeQuality.Load(); v != 0 {
		return mms.TimeQuality(v - 1)
	}
	return mms.DefaultTimeQuality
}

// now is the current time as a UtcTime carrying the server's clock
// quality.
func (s *Server) now() *mms.Value {
	return mms.NewUTCTime(time.Now(), s.TimeQuality())
}

// WithSettingGroups enables setting-group handling with numOfSG groups for
// every logical device that has SG/SE setting attributes. An SGCB is
// materialised into each such device's LLN0.
func WithSettingGroups(numOfSG uint8) Option {
	return func(s *Server) { s.numOfSG = numOfSG }
}

// buildSettingGroups creates one setting-group manager per logical device
// that has setting attributes, and materialises its SGCB. Exactly one
// manager per device, because each one appends an SGCB to LLN0: two
// managers for one device would leave two SGCB objects in the model, and a
// write would reach the one the read path does not resolve.
//
// A device that declares its groups in SCL uses the declared count, active
// group and reservation time; otherwise WithSettingGroups supplies a
// default count for every device. Declared wins where both are present,
// because the configuration states the device's own answer.
func (s *Server) buildSettingGroups() {
	s.sgs = make(map[string]*sgManager)
	for _, ld := range s.model.Devices {
		declared := declaredSettingGroups(ld)
		n := s.numOfSG
		resvTms := 0
		if declared != nil {
			if declared.NumOfSGs > 0 {
				n = uint8(declared.NumOfSGs)
			}
			resvTms = declared.ResvTms
		}
		if n == 0 {
			continue
		}
		mgr := newSGManager(ld, n, resvTms, s.now, declared != nil)
		if mgr == nil {
			continue
		}
		mgr.seedGroups(s.model.SettingGroups)
		if declared != nil && declared.ActSG > 0 {
			mgr.actSG = uint8(declared.ActSG)
			mgr.sgcb.Attribute("ActSG").Value = mms.NewUint8(mgr.actSG)
		}
		s.sgs[ld.Name] = mgr
	}
}

// declaredSettingGroups returns the setting-group declaration of a logical
// device, which IEC 61850-6 puts on its LLN0.
func declaredSettingGroups(ld *model.LogicalDevice) *model.SettingControl {
	for _, ln := range ld.Nodes {
		if ln.SettingControl != nil && ln.SettingControl.NumOfSGs > 0 {
			return ln.SettingControl
		}
	}
	return nil
}

// New returns a server serving m.
func New(m *model.Model, opts ...Option) *Server {
	s := &Server{
		writeTimeout: 30 * time.Second,
		frameTimeout: 30 * time.Second,
		model:        m,
		log:          slog.New(slog.DiscardHandler),
		identity:     Identity{Vendor: "go-iec61850", Model: m.Name, Revision: "0.1"},
		conns:        make(map[*mms.ServerConn]struct{}),
		setup:        make(map[net.Conn]struct{}),
		writable:     fcSet(model.SP, model.SV, model.SE),
	}
	for _, opt := range opts {
		opt(s)
	}
	s.startEvents()
	// Setting groups must be materialised before the report engine so the
	// SGCB appears in the model.
	s.buildSettingGroups()
	// Publish the GOOSE, sampled-value and log control blocks the model
	// carries, so a client browsing control blocks finds them.
	materialiseControlBlocks(m)
	// Materialise report control blocks into the model and prepare the
	// report engine.
	s.reports = newReportManager(s)
	// Logs come after the report engine, whose dataset resolution and
	// EntryID source they share.
	s.logs = newLogManager(s)
	s.svcbs = buildSVCBStates(m)
	s.tracker = buildTracker(m)
	return s
}

// OnWrite registers a handler consulted before applying a client write.
// Returning a non-nil error (for example server.ErrAccessDenied) rejects
// the write with the corresponding MMS DataAccessError.
//
// The handler runs while the server holds the model's write lock, so that
// the check and the change it guards are one step for every client. It
// must therefore return promptly, and must not call Update or Read on the
// server: those take the same lock and deadlock. A handler that has more
// to change does it from another goroutine, for instance go srv.Update(...).
//
// It may be called while serving: the handler is swapped under the model
// lock, which every write holds while consulting it.
func (s *Server) OnWrite(h func(da *model.DataAttribute, v *mms.Value) error) {
	s.mu.Lock()
	s.writeH = h
	s.mu.Unlock()
}

// ListenAndServe binds to addr and serves associations until the listener
// is closed.
func (s *Server) ListenAndServe(addr string) error {
	var ln net.Listener
	var err error
	if s.tls != nil {
		ln, err = tls.Listen("tcp", addr, s.tls)
	} else {
		ln, err = net.Listen("tcp", addr)
	}
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// Serve accepts associations on ln until it is closed.
func (s *Server) Serve(ln net.Listener) error {
	s.lnMu.Lock()
	s.lns = ln
	s.lnMu.Unlock()
	var backoff netretry.Backoff
	for {
		raw, err := ln.Accept()
		if err != nil {
			// A transient failure (EMFILE, ENFILE, ECONNABORTED…) must not
			// end the server: once descriptors are freed it serves again.
			// A closed listener, or a failure that says it is permanent,
			// still ends it.
			if netretry.Temporary(err) && !s.isClosed() {
				d := backoff.Next()
				s.log.Error("server: accept failed; retrying", "err", err, "retry_in", d)
				s.events.Emit(secevent.Event{Kind: secevent.KindConnAcceptError, Err: err,
					Detail: "accept failed; retrying in " + d.String()})
				time.Sleep(d)
				continue
			}
			return err
		}
		backoff.Reset()
		if !s.trackConn() {
			raw.Close()
			continue
		}
		go func() {
			defer s.connWG.Done()
			s.serveConn(raw)
		}()
	}
}

// trackConn counts a connection goroutine about to start; false once Close has
// run, when no more are started.
func (s *Server) trackConn() bool {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.closed {
		return false
	}
	s.connWG.Add(1)
	return true
}

func (s *Server) isClosed() bool {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	return s.closed
}

// initiate is the MMS Initiate this server answers with. Its
// servicesSupported bitmap lists exactly the services the handler
// implements: clients gate features on it, so an unimplemented service
// must not appear and an implemented one must not be missing.
func (s *Server) initiate() mms.InitiateRequest {
	init := mms.DefaultServerInitiate()
	services := []int{
		mms.ServiceGetNameList, mms.ServiceIdentify, mms.ServiceRead, mms.ServiceWrite,
		mms.ServiceGetVariableAccessAttributes,
		mms.ServiceDefineNamedVariableList, mms.ServiceGetNamedVariableListAttributes,
		mms.ServiceDeleteNamedVariableList,
		mms.ServiceInformationReport, mms.ServiceConclude, mms.ServiceStatus,
		mms.ServiceCancel,
	}
	// Journals are listed and read only when the model has logs.
	if len(s.logs.journals) > 0 {
		services = append(services, mms.ServiceReadJournal, mms.ServiceReportJournalStatus)
		if s.deletableLogs {
			services = append(services, mms.ServiceInitializeJournal)
		}
	}
	if s.files != nil {
		services = append(services, mms.ServiceFileOpen, mms.ServiceFileRead,
			mms.ServiceFileClose, mms.ServiceFileDirectory)
		if _, ok := s.files.fsys.(WritableFS); ok {
			services = append(services, mms.ServiceFileDelete, mms.ServiceObtainFile)
		}
		if _, ok := s.files.fsys.(RenameFS); ok {
			services = append(services, mms.ServiceFileRename)
		}
	}
	init.Services = mms.NewServiceSupport(services...)
	return init
}

func (s *Server) serveConn(raw net.Conn) {
	defer raw.Close()
	addr := raw.RemoteAddr()
	peer := addr.String()
	start := time.Now()
	var session uint64
	if s.events.Enabled() {
		session = secevent.NextSessionID()
		s.emitConn(raw, session, start, secevent.Event{Kind: secevent.KindConnAccepted})
	}

	// The slot is taken before the handshake, so a flood of half-open
	// connections cannot outrun the limit.
	open, ok := s.takeSlot()
	if !ok {
		s.log.Warn("server: connection refused", "peer", peer, "max", s.maxConns)
		s.emitConn(raw, session, start, secevent.Event{Kind: secevent.KindConnRejectedLimit,
			Action: secevent.Rejected, Detail: "connection limit reached (" + strconv.Itoa(s.maxConns) + ")"})
		s.notifyConn(ConnectionEvent{Peer: peer, Addr: addr, State: ConnectionRefused, Open: open})
		return
	}
	if !s.beginSetup(raw) {
		s.releaseSlot()
		s.emitConn(raw, session, start, closedLocally(start, "server closing"))
		return
	}

	init := s.initiate()
	ht := s.handshakeTimeout
	if ht == 0 {
		ht = 10 * time.Second
	}
	// One deadline covers the whole setup: the TLS handshake, then the
	// OSI and ACSE exchange.
	deadline := time.Now().Add(ht)
	if err := handshakeTLS(raw, deadline); err != nil {
		s.log.Warn("server: TLS handshake failed", "peer", peer, "err", err)
		s.endSetup(raw)
		if errors.Is(err, net.ErrClosed) {
			s.emitConn(raw, session, start, closedLocally(start, "closed locally during TLS handshake"))
		} else {
			s.emitConn(raw, session, start, tlsFailure(err))
		}
		s.releaseSlot()
		return
	}
	sc, err := mms.AcceptConnOpts(raw, mms.AcceptOptions{Initiate: &init, Authenticate: s.authenticate,
		E2E: s.e2e, E2ERequired: s.e2eRequired, AProfile: s.aprofile, AProfileRequired: s.apRequired,
		Responding: s.aeIdentity, HandshakeTimeout: max(time.Until(deadline), time.Millisecond),
		WriteTimeout: s.writeTimeout, FrameTimeout: s.frameTimeout, IdleTimeout: s.idleTimeout,
		Events: s.events, SessionID: session, TLSVerifiesPeer: s.tlsVerifiesPeer()})
	s.endSetup(raw)
	if err != nil {
		s.log.Warn("server: association setup failed", "peer", peer, "err", err)
		s.releaseSlot()
		return
	}
	s.connMu.Lock()
	if s.closed {
		// Close ran while the handshake was finishing: the client already
		// has its AARE, so the association has to be torn down here.
		s.connMu.Unlock()
		s.releaseSlot()
		sc.Close()
		return
	}
	s.conns[sc] = struct{}{}
	open = s.open
	s.connMu.Unlock()
	defer func() {
		s.connMu.Lock()
		delete(s.conns, sc)
		s.connMu.Unlock()
		open := s.releaseSlot()
		s.reports.disableConn(sc)
		s.releaseSelections(sc)
		s.mu.Lock()
		s.releaseSVCBs(sc)
		s.mu.Unlock()
		s.flushSV()
		sc.Close() // closes the transport and the unconfirmed writer
		s.notifyConn(ConnectionEvent{Peer: peer, Addr: addr, State: ConnectionClosed, Open: open, Conn: sc})
	}()

	s.log.Info("server: association established", "peer", sc.Peer)
	s.notifyConn(ConnectionEvent{Peer: peer, Addr: addr, State: ConnectionOpened, Open: open, Conn: sc})
	h := &handler{s: s}
	// Files the client left open are released with the association, so a
	// client that disconnects mid-transfer leaks nothing.
	defer h.releaseFiles()
	if err := sc.Serve(h); err != nil && err != net.ErrClosed {
		if errors.Is(err, mms.ErrFrameTimeout) || errors.Is(err, mms.ErrIdleTimeout) {
			s.log.Warn("server: association closed", "peer", sc.Peer, "err", err)
		} else {
			s.log.Debug("server: association ended", "peer", sc.Peer, "err", err)
		}
	}
}

// OnConnection registers a handler called when a client connection opens,
// closes, or is refused for exceeding the maximum. It runs on the
// connection's own goroutine — the close event before that goroutine
// finishes — so it must not block, and it must not call back into the
// server's Update.
//
// Registering a second handler replaces the first. Register before Serve,
// or the first clients may connect unobserved.
func (s *Server) OnConnection(h func(ConnectionEvent)) {
	s.connMu.Lock()
	s.connH = h
	s.connMu.Unlock()
}

func (s *Server) notifyConn(ev ConnectionEvent) {
	s.connMu.Lock()
	h := s.connH
	s.connMu.Unlock()
	if h != nil {
		h(ev)
	}
}

// OpenConnections returns how many client connections the server is
// holding, counting associations still setting up.
func (s *Server) OpenConnections() int {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	return s.open
}

// MaxConnections returns the configured limit, or 0 when unlimited.
func (s *Server) MaxConnections() int {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	return s.maxConns
}

// takeSlot reserves one connection slot, reporting the resulting count and
// whether the limit allowed it.
func (s *Server) takeSlot() (int, bool) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.maxConns > 0 && s.open >= s.maxConns {
		return s.open, false
	}
	s.open++
	return s.open, true
}

func (s *Server) releaseSlot() int {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.open > 0 {
		s.open--
	}
	return s.open
}

// Close stops accepting and closes open associations.
func (s *Server) Close() error {
	s.lnMu.Lock()
	if s.lns != nil {
		s.lns.Close()
	}
	s.lnMu.Unlock()
	s.connMu.Lock()
	s.closed = true
	for sc := range s.conns {
		sc.Close()
	}
	// Connections still in their TLS handshake or association setup end
	// too, rather than finishing it against a closed server.
	for raw := range s.setup {
		raw.Close()
	}
	s.connMu.Unlock()
	s.logs.close()
	s.closeEvents()
	return nil
}

// Update applies a batch of value changes atomically with respect to
// client reads. The transaction is the process side's entry point for
// pushing new measurement and status values.
func (s *Server) Update(fn func(tx *Tx)) {
	s.mu.Lock()
	tx := &Tx{s: s, changed: make(changeSet)}
	fn(tx)
	s.reports.onUpdate(tx.changed)
	s.logs.onUpdate(tx.changed)
	s.mu.Unlock()
}

// Read returns a snapshot value for a reference and FC (server-local, no
// network), useful for tests and the process side. It takes the model
// lock, so it must NOT be called from within an Update callback (which
// already holds the lock and would deadlock) — use Tx.Get there instead.
func (s *Server) Read(ref model.ObjectReference, fc model.FC) *mms.Value {
	s.mu.RLock()
	defer s.mu.RUnlock()
	da := s.model.Attribute(ref, fc)
	if da == nil {
		return nil
	}
	return daValue(da)
}

// WithE2E accepts IEC 62351-4 native-mode associations with end-to-end
// security. With required, plain associations are refused
// (application-context-name-not-supported).
func WithE2E(cfg *e2e.ServerConfig, required bool) Option {
	return func(s *Server) { s.e2e, s.e2eRequired = cfg, required }
}

// WithAProfile verifies clients authenticating with the IEC 62351-4
// A-security profile (compatibility mode) and answers with cfg's own
// authentication value. With required, clients that do not authenticate
// are refused. Without it the profile is optional (migration): a client
// that sends no authentication value is accepted unauthenticated, so set
// required once every client authenticates. Combine it with WithTLS: the
// profile requires TLS unless cfg.AllowWithoutTLS.
func WithAProfile(cfg *aprofile.Config, required bool) Option {
	return func(s *Server) { s.aprofile, s.apRequired = cfg, required }
}

// WithAEIdentity sets the responding ACSE identity (AP-title and
// AE-qualifier) of the server's associations. Under E2E it defaults to the
// AE title of the E2E identity.
func WithAEIdentity(id mms.ACSEIdentity) Option {
	return func(s *Server) { s.aeIdentity = &id }
}

// WithWriteTimeout bounds each PDU written to a client (default 30 s; zero
// or negative for none). A client that stops reading is disconnected when a
// write to it times out, instead of holding its goroutine for as long as it
// keeps the connection open.
func WithWriteTimeout(d time.Duration) Option {
	return func(s *Server) { s.writeTimeout = d }
}

// WithFrameTimeout bounds how long a client may take to complete a frame
// it has started sending (default 30 s; zero or negative for no limit). A
// client that stops mid-frame is disconnected instead of holding its
// connection, and one of the server's connection slots, indefinitely.
func WithFrameTimeout(d time.Duration) Option {
	return func(s *Server) { s.frameTimeout = d }
}

// WithIdleTimeout disconnects an association with no traffic in either
// direction for d (default: never). Reports sent to the client count as
// traffic. Some clients keep a quiet association open for hours and expect
// it to stay, so choose d longer than their polling or reporting period.
func WithIdleTimeout(d time.Duration) Option {
	return func(s *Server) { s.idleTimeout = d }
}

// WithHandshakeTimeout bounds the association handshake (default 10 s).
func WithHandshakeTimeout(d time.Duration) Option {
	return func(s *Server) { s.handshakeTimeout = d }
}

// handshakeTLS completes the TLS handshake of a TLS connection (crypto/tls
// or the OpenSSL engine) by deadline, before anything else is read from it.
// Done here rather than lazily on the first read, a failure is a TLS
// failure, not a garbled COTP connection request. Other connections pass.
func handshakeTLS(raw net.Conn, deadline time.Time) error {
	hc, ok := raw.(interface {
		HandshakeContext(context.Context) error
	})
	if !ok {
		return nil
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	return hc.HandshakeContext(ctx)
}
