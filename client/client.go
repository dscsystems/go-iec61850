// Package client is the high-level IEC 61850 ACSI client. It presents an
// IED as a data model addressed by object reference and functional
// constraint, layered on the MMS services in the mms package.
package client

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dscsystems/go-iec61850/iec62351/aprofile"
	"github.com/dscsystems/go-iec61850/iec62351/e2e"
	"github.com/dscsystems/go-iec61850/mms"
	"github.com/dscsystems/go-iec61850/model"
)

// Client is a connection to an IEC 61850 server (IED).
type Client struct {
	mc  *mms.Conn
	ctl *controlReports

	// timeQuality is the quality of this client's clock plus one, zero
	// when unset; see SetTimeQuality.
	timeQuality atomic.Uint32

	// sem holds one token per request the association allows outstanding;
	// see ReadAsync.
	semOnce sync.Once
	sem     chan struct{}
}

// closedChan stands in for the connection's Done channel when there is no
// connection to wait on.
var closedChan = func() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

// Option configures a Client.
type Option func(*mms.Options)

// WithTLS enables TLS per IEC 62351-3.
func WithTLS(cfg *tls.Config) Option { return func(o *mms.Options) { o.TLS = cfg } }

// WithTLSHandshake secures the connection with another TLS engine, such
// as an ossltls.Context's Handshake for the IEC 62351-4 native-mode suites
// crypto/tls lacks. It applies when WithTLS is not set.
func WithTLSHandshake(h func(ctx context.Context, raw net.Conn) (net.Conn, error)) Option {
	return func(o *mms.Options) { o.TLSHandshake = h }
}

// WithPassword sets an ACSE authentication password.
func WithPassword(pw string) Option { return func(o *mms.Options) { o.Password = pw } }

// WithTimeout bounds the whole connection establishment — TCP, TLS and the
// association handshake — as one budget (mms.Options.ConnectTimeout).
func WithTimeout(d time.Duration) Option { return func(o *mms.Options) { o.ConnectTimeout = d } }

// WithApplicationContext selects the ACSE application context the client
// proposes. The default, mms.ContextMMS, is what most servers expect; use
// mms.ContextACSI for a server that accepts only the IEC 61850 one.
func WithApplicationContext(c mms.ApplicationContext) Option {
	return func(o *mms.Options) { o.ApplicationContext = c }
}

// WithLogger sets the diagnostic logger.
func WithLogger(l *slog.Logger) Option { return func(o *mms.Options) { o.Logger = l } }

// Dial connects to an IED at "host:port".
func Dial(ctx context.Context, addr string, opts ...Option) (*Client, error) {
	var mo mms.Options
	for _, opt := range opts {
		opt(&mo)
	}
	mc, err := mms.Dial(ctx, addr, mo)
	if err != nil {
		return nil, err
	}
	c := &Client{mc: mc, ctl: newControlReports()}
	mc.OnInformationReport(c.ctl.handle)
	return c, nil
}

// MMS returns the underlying MMS connection for advanced use.
func (c *Client) MMS() *mms.Conn { return c.mc }

// Close releases the association.
func (c *Client) Close() error { return c.mc.Close() }

// State reports the connection state. Dial returns a Client only once the association
// is up, so a fresh Client is StateConnected; it turns StateClosed when
// the peer or the transport drops the association, without a request
// having to fail first, and StateClosing while Close is in progress.
//
// Polling State is a way to observe a connection loss, not to guard a
// request: a request may still fail with the association dropping between
// the check and the call. Handle the request error as well.
func (c *Client) State() mms.State {
	if c == nil || c.mc == nil {
		return mms.StateClosed
	}
	return c.mc.State()
}

// Done returns a channel closed when the connection ends, whether from
// Close, a peer disconnect or a transport error. It replaces polling State
// with a wait, so a supervisor can sit in a select and reconnect the moment
// the IED drops the association:
//
//	select {
//	case <-c.Done():
//		log.Printf("connection lost: %v", c.Err())
//	case <-ctx.Done():
//	}
//
// By the time it fires, State reports mms.StateClosed and Err reports the
// cause. A nil or already-closed Client returns a closed channel.
func (c *Client) Done() <-chan struct{} {
	if c == nil || c.mc == nil {
		return closedChan
	}
	return c.mc.Done()
}

// Err returns the error that ended the association, or nil while it is
// still up. It tells a StateClosed connection that was closed locally
// (net.ErrClosed) apart from one the peer or the network dropped.
func (c *Client) Err() error {
	if c == nil || c.mc == nil {
		return net.ErrClosed
	}
	return c.mc.Err()
}

// LogicalDevices returns the logical device (MMS domain) names.
func (c *Client) LogicalDevices(ctx context.Context) ([]string, error) {
	return c.mc.GetNameList(ctx, mms.ClassDomain, "")
}

// LogicalNodes returns the logical node names within a logical device.
func (c *Client) LogicalNodes(ctx context.Context, ld string) ([]string, error) {
	names, err := c.mc.GetNameList(ctx, mms.ClassNamedVariable, ld)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var lns []string
	for _, n := range names {
		ln, _, found := strings.Cut(n, "$")
		if !found {
			ln = n // bare LN entry
		}
		if ln != "" && !seen[ln] {
			seen[ln] = true
			lns = append(lns, ln)
		}
	}
	return lns, nil
}

// Read reads the data attribute (or object) at ref under functional
// constraint fc and returns its value.
func (c *Client) Read(ctx context.Context, ref model.ObjectReference, fc model.FC) (*mms.Value, error) {
	domain, item := ref.ToMMS(fc)
	vals, err := c.mc.Read(ctx, domain, item)
	if err != nil {
		return nil, err
	}
	if len(vals) == 0 {
		return nil, mms.AccessObjectNonExistent
	}
	if code, isErr := vals[0].AccessError(); isErr {
		return nil, code
	}
	return vals[0], nil
}

// Write writes value to the data attribute at ref under functional
// constraint fc.
func (c *Client) Write(ctx context.Context, ref model.ObjectReference, fc model.FC, value *mms.Value) error {
	domain, item := ref.ToMMS(fc)
	results, err := c.mc.Write(ctx, domain, []string{item}, []*mms.Value{value})
	if err != nil {
		return err
	}
	if len(results) > 0 && results[0] != nil {
		return results[0]
	}
	return nil
}

// ReadValues reads several references (all under the same logical device)
// in one MMS Read request, returning values in order. All references must
// share a logical device; use separate calls for different devices.
func (c *Client) ReadValues(ctx context.Context, fc model.FC, refs ...model.ObjectReference) ([]*mms.Value, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	domain := refs[0].LD()
	items := make([]string, len(refs))
	for i, r := range refs {
		_, items[i] = r.ToMMS(fc)
	}
	return c.mc.Read(ctx, domain, items...)
}

// SetTimeQuality states the quality of this client's clock, which the
// operate timestamp T of every control carries (IEC 61850-7-2): whether
// leap seconds are known, whether the clock has failed or is not
// synchronised, and how many bits of the fraction are accurate. T is the
// client's statement of when it decided to operate, and a server that
// audits commands can only trust it as far as this says. It is safe to
// call concurrently with controls. Until it is called the client uses
// mms.DefaultTimeQuality. A single command can override it with
// WithTimeQuality.
func (c *Client) SetTimeQuality(q mms.TimeQuality) {
	c.timeQuality.Store(uint32(q) + 1)
}

// TimeQuality returns the quality the client stamps operate times with.
func (c *Client) TimeQuality() mms.TimeQuality {
	if v := c.timeQuality.Load(); v != 0 {
		return mms.TimeQuality(v - 1)
	}
	return mms.DefaultTimeQuality
}

// WithE2E runs the association in IEC 62351-4 native mode with end-to-end
// security (see package iec62351/e2e). The called and calling ACSE
// identities default to cfg.Peer and cfg.Local.AE.
func WithE2E(cfg *e2e.ClientConfig) Option { return func(o *mms.Options) { o.E2E = cfg } }

// WithAProfile authenticates the association with the IEC 62351-4
// A-security profile (compatibility mode): the AARQ carries cfg's
// certificate and signed time, and the server's answer is verified. It
// requires WithTLS unless cfg.AllowWithoutTLS.
func WithAProfile(cfg *aprofile.Config) Option { return func(o *mms.Options) { o.AProfile = cfg } }

// WithAEIdentity sets the called (remote) and calling (local) ACSE
// identities (AP-title, AE-qualifier, and optional invocation IDs) of the
// association. Pass the zero mms.ACSEIdentity for either to keep the default
// (mms.DefaultCalledIdentity, mms.DefaultCallingIdentity); pass
// mms.OmitIdentity() to send none. With WithE2E the identities are mandatory:
// both forms then stand for the AE titles of the E2E configuration.
func WithAEIdentity(called, calling mms.ACSEIdentity) Option {
	return func(o *mms.Options) { o.Called, o.Calling = called, calling }
}

// WithPSelectors sets the called (remote) and calling (local) presentation
// selectors sent in the CP PDU. Pass nil for either to keep the default
// ({0x00, 0x00, 0x00, 0x01}); pass an empty non-nil slice to omit it.
func WithPSelectors(called, calling []byte) Option {
	return func(o *mms.Options) {
		o.CalledPSelector, o.CallingPSelector = called, calling
	}
}

// WithSSelectors sets the called (remote) and calling (local) session
// selectors sent in the session CONNECT SPDU. Pass nil for either to keep
// the default ({0x00, 0x01}); pass an empty non-nil slice to omit it.
func WithSSelectors(called, calling []byte) Option {
	return func(o *mms.Options) {
		o.CalledSSelector, o.CallingSSelector = called, calling
	}
}

// WithTSelectors sets the called (remote) and calling (local) transport
// selectors (TSAPs) sent in the COTP CR TPDU. Pass nil for either to keep
// the default ({0x00, 0x01}); pass an empty non-nil slice to omit it.
func WithTSelectors(called, calling []byte) Option {
	return func(o *mms.Options) {
		o.CalledTSelector, o.CallingTSelector = called, calling
	}
}

// WithKeepAlive configures TCP keep-alive.
func WithKeepAlive(cfg net.KeepAliveConfig) Option {
	return func(o *mms.Options) { o.KeepAlive = &cfg }
}

// PeerSecurity returns the server authenticated by IEC 62351-4 E2E
// security; the zero value for a plain association.
func (c *Client) PeerSecurity() mms.E2EPeer { return c.mc.PeerSecurity() }
