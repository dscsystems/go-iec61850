# API reference

This is a practical, example-driven reference for the public API. The
functions and types it presents carry godoc as well; run
`go doc github.com/dscsystems/go-iec61850/<pkg>` for the authoritative
signatures.

Contents:

- [Core concepts](#core-concepts) — object references, functional constraints, values
- [`client`](#client) — the ACSI client
- [`server`](#server) — the ACSI server
- [`model`](#model) — the object model and common data types
- [`mms`](#mms) — the low-level MMS layer
- [`scl`](#scl) — SCL parsing
- [`goose`](#goose) — GOOSE publish/subscribe
- [`sv`](#sv) — Sampled Values publish/subscribe
- [`ethernet`](#ethernet) — raw layer-2 access
- [`secevent`](#secevent) — cyber-security events

---

## Core concepts

### Object references

An `model.ObjectReference` is the string `"LD/LN.DO[.DA...]"`, where `LD` is
the full MMS domain (IED name + logical-device instance), for example
`"ied1LD0/GGIO1.AnIn1.mag.f"`.

```go
ref := model.ObjectReference("ied1LD0/GGIO1.AnIn1.mag.f")
ref.LD()      // "ied1LD0"
ref.LN()      // "GGIO1"
ref.Path()    // ["GGIO1","AnIn1","mag","f"]
ref.Parent()  // "ied1LD0/GGIO1.AnIn1.mag"
ref.Child("q")
```

### Functional constraints

Data attributes are addressed by reference **and** functional constraint
(`model.FC`): the same object exposes different views under different FCs.
Common values: `ST` (status), `MX` (measurands), `CO` (control), `SP`/`SG`/`SE`
(set points / setting groups), `CF` (configuration), `DC` (description),
`RP`/`BR` (unbuffered / buffered report control). `model.ALL` is a wildcard
for lookups.

### Values (`mms.Value`)

`mms.Value` is a tagged union covering every MMS data type. Construct with
the `New*` functions; read with the typed accessors.

```go
mms.NewBool(true)
mms.NewInt32(-5)
mms.NewUint32(230)
mms.NewFloat32(230.4)
mms.NewVisibleString("text")
mms.NewOctetString([]byte{1,2,3})
mms.NewUTCTime(time.Now(), mms.DefaultTimeQuality) // or the clock's real quality
mms.NewStructure(a, b, c)   // members
mms.NewArray(a, b, c)       // elements

v.Type()      // mms.Type
v.Bool(); v.Int64(); v.Int32(); v.Uint64(); v.Float64(); v.Float32()
v.Text()      // string content of string types; a best-effort rendering of any other
v.Bytes()     // raw octets (octet strings, bit strings, time types)
v.Bit(i); v.BitLen()          // bit strings
v.Len(); v.Index(i); v.Children()  // arrays and structures
v.Time()      // UTCTime / BinaryTime -> time.Time
v.Clone(); v.Equal(other); v.String()
```

Quality and timestamp helpers live in `model`:

```go
q := model.QualityGood.WithValidity(model.ValidityQuestionable) | model.QualityOldData
q.Value()                     // -> *mms.Value (13-bit bit string)
model.QualityFromValue(v)     // *mms.Value -> model.Quality
```

---

## client

High-level ACSI client. Safe for concurrent use; every call takes a
`context.Context`.

### Connecting

```go
c, err := client.Dial(ctx, "192.168.10.5:102",
    client.WithTimeout(5*time.Second),
    client.WithPassword("secret"),   // ACSE authentication
    client.WithTLS(tlsCfg),          // IEC 62351-3
    client.WithLogger(slog.Default()),
)
defer c.Close()
```

`tlsCfg` under the IEC 62351-3 profile (mutual authentication, TLS 1.2+
with AES-GCM, CRLs, key strength, optional pinning) comes from package
`iec62351`; the server side is `iec62351.ServerConfig`:

```go
tlsCfg, err := iec62351.ClientConfig(iec62351.Options{
    Certificates: []tls.Certificate{ownCert},
    Roots:        caPool,
    CRLs:         crls,       // optional
    ServerName:   "IED1",     // required: SAN, or CN for IED certificates without one
                              // (or pin AllowedPeers, or opt out with AnyServerName)
    OnEvent:      func(e iec62351.Event) { log.Print(e.Err) },
})
c, err := client.Dial(ctx, "192.168.10.5:3782", client.WithTLS(tlsCfg))
```

#### Association addressing (AP-title, AE-qualifier, selectors)

The client names both ends of the association in its connect request. Some
devices refuse an association that omits these parameters or carries values
other than the ones they are configured with, so take them from the device's
SCL (`ConnectedAP/Address`) or its manual when the defaults are refused.

| Parameter | Called (remote) | Calling (local) | Option |
|---|---|---|---|
| AP-title | 1.1.1.999.1 | 1.1.1.999 | `client.WithAEIdentity` |
| AE-qualifier | 12 | 12 | `client.WithAEIdentity` |
| P-selector | `00 00 00 01` | `00 00 00 01` | `client.WithPSelectors` |
| S-selector | `00 01` | `00 01` | `client.WithSSelectors` |
| T-selector | `00 01` | `00 01` | `client.WithTSelectors` |

Each option takes the called value, then the calling one:

```go
c, err := client.Dial(ctx, addr,
    client.WithAEIdentity(
        mms.ACSEIdentity{APTitle: []uint32{1, 3, 9999, 23}, AEQualifier: 23, HasAEQual: true},
        mms.ACSEIdentity{}),                   // zero value: the default
    client.WithSSelectors([]byte{0, 2}, nil),  // nil: the default
)
```

To leave a parameter out of the request, pass `mms.OmitIdentity()` for an
identity or an empty non-nil slice (`[]byte{}`) for a selector.

Versions up to v0.11.0 never sent an S-selector, and sent an AP-title and
AE-qualifier only when the application set an identity. A device that accepted those requests and
refuses the new defaults is reached as before with:

```go
client.WithAEIdentity(mms.OmitIdentity(), mms.OmitIdentity()),
client.WithSSelectors([]byte{}, []byte{}),
```

With `client.WithE2E` the identities are mandatory and default to the AE
titles of the E2E configuration; `mms.OmitIdentity()` does not remove them.

#### IEC 62351-4 end-to-end security (native mode)

Package `iec62351/e2e` implements the E2E application security of IEC
62351-4: a signed handshake carrying the MMS Initiate, an integrity check
value (HMAC-SHA-256 or AES-GMAC) on every MMS PDU with time and sequence
replay protection, rekeying, signed release and the security aborts. It is
independent of TLS and can run with or without it (the E2E certificate must
not be the TLS one). Each end is an AE title (AP-title + AE-qualifier), and
its certificate subject is that AE title as an object identifier
(`pki.OIDName` with the X.520 `objectIdentifier` attribute, 2.5.4.106;
`cmd/e2e-pki` issues test credentials and CSRs). The wire format is that of
IEC 62351-4:2018+AMD1:2020 with the TISSUE corrections in force (handshake
diagnostics renumbered, `id-aesNNN-GMAC` ICV identifiers, attribute
certificates ignored unless `Policy.RequireAuthorization`);
`Policy.Corrections = e2e.CorrectionsNone` speaks AMD1 as printed.
`Policy.Edition = e2e.Edition2018` speaks the first edition (its IEC code
component) to peers built on it, and both ends must agree on the edition.

```go
l, err := e2efile.Load(e2efile.Files{Cert: "client.pem", Key: "client.key", CA: []string{"ca.pem"}},
    e2e.AETitle{APTitle: asn1.OID{1, 3, 9999, 10}, AEQualifier: 1}, pki.Warn)
cfg := &e2e.ClientConfig{
    Local:  l.Identity,
    Policy: e2e.Policy{Trust: l.Trust, Revocation: l.Revocation},
    Peer:   e2e.AETitle{APTitle: asn1.OID{1, 3, 9999, 20}, AEQualifier: 1}, // the server's certificate must name it
    OnEvent: func(e e2e.Event) { log.Print(e.Code, e.Diag) },
}
c, err := client.Dial(ctx, addr, client.WithE2E(cfg))
peer := c.PeerSecurity() // authenticated AE title, certificate, algorithms, key epoch
```

The server side is `server.WithE2E(serverCfg, required)`; an authenticator
(`server.WithAuthenticator`) sees the authenticated peer in
`AssociationRequest.Security`. `Close` performs the MMS conclude and the
signed ACSE release. A native-mode client never falls back to plain MMS. The
declared profile and its deviations are in `docs/pics.md` section 8.1;
design and interpretations in `docs/iec62351-4-implementation-guide.md`.

### Browsing and reading

```go
lds, _ := c.LogicalDevices(ctx)                 // []string of MMS domains
lns, _ := c.LogicalNodes(ctx, "ied1LD0")        // []string of LN names
m,   _ := c.RetrieveModel(ctx)                  // *model.Model, full typed tree

v, _ := c.Read(ctx, "ied1LD0/GGIO1.AnIn1.mag.f", model.MX)
vs, _ := c.ReadValues(ctx, model.MX,            // batch read, one LD
    "ied1LD0/GGIO1.AnIn1.mag.f",
    "ied1LD0/GGIO1.AnIn2.mag.f")
```

### Writing

```go
err := c.Write(ctx, "ied1LD0/PTOC1.StrVal.setMag.f", model.SP, mms.NewFloat32(1.5))
```

Servers refuse writes to status and measurements (`ST`, `MX`) outright, and
usually to configuration (`CF`) too, with `mms.AccessObjectAccessDenied`. A
value of the wrong type is refused with `mms.AccessTypeInconsistent`.

### Datasets

```go
ds, _ := c.ReadDataSet(ctx, "ied1LD0/LLN0.Measurements")
for _, m := range ds.Members {
    fmt.Println(m.Ref, m.FC, m.Value)
}

_ = c.CreateDataSet(ctx, "ied1LD0/LLN0.MyDS", []client.DataSetEntry{
    {Ref: "ied1LD0/GGIO1.AnIn1", FC: model.MX},
})
_ = c.DeleteDataSet(ctx, "ied1LD0/LLN0.MyDS")
```

### Reporting

```go
rcb, _ := c.GetRCB(ctx, "ied1LD0/LLN0.RP.EventsRCB01")   // BR works too
rcb.OptFlds = model.OptSeqNum | model.OptReasonCode | model.OptDataSetName | model.OptConfRev
rcb.TrgOps  = model.TrgDataChange | model.TrgQualityChange | model.TrgGI
rcb.IntgPd  = 60 * time.Second

sub, _ := c.EnableReporting(ctx, rcb, func(r *client.Report) {
    for _, e := range r.Entries {           // decoded per inclusion bitstring
        fmt.Println(e.Ref, e.Reason, e.Value)
    }
})
defer sub.Disable(context.Background())

_ = c.TriggerGI(ctx, rcb)                    // general interrogation
```

Buffered reports (BRCB) resume gap-free after a disconnect: set
`rcb.ResyncEntryID = lastSeen` (from `Report.EntryID`) before
`EnableReporting`.

`EnableReporting` reserves the block before configuring it. It writes `Resv`
on a URCB. On a BRCB it writes `ResvTms` (`rcb.ResvTms` seconds, or
`client.DefaultResvTms` when that is 0), so an Ed2 server keeps the block
and its buffer for this client's address through a short reconnect, instead
of letting another client take them. A negative `ResvTms` skips that write.
`ResvTms` is written only where `GetRCB` could read it: on a server without
`ResvTms` (Ed1), the block is enabled without a reservation. `Disable`
releases the reservation (`Resv` false or `ResvTms` 0). `GetRCB` reads all
of a block's attributes in one request (falling back to one read per
attribute when the server refuses that), `ResvTms` and `Owner` (the address
of the client holding it) included.

The report callback runs on the connection's reader goroutine and **must
not block** — hand heavy work to your own goroutine.

### Control

The control model is read from `ctlModel`; `Operate` performs the correct
select/operate sequence automatically.

```go
co, _ := c.ControlFor(ctx, "ied1LD0/GGIO1.SPCSO1")
fmt.Println(co.Model())                       // e.g. sbo-with-enhanced-security

err := co.Operate(ctx, mms.NewBool(true),
    client.WithOriginator(model.OrCatStationControl, "scada-1"),
    client.WithInterlockCheck(true),
    client.WithTest(false))

var ce *client.ControlError
if errors.As(err, &ce) {
    fmt.Println(ce.Stage, ce.AddCause)        // "operate", "blocked-by-interlocking"
}
```

The `AddCause` of a refusal comes from the `LastApplError` the server reports
ahead of its negative response. For an enhanced-security model, `Operate`
also waits for the CommandTermination: a CommandTermination- fails with
`Stage == "termination"` and its cause. The wait ends with `ctx`, or after
`client.TerminationTimeout` when `ctx` has no deadline.

Lower-level steps are also exposed: `Select`, `SelectWithValue` (the next
`Operate` uses that select instead of making its own), `Cancel`,
and `WithModel(...)` to override the model. After writing a control
structure directly, `c.LastApplError()` returns the server's diagnosis.

### Setting groups

```go
sg, _ := c.SettingGroups(ctx, "DEMOPROT/LLN0.SP.SGCB")
fmt.Println(sg.NumOfSG, sg.ActSG, sg.EditSG)

_ = sg.SelectActiveSG(ctx, 2)                 // activate group 2
_ = sg.SelectEditSG(ctx, 1)                   // edit group 1
_ = sg.SetEditValue(ctx, "DEMOPROT/PTOC1.OpDlTmms.setVal", mms.NewInt32(4200))
_ = sg.ConfirmEdit(ctx)                       // commit
```

### Files

```go
entries, _ := c.FileDirectory(ctx, "")        // filestore root
rc, _ := c.OpenFile(ctx, "COMTRADE/rec001.cfg")  // io.ReadCloser, streamed
defer rc.Close()
data, _ := c.ReadFile(ctx, "COMTRADE/rec001.dat")

_ = c.SetFile(ctx, "settings/new.xml", xmlBytes)  // MMS obtainFile; the server reads it back
_ = c.DeleteFile(ctx, "COMTRADE/rec001.dat")
_ = c.RenameFile(ctx, "settings/new.xml", "settings/active.xml") // MMS fileRename; never overwrites
```

### Logs

```go
logs, _ := c.Logs(ctx, "ied1LD0") // [ied1LD0/LLN0.EventLog]
entries, _ := c.QueryLogByTime(ctx, "ied1LD0/LLN0.EventLog",
    time.Now().Add(-time.Hour), time.Now())
for _, e := range entries {
    fmt.Println(e.EntryID, e.OccurrenceTime, e.Variables)
}
more, _ := c.QueryLogAfter(ctx, "ied1LD0/LLN0.EventLog", t, lastEntryID)

st, _ := c.LogStatus(ctx, "ied1LD0/LLN0.EventLog")      // entries, deletable
n, _ := c.ClearLog(ctx, "ied1LD0/LLN0.EventLog", time.Time{}, nil) // InitializeJournal
```

### Association

```go
st, _ := c.ServerStatus(ctx, false) // MMS Status: st.Logical, st.Physical
_ = c.Abort()                       // A-ABORT; Close releases in order

// A refused association says why.
_, err := client.Dial(ctx, addr, client.WithPassword("guess"))
if errors.Is(err, mms.ErrAuthenticationFailed) { /* wrong or missing password */ }
```

`c.MMS().Start(service)` sends a request without waiting; the returned
`*mms.Outstanding` has `InvokeID`, `Wait` and `Cancel` (MMS Cancel).

### Escape hatch

`c.MMS()` returns the underlying `*mms.Conn` for services not wrapped by
the ACSI layer (`Identify`, raw `GetNameList`, etc.).

---

## server

High-level ACSI server driven by a `model.Model`.

```go
m, _ := scl.LoadModel("substation.cid", scl.ForIED("IED1"))

srv := server.New(m,
    server.WithIdentity(server.Identity{Vendor: "ACME", Model: "GW", Revision: "1.0"}),
    server.WithTLS(tlsCfg),
    server.WithFileStore(os.DirFS("/var/comtrade")),
    server.WithSettingGroups(4),
    server.WithLogger(slog.Default()),
)
go srv.ListenAndServe(":102")
defer srv.Close()
```

Association and file options:

```go
store, _ := server.DirFS("/var/iedfiles") // read-write, confined to the directory
srv := server.New(m,
    server.WithPassword("secret"),        // or WithAuthenticator(func(mms.AssociationRequest) error)
    server.WithFileStore(store),          // GetFile; SetFile and DeleteFile because it is writable
    server.WithDeletableLogs(),           // clients may InitializeJournal
)
srv.SetStatus(mms.LogicalStateChangesAllowed, mms.PhysicalOperational) // MMS Status answer
```

An authenticator sees the password, the ACSE identities, the peer address
and the TLS state (`r.TLS.PeerCertificates`), so it can combine the
IEC 62351-3 certificate with a password or an allow-list. Refusing is an
ACSE rejection the client can read.

Connection limits and timeouts:

```go
srv := server.New(m,
    server.WithMaxConnections(16),               // clients beyond it are dropped before setup
    server.WithHandshakeTimeout(10*time.Second), // TLS handshake + association setup (default 10 s)
    server.WithWriteTimeout(30*time.Second),     // a client that stops reading is dropped (default 30 s)
    server.WithFrameTimeout(30*time.Second),     // a client that stalls mid-frame is dropped (default 30 s)
    server.WithIdleTimeout(10*time.Minute),      // no traffic either way for this long (default: never)
)
```

Over TLS the server completes the handshake itself, within the handshake
timeout, before it reads the association request. A transient `Accept`
failure (EMFILE, ENFILE) is logged and retried with backoff instead of
ending `Serve`. The `mms` package offers the same supervision to its own
callers through `mms.AcceptOptions.FrameTimeout` and `IdleTimeout`; the
association then ends with `mms.ErrFrameTimeout` or `mms.ErrIdleTimeout`.

Security events (see [`secevent`](#secevent)):

```go
srv := server.New(m, server.WithCyberEventSink(secevent.JSONLinesSink(os.Stdout)))
// or server.WithSecurityPolicy(secevent.Policy{Sink: ..., AggregateWindow: ...})
stats := srv.SecurityStats() // counts by kind and category, drops
```

### Pushing values (process side)

`Update` applies a batch atomically with respect to client reads and drives
any reports whose dataset includes the changed attributes.

```go
srv.Update(func(tx *server.Tx) {
    tx.SetFloat32("IED1LD0/GGIO1.AnIn1.mag.f", 230.4)
    tx.SetQuality ("IED1LD0/GGIO1.AnIn1.q", model.MX, model.QualityGood)
    tx.SetTimestampNow("IED1LD0/GGIO1.AnIn1.t", model.MX)
    tx.SetBool("IED1LD0/GGIO1.Ind1.stVal", true)
})

v := srv.Read("IED1LD0/GGIO1.AnIn1.mag.f", model.MX)   // server-local snapshot
```

### Service tracking

A model with an LTRK logical node (IEC 61850-7-2 Edition 2) gets its
tracking objects kept by the server: every control service and every write
to a report, log, GOOSE, sampled-value or setting group control block is
recorded in the matching object (`SpcTrk`, `BrcbTrk`, `SgcbTrk`, …) with
`objRef`, `serviceType` (`model.ServiceType`), `errorCode`
(`model.ServiceError`), `t` and the block's state or the command, as
libiec61850 records them. `objRef` raises data-update, so a report control
block over a data set of tracking objects reports each service.

```go
v, _ := c.Read(ctx, "IED1LD0/LTRK1.SpcTrk.serviceType", model.SR)
if model.ServiceType(v.Int64()) == model.ServiceOperate { /* ... */ }
```

### Write access control

Clients may write settings and substitution values (`SP`, `SV`, `SE`) by
default. `SE` is only writable while a setting group is being edited.
Configuration, descriptions and blocking are writable only if you opt in:

```go
srv := server.New(m, server.WithWritableFCs(model.SP, model.SV, model.SE, model.CF))
```

`ST`, `MX`, `OR`, `EX` and `SG` are never writable (IEC 61850-7-2), even if
listed. A value whose type, bit-string width or integer range doesn't match
the attribute is refused as type-inconsistent. Within that policy, `OnWrite`
decides each write:

```go
srv.OnWrite(func(da *model.DataAttribute, v *mms.Value) error {
    if da.Name == "ctlModel" {
        return server.ErrAccessDenied     // -> MMS object-access-denied
    }
    return nil                            // allow (value is then applied)
})
```

Written values raise reports like process updates do.

`OnWrite` and `OnControl` handlers run while the server holds the model's
write lock, so the check and the change it guards are atomic for every
client. A handler must return promptly and must not call `srv.Update` or
`srv.Read`, which take the same lock and deadlock. To change other values,
do it from another goroutine (`go srv.Update(...)`), or take the
termination over with `DeferTermination` as below.

### Control handlers

```go
srv.OnControl("IED1LD0/GGIO1.SPCSO1", func(cc *server.ControlCtx) model.AddCause {
    if cc.Select { /* select phase */ }
    log.Printf("operate %s = %s by %s (test=%v)", cc.Ref, cc.Value, cc.OrIdent, cc.Test)
    if interlocked() {
        return model.AddCauseBlockedByInterlocking
    }
    return model.AddCauseNone             // accept; stVal is set automatically
})
```

A refused control is answered negatively, preceded by a `LastApplError` report
that carries the cause. A `status-only` object refuses every control, and a
selection lasts the object's `sboTimeout` (30 s if it doesn't declare one).

For an enhanced-security object the server sends CommandTermination+ as soon
as the handler accepts. A handler that acts asynchronously takes the
termination over instead:

```go
srv.OnControl("IED1LD0/XCBR1.Pos", func(cc *server.ControlCtx) model.AddCause {
    finish := cc.DeferTermination()
    go func() {
        if err := drive(cc.Value); err != nil {
            finish(model.AddCauseBlockedByProcess) // CommandTermination-
            return
        }
        finish(model.AddCauseNone)                 // CommandTermination+
    }()
    return model.AddCauseNone
})
```

If `finish` hasn't been called by the object's `operTimeout`, the server
terminates the operate with `time-limit-over`.

Reporting is handled internally for URCBs and BRCBs, which are materialised
from the model. The first client to write a control block reserves it. Only
the triggers in its `TrgOps` (and the attribute's own dchg/qchg/dupd) raise
reports. `BufTm` groups events into one report, and a report longer than the
association's PDU size is sent in segments.

---

## model

The object model plus the IEC 61850-7-3 common data types.

- `Model` → `LogicalDevice` → `LogicalNode` → `DataObject` → `DataAttribute`.
- Lookups: `m.Device(name)`, `ld.Node(name)`, `ln.Object(name)`,
  `m.Attribute(ref, fc)`, `m.Lookup(ref, fc)`.
- `FC`, `ParseFC`, `ObjectReference`, `ToMMS`/`FromMMS`.
- `Quality`, `Validity`, `Dbpos`, `TrgOps`, `OptFlds`, `ReasonCode` — each
  with `.Value()` (to `*mms.Value`) and a `…FromValue` decoder.
- `CtlModel`, `OrCat`, `AddCause` for control.

```go
da := m.Attribute("IED1LD0/GGIO1.AnIn1.mag.f", model.MX)
fmt.Println(da.FC, da.Kind, da.Value)
```

---

## mms

The low-level layer. Most applications only touch `mms.Value` (above) and
`mms.Conn` via `client`. Direct use is for tooling and unusual services.

```go
mc, _ := mms.Dial(ctx, "host:102", mms.Options{Password: "p"})
vendor, modelName, rev, _ := mc.Identify(ctx)
names, _ := mc.GetNameList(ctx, mms.ClassDomain, "")
vals, _ := mc.Read(ctx, "domain", "LN$MX$AnIn1$mag$f")
```

Errors surface as typed values usable with `errors.As`: `*mms.ServiceError`
(confirmed error / reject) and `mms.DataAccessError` (per-item, also
returned inline inside read results as a value — check `v.AccessError()`).

The server transport primitives are `mms.AcceptConn(net.Conn) (*ServerConn, error)`
and `mms.AcceptConnOpts(net.Conn, mms.AcceptOptions)`, which complete the
association handshake; `ServerConn.Serve(Handler)` then answers requests.
`server` builds on `AcceptConnOpts`.

---

## scl

```go
doc, _ := scl.ParseFile("substation.scd")       // full typed SCL document
m,   _ := scl.LoadModel("ied.cid",              // instantiate one IED
    scl.ForIED("IED1"), scl.WithAccessPoint("S1"))
```

`LoadModel`/`BuildModel` expand the DataTypeTemplates into the runtime
model, apply DOI/DAI initial values, and resolve datasets and control
blocks (including GSE/SMV MAC/APPID/VLAN from the Communication section).

---

## goose

Layer-2 GOOSE over an `ethernet.Interface`.

```go
eth, _ := ethernet.Open("eth0", ethernet.EtherTypeGOOSE)   // Linux, CAP_NET_RAW

// Publisher: the retransmission state machine runs in the background.
pub, _ := goose.NewPublisher(eth, goose.PublisherConfig{
    DstMAC:  [6]byte{0x01,0x0C,0xCD,0x01,0x00,0x01},
    AppID:   0x1000,
    GoCbRef: "IED1LD0/LLN0$GO$gcb01",
    DatSet:  "IED1LD0/LLN0$Events",
    GoID:    "events",
    ConfRev: 1,
    VLAN:    &ethernet.VLANTag{Priority: 4},
    Retrans: goose.DefaultRetrans,   // 4ms..1s, then stable
})
pub.Publish([]*mms.Value{mms.NewBool(true), model.QualityGood.Value()})  // stNum++
pub.Refresh(values)   // same state again: stNum unchanged, sqNum restarts
pub.SetTest(true)     // flags reach the wire with the next Publish or Refresh
defer pub.Close()

// Or from a loaded model: full references, MinTime/MaxTime retransmission.
pub, _ = goose.NewPublisherFromModel(eth, ld, ln, gc, srcMAC)

// Subscriber.
sub := goose.NewSubscriber(eth)
stop, _ := sub.Subscribe(goose.Filter{AppID: 0x1000}, func(m *goose.Message) {
    // m.StNum, m.SqNum, m.Values, m.Anomalies
    // (StNumRegressed, SqNumGap, Stale, EntriesMismatch)
})
defer stop()
```

To notice a publisher that goes silent, which is what `timeAllowedToLive` is
for, use `SubscribeSupervised`. Its callback fires once per silence, when the
time allowed to live passes with no new message:

```go
stop, _ := sub.SubscribeSupervised(goose.Filter{AppID: 0x1000}, onMessage,
    func(goCbRef string) { markInvalid(goCbRef) })
```

Filters accept only live messages by default: a simulated message (the
simulation bit of the APDU header) is dropped before sequence tracking and
supervision, so it cannot keep a silent live stream alive. Set
`Filter.Simulated` to subscribe to the simulated stream instead.

As with SV, one `Subscriber` reads its interface with a single goroutine
and hands each message to every subscription it matches; each subscription
tracks sequence and supervises liveness on its own. Register all
subscriptions for an interface on the same `Subscriber`.

Use `ethernet.Pipe()` for an in-memory interface in tests.

---

## sv

Sampled Values, generic and the 9-2LE fast path.

```go
// 9-2LE publisher: 80 samples/cycle at 50 Hz = 4000 samples/s.
pub, _ := sv.NewLEPublisher(eth, sv.LEConfig{
    AppID: 0x4000, SvID: "MU01", ConfRev: 1,
    DstMAC: sv.DefaultMAC(1), SamplesPerCycle: 80, NominalHz: 50,
})
pub.Run(ctx, func(smpCnt uint16, out *sv.LESample) {
    out.I[0] = current; out.V[0] = voltage
    out.SetQuality(0, model.QualityGood)
})

// Or from a loaded model: SmvOpts, smpRate/smpMod, nofASDU and addressing.
pub, _ = sv.NewLEPublisherFromModel(eth, ld, ln, sc, srcMAC, 50)
pub.SetGmIdentity(ptpGrandmaster)   // gmIdentity [9], for SmvOpts synchSourceId

// Subscriber (zero-alloc 9-2LE decode; the sample is reused, copy to retain).
sub := sv.NewSubscriber(eth)
stop, _ := sub.SubscribeLE(sv.Filter{AppID: 0x4000}, func(s *sv.LESample) {
    _ = s.SmpCnt; _ = s.I; _ = s.V; _ = s.Q
})
defer stop()
```

`Subscribe` (not `SubscribeLE`) delivers generic `*sv.ASDU` with the raw
`Sample` payload for non-9-2LE datasets.

One `Subscriber` reads its interface with a single goroutine and hands each
frame to every subscription it matches, so register all subscriptions for an
interface on the same `Subscriber`. Filters accept only live frames by
default; set `Filter.Simulated` to receive the simulated (commissioning)
stream instead, and subscribe twice to receive both separately.

A unicast block (USVCB) publishes the same way, to its individual
`DstAddress`, or, for R-SV, through an `rsession.Session` opened with the
block's IP as `Remote`. The server's MSVCB and USVCB take `SvEna` and, on a
USVCB, `Resv` (exclusive to one association, released and disabled when it
ends); the application publishes while the server says so:

```go
var running = map[*model.SVControl]context.CancelFunc{}
srv.OnSVControl(func(ev server.SVControlEvent) {
    if stop := running[ev.Block]; stop != nil && !ev.Enabled {
        stop(); delete(running, ev.Block)
    }
    if ev.Enabled && running[ev.Block] == nil {
        pub, err := sv.NewLEPublisherFromModel(eth, ev.Device, ev.Node, ev.Block, srcMAC, 50)
        if err != nil { return }
        ctx, stop := context.WithCancel(context.Background())
        running[ev.Block] = stop
        go pub.Run(ctx, fill)
    }
})

// Client side.
_ = c.ReserveUSVCB(ctx, "MU01LD0/LLN0.usvcb01", true)
_ = c.EnableSVCB(ctx, "MU01LD0/LLN0.usvcb01", true /* unicast */, true)
cb, _ := c.GetSVCB(ctx, "MU01LD0/LLN0.usvcb01") // cb.Unicast, cb.SvEna, cb.SvID, cb.DstAddress...
```

---

## rsession

R-GOOSE and R-SV: the IEC 61850-90-5 session protocol over UDP, with its
message security. A `Session` is an `ethernet.Interface`, so the `goose` and
`sv` publishers and subscribers run over it unchanged.

```go
keys, _ := rsession.NewKeyStore(rsession.Key{
    ID: 1, Material: key, Sec: rsession.SecAES128GCM, // or Sig: rsession.SigHMACSHA256_128
})

// Publisher: to the block's IP destination (model.GSEControl.DstIP).
tx, _ := rsession.Open(rsession.Config{Remote: gc.DstIP.String(), Keys: keys, TTL: 16})
pub, _ := goose.NewPublisherFromModel(tx, ld, ln, gc, [6]byte{})

// Subscriber: join the group; refuses unsecured, unknown-key, forged and
// replayed SPDUs, and reports them.
rx, _ := rsession.Open(rsession.Config{
    Groups:   []string{"239.192.0.1"},
    Keys:     keys,
    OnReject: func(r rsession.Reject) { log.Print(r.Err) },
})
stop, _ := goose.NewSubscriber(rx).Subscribe(goose.Filter{GoCbRef: ref}, handle)
```

A receiver built on libiec61850 1.6.2 or earlier needs
`Config.APDUOnlyLength` in the publisher's session: it reads the APDU length
as the APDU alone, where 1.6.3 and this library's default count the length
field too. Both forms are accepted on receipt.

The keys can come from a GDOI key server (package `gdoi`, IEC 62351-9)
instead of the application:

```go
// Key server.
g := &gdoi.Group{}
tek, _ := gdoi.NewTEK(streamOID, nil, gdoi.AuthNone, gdoi.EncAESGCM128, 24*time.Hour)
g.Add(tek) // rotate: Add the next with an ActivationDelay, Remove the old
ks, _ := gdoi.NewServer(gdoi.ServerConfig{
    Credentials: gdoi.Credentials{Certificate: chain, Key: key, Roots: roots},
    Authorize:   func(m gdoi.Peer, grp gdoi.GroupID) bool { return allowed(m, grp) },
})
ks.AddGroup(gdoi.GroupID{OID: streamOID}, g)
go ks.ListenAndServe(":848")

// Group member: keeps keys current in the store rsession uses.
m := gdoi.NewMember(gdoi.MemberConfig{
    Server:          "ks:848",
    Credentials:     gdoi.Credentials{Certificate: chain, Key: key, Roots: roots},
    AuthorizeServer: func(p gdoi.Peer) error { return checkKS(p.Certificate) },
}, gdoi.GroupID{OID: streamOID}, keys)
go m.Run(ctx)
```

`Session.Send`/`Receive` work with SPDUs directly, and `Marshal`/`Unmarshal`
encode and decode them without a socket. Keys are rolled over by adding
the new key everywhere, `SetActive` at the publisher, then `Remove` of the
old one.

---

## ethernet

```go
eth, err := ethernet.Open("eth0", ethernet.EtherTypeGOOSE, ethernet.EtherTypeSV)
```

Linux AF_PACKET backend; requires `CAP_NET_RAW` (or root). On non-Linux
platforms `Open` returns an error: no capture-library backend is implemented.
Use `ethernet.Pipe()` for tests and simulation, or R-GOOSE/R-SV over UDP
(`rsession`), which works on every platform.

---

## secevent

One structured channel for security events from every layer. An event is
an observation: a `Kind` (a stable identifier such as `conn.accepted` or
`assoc.setup_failed`) with a fixed `Category`, default `Severity`, MITRE
ATT&CK for ICS hint and IEC 62351-14 identifier (`Kind.Info()`), the peer
(`PeerInfo`: addresses, TLS, ACSE identity), a `SessionID` correlating the
events of one connection, and the protocol context that applies.

```go
d := secevent.NewDispatcher(secevent.MultiSink(
    secevent.JSONLinesSink(f),
    secevent.FilterSink(secevent.Warning, secevent.SlogSink(logger)),
), secevent.Options{})
defer d.Close()
srv := server.New(m, server.WithCyberEventSink(d)) // a shared dispatcher stays open after srv.Close
```

The `Dispatcher` never blocks the protocol: events wait in a bounded queue
(`Options.QueueSize`, default 1024) and those that do not fit are counted
and announced as `meta.events_dropped`. Repeats of one event (same kind,
session and subject) within `Options.AggregateWindow` (default 1 s) are
folded into one carrying `Count` and `FirstSeen`; a negative window
delivers each. A panicking sink is recovered and reported once as
`meta.sink_panic`. `SyncSink(s)` delivers from the submitting goroutine,
for tests.

Sinks: `SinkFunc`, `ChannelSink` (non-blocking, counts drops), `SlogSink`,
`JSONLinesSink` (one object per line, stable snake_case names),
`MultiSink`, `FilterSink(min, sink, categories...)`.

`Server.Close` interrupts connections still setting up and waits (up to
2 s) for every connection to report its end, so close a shared
dispatcher after the servers using it. `TLSPeer.Verified` is true for a
verified chain in the connection state (crypto/tls's own verification, or
the OpenSSL engine's profile check), or, when the server's
`WithTLS` config verifies clients in `VerifyConnection` as
`iec62351.ServerConfig` does, for any client that presented a
certificate. With `Serve` on a TLS listener built elsewhere, pass the same
config to `WithTLS` for that.

The MMS server reports today:

| Kind | When |
|------|------|
| `conn.accepted` | every TCP connection, before TLS and setup |
| `conn.rejected_limit` | `WithMaxConnections` reached |
| `conn.accept_error` | a transient `Accept` failure (retried) |
| `tls.handshake_failed`, `tls.handshake_timeout` | TLS handshake failure |
| `conn.no_data` | closed before sending anything (port scan, probe) |
| `conn.never_associated` | no association within the handshake timeout |
| `assoc.setup_failed` | setup failed; `Stage` is `cotp`, `session`, `presentation`, `acse`, `e2e`, `aprofile`, `auth`, `initiate`, `context` or `reply` |
| `assoc.established` | association accepted, with the ACSE identity |
| `dos.slow_frame`, `conn.idle_timeout`, `assoc.aborted_by_peer` | how an association ended, before its `conn.closed` |
| `conn.closed` | association ended, with a `SessionSummary` (reason, duration, requests, octets) |

`mms.AcceptOptions.Events` and `SessionID` give users of the `mms`
package the association events; `mms.SetupError` carries the stage of a
failed setup. `*mms.ServerConn` implements `secevent.Reporter`, so handler
code can report its own events in the association's context with
`secevent.Report(req.Conn, ev)`.

---

## Runnable examples

See [`examples/`](../examples): `read`, `server`, `report-monitor`,
`goose-subscribe`, `control`. Each is a `go run`-able program, for example:

```sh
go run ./examples/read 127.0.0.1:10102
```
