package mms

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dscsystems/go-iec61850/asn1"
)

type writeReply struct{ results []*asn1.Element }

func (h writeReply) Handle(*Request) (*asn1.Element, error) {
	return asn1.Cons(asn1.ContextConstructed(svcWrite), h.results...), nil
}

func TestWriteResponseValidation(t *testing.T) {
	success := asn1.Prim(asn1.ContextPrimitive(1), nil)
	failure := asn1.UintElem(asn1.ContextPrimitive(0), uint64(AccessObjectAccessDenied))
	for _, tc := range []struct {
		name    string
		results []*asn1.Element
	}{
		{"mixed", []*asn1.Element{success, failure}},
		{"empty", nil},
		{"short", []*asn1.Element{success}},
		{"extra", []*asn1.Element{success, failure, success}},
		{"unknown choice", []*asn1.Element{success, asn1.Prim(asn1.ContextPrimitive(2), nil)}},
		{"nonempty success", []*asn1.Element{success, asn1.Prim(asn1.ContextPrimitive(1), []byte{0})}},
		{"empty failure", []*asn1.Element{success, asn1.Prim(asn1.ContextPrimitive(0), nil)}},
		{"overflowing failure", []*asn1.Element{success, asn1.UintElem(asn1.ContextPrimitive(0), 256)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			c, err := Dial(ctx, serve(t, writeReply{tc.results}), Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			got, err := c.Write(ctx, "LD", []string{"a", "b"}, []*Value{NewBool(true), NewBool(false)})
			if tc.name == "mixed" {
				if err != nil || len(got) != 2 || got[0] != nil || !errors.Is(got[1], AccessObjectAccessDenied) {
					t.Fatalf("mixed results: %v, %v", got, err)
				}
			} else if err == nil {
				t.Errorf("accepted malformed write response: %v", got)
			}
		})
	}
}
