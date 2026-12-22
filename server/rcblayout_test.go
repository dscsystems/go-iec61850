package server

import (
	"slices"
	"testing"

	"github.com/dscsystems/go-iec61850/mms"
	"github.com/dscsystems/go-iec61850/model"
)

// TestRCBLayout pins the attribute order and integer widths of the report
// control blocks to IEC 61850-8-1. Clients that read a block as one structure
// decode it by position, and refuse a BRCB with Owner before EntryID.
func TestRCBLayout(t *testing.T) {
	ld, ln := &model.LogicalDevice{Name: "LD"}, &model.LogicalNode{Name: "LLN0"}
	for _, tc := range []struct {
		buffered bool
		fc       model.FC
		names    []string
		sqNum    int
	}{
		{true, model.BR, []string{"RptID", "RptEna", "DatSet", "ConfRev", "OptFlds", "BufTm", "SqNum", "TrgOps",
			"IntgPd", "GI", "PurgeBuf", "EntryID", "TimeofEntry", "ResvTms", "Owner"}, 16},
		{false, model.RP, []string{"RptID", "RptEna", "Resv", "DatSet", "ConfRev", "OptFlds", "BufTm", "SqNum",
			"TrgOps", "IntgPd", "GI"}, 8},
	} {
		do := buildRCBObject(ld, ln, &model.ReportControl{Name: "rcb", Buffered: tc.buffered}, tc.fc, "rcb01")
		var names []string
		for _, c := range doTypeSpec(do, tc.fc).Components {
			names = append(names, c.Name)
			switch {
			case c.Name == "SqNum" && (c.Spec.Kind != mms.TypeUnsigned || c.Spec.Size != tc.sqNum):
				t.Errorf("%v SqNum declared %v/%d, want unsigned/%d", tc.fc, c.Spec.Kind, c.Spec.Size, tc.sqNum)
			case c.Name == "ResvTms" && (c.Spec.Kind != mms.TypeInteger || c.Spec.Size != 16):
				t.Errorf("ResvTms declared %v/%d, want integer/16", c.Spec.Kind, c.Spec.Size)
			}
		}
		if !slices.Equal(names, tc.names) {
			t.Errorf("%v layout\n got %v\nwant %v", tc.fc, names, tc.names)
		}
	}
}
