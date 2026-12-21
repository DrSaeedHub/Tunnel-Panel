package route

import (
	"reflect"
	"testing"

	"github.com/sageparadax/Tunnel-Panel/internal/model"
)

// TestInputKeepsTheSourceListsOfTheRule covers CR-019: a copy built from Input
// (Duplicate does exactly that) must keep the shared lists the rule allows.
// Without them the copy has neither lists nor CIDRs and silently allows every
// source.
func TestInputKeepsTheSourceListsOfTheRule(t *testing.T) {
	rec := Record{
		SourceLists: []model.SourceList{
			{SourceListID: 7, Name: "MCI"},
			{SourceListID: 9, Name: "Office"},
		},
	}

	in := Input(rec)
	want := []int64{7, 9}
	if !reflect.DeepEqual(in.SourceListIDs, want) {
		t.Fatalf("Input kept source lists %v, want %v", in.SourceListIDs, want)
	}
}
