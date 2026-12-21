package route

import (
	"strings"
	"sync"
	"testing"

	"github.com/sageparadax/Tunnel-Panel/internal/rules"
	"github.com/sageparadax/Tunnel-Panel/internal/sourcelist"
)

// TestPreviewRendersTheSharedSourceLists: what the operator reads before
// committing is the payload that would be applied, and an apply renders a rule
// that allows a shared list as a match on the declared set. A preview built
// from RecordFrom used to lose the lists, rendering the rule as an open relay.
func TestPreviewRendersTheSharedSourceLists(t *testing.T) {
	h := newHarness(t)
	lists := sourcelist.NewRepo(h.db)

	mci, err := lists.Create(h.ctx, sourcelist.Input{
		Name:    "MCI",
		Entries: []string{"5.22.0.0/20\n2.144.0.0/14"},
	})
	if err != nil {
		t.Fatalf("storing the source list failed: %v", err)
	}

	req := request("Web relay", 2044)
	req.SourceListIDs = []int64{mci.SourceListID}

	created, err := h.service.PreviewCreate(h.ctx, req)
	if err != nil {
		t.Fatalf("PreviewCreate returned an unexpected error: %v", err)
	}
	if len(created.Route.SourceLists) != 1 || created.Route.SourceLists[0].SourceListID != mci.SourceListID {
		t.Errorf("the previewed rule lost the shared list: %+v", created.Route.SourceLists)
	}
	for _, want := range []string{SourceSetName(created.Route.RouteRuleID), "5.22.0.0/20", "2.144.0.0/14"} {
		if !strings.Contains(created.Payload, want) {
			t.Errorf("the preview payload does not declare %s:\n%s", want, created.Payload)
		}
	}

	stored, err := h.service.Create(h.ctx, req)
	if err != nil {
		t.Fatalf("Create returned an unexpected error: %v", err)
	}

	updated, err := h.service.PreviewUpdate(h.ctx, stored.Route.RouteRuleID, req)
	if err != nil {
		t.Fatalf("PreviewUpdate returned an unexpected error: %v", err)
	}
	if len(updated.Route.SourceLists) != 1 || updated.Route.SourceLists[0].SourceListID != mci.SourceListID {
		t.Errorf("the previewed update lost the shared list: %+v", updated.Route.SourceLists)
	}
	for _, want := range []string{SourceSetName(stored.Route.RouteRuleID), "5.22.0.0/20", "2.144.0.0/14"} {
		if !strings.Contains(updated.Payload, want) {
			t.Errorf("the update preview payload does not declare %s:\n%s", want, updated.Payload)
		}
	}
}

// renderCounter counts the renders that pass through the real backend, which
// the preview planner reaches through the fake that wraps it.
type renderCounter struct {
	rules.Backend
	mu      sync.Mutex
	renders int
}

func (c *renderCounter) Render(rs rules.Ruleset) (rules.Payload, error) {
	c.mu.Lock()
	c.renders++
	c.mu.Unlock()
	return c.Backend.Render(rs)
}

// TestThePreviousRulesetIsNotRenderedWhenAPayloadIsRetained: once a payload the
// kernel accepted has been retained, the rollback restores it and the previous
// state never has to be rendered at all. Rendering it anyway turned a preview
// of a change into a refusal when the stored state had become unrenderable.
func TestThePreviousRulesetIsNotRenderedWhenAPayloadIsRetained(t *testing.T) {
	counter := &renderCounter{}
	h := newHarnessWith(t, func(b rules.Backend) rules.Backend {
		counter.Backend = b
		return counter
	})

	if _, err := h.service.PreviewCreate(h.ctx, request("first", 2044)); err != nil {
		t.Fatalf("the first preview failed: %v", err)
	}
	counter.mu.Lock()
	before := counter.renders
	counter.mu.Unlock()
	if before == 0 {
		t.Fatal("the preview never reached the backend")
	}

	if _, err := h.service.Create(h.ctx, request("first", 2044)); err != nil {
		t.Fatalf("Create returned an unexpected error: %v", err)
	}
	counter.mu.Lock()
	counter.renders = 0
	counter.mu.Unlock()

	if _, err := h.service.PreviewCreate(h.ctx, request("second", 2045)); err != nil {
		t.Fatalf("the second preview failed: %v", err)
	}
	counter.mu.Lock()
	after := counter.renders
	counter.mu.Unlock()
	if after != 1 {
		t.Errorf("a preview with a retained payload rendered the ruleset %d times, want once "+
			"(the desired state only, not the previous state too)", after)
	}
}

// TestDuplicateFindsTheNextFreeCopyName guards the single-query rewrite of
// freeTitle: the copy takes the first free name, skipping the ones already in
// use.
func TestDuplicateFindsTheNextFreeCopyName(t *testing.T) {
	h := newHarness(t)
	created, err := h.service.Create(h.ctx, request("Web relay", 2044))
	if err != nil {
		t.Fatal(err)
	}

	first, err := h.service.Duplicate(h.ctx, created.Route.RouteRuleID, Request{})
	if err != nil {
		t.Fatalf("Duplicate returned an unexpected error: %v", err)
	}
	if want := "Web relay (copy)"; first.Route.RouteRuleTitle != want {
		t.Errorf("the first copy is called %q, want %q", first.Route.RouteRuleTitle, want)
	}

	second, err := h.service.Duplicate(h.ctx, created.Route.RouteRuleID, Request{})
	if err != nil {
		t.Fatalf("the second Duplicate returned an unexpected error: %v", err)
	}
	if want := "Web relay (copy 3)"; second.Route.RouteRuleTitle != want {
		t.Errorf("the second copy is called %q, want %q", second.Route.RouteRuleTitle, want)
	}
}
