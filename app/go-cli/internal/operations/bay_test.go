package operations

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestBayRestartsUnderTheExecutorFence(t *testing.T) {
	dir := t.TempDir()
	opts := Options{Root: dir + "/ops", LockPath: dir + "/lock", LockWait: 200 * time.Millisecond}
	c := New(opts)
	id, e := NewID()
	if e != nil {
		t.Fatal(e)
	}
	req := Request{ID: id, App: "p-p-demo", Principal: "bay:p", Kind: "bay", OwnerKeyFingerprint: "SHA256:" + strings.Repeat("A", 43), Host: "host"}
	old, e := c.Reserve(t.Context(), req)
	if e != nil {
		t.Fatal(e)
	}
	// A helper disappeared after reservation. A new process reconciles its own
	// ledger, without touching any other application's operation.
	req.ID, _ = NewID()
	restarted := New(opts)
	calls := 0
	if e = restarted.RunBay(t.Context(), req, "down", func(context.Context) error { calls++; return nil }); e != nil {
		t.Fatal(e)
	}
	r, e := c.readRecord(old.ID())
	if e != nil || r.State != "failed" {
		t.Fatalf("prior journal: %#v %v", r, e)
	}
	if e = restarted.RunBay(t.Context(), req, "down", func(context.Context) error { calls++; return nil }); e == nil || calls != 1 {
		t.Fatal("accepted replay")
	}
	req.ID, _ = NewID()
	cause := errors.New("resource still settling")
	if e = c.RunBay(t.Context(), req, "down", func(context.Context) error { return cause }); !errors.Is(e, cause) {
		t.Fatalf("lost failure: %v", e)
	}
	req.ID, _ = NewID()
	if e = c.RunBay(t.Context(), req, "down", func(context.Context) error { return nil }); e != nil {
		t.Fatal(e)
	}
}
