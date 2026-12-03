package rootplan

import (
	"crypto/ed25519"
	"crypto/rand"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
	"strings"
	"testing"
	"time"
)

func TestBaySignatureCoversProjectBranchAndRefs(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	fp := "SHA256:" + strings.Repeat("a", 43)
	now := time.Now()
	p, e := NewBay(bay.Request{Action: "up", Project: "demo", Branch: "one", Profile: "full", Refs: map[string]string{"frontend": "another"}}, strings.Repeat("a", 32), fp, fp, now)
	if e != nil {
		t.Fatal(e)
	}
	p, e = Sign(p, key)
	if e != nil {
		t.Fatal(e)
	}
	if e = Verify(p, pub, now); e != nil {
		t.Fatal(e)
	}
	if e = Verify(p, other, now); e == nil {
		t.Fatal("accepted foreign project key")
	}
	p.Bay.Request.Refs["frontend"] = "changed"
	if e = Verify(p, pub, now); e == nil {
		t.Fatal("accepted modified component ref")
	}
	p.Action = "audit"
	if _, e = Sign(p, key); e == nil {
		t.Fatal("accepted Bay coordinates on a generic operation")
	}
}
