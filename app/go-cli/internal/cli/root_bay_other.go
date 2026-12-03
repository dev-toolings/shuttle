//go:build !linux

package cli

import (
	"context"
	"crypto/ed25519"
	"errors"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/rootplan"
)

func runRootBay(context.Context, rootplan.Plan, ed25519.PublicKey) ([]byte, error) {
	return nil, errors.New("the Bay helper requires Linux")
}

func protectBayNamespace(rootplan.Plan) error { return nil }
