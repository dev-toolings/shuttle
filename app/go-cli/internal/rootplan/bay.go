package rootplan

import (
	"errors"
	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
	"time"
)

// NewBay uses a project-specific trust anchor. The request names logical
// resources only. Paths, quotas, DNS, services and credentials live on the host.
func NewBay(r bay.Request, nonce, operator, host string, now time.Time) (Plan, error) {
	return seal(Plan{Schema: Schema, Action: "bay", GeneratedAt: now.UTC().Format(time.RFC3339), ExpiresAt: now.Add(2 * time.Minute).UTC().Format(time.RFC3339), OperatorUser: "deploy", OperatorKeyFingerprint: operator, RequiredHostFingerprint: host, Bay: &BayOperation{Request: r, Nonce: nonce}})
}

type BayOperation struct {
	Request bay.Request `json:"request"`
	Nonce   string      `json:"nonce"`
}

func validateBay(p Plan) error {
	if p.Bay == nil || !operationID.MatchString(p.Bay.Nonce) || p.OperationID != "" || p.Stack != nil || p.Run != nil || p.Baseline != nil || p.Audit != nil || p.PreDeploy != nil || p.ReadyProbe != nil {
		return errors.New("invalid bay envelope")
	}
	return p.Bay.Request.Validate()
}
