package operations

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Bay owns its executor lock from reservation through the final journal write.
// Acquiring it proves any prior Bay invocation on this app has stopped. Its
// per-resource intentions remain in the Bay ledger for the next reconciliation.
func (c *Coordinator) RunBay(ctx context.Context, req Request, phase string, fn func(context.Context) error) error {
	if err := validateRequest(req); err != nil {
		return err
	}
	if req.Kind != "bay" || req.App == "" || req.ID == "" {
		return errors.New("invalid Bay reservation")
	}
	return c.withFileLock(ctx, c.applicationLockPath(req.App), c.lockWait, func() error {
		if err := c.withLock(ctx, func() error {
			records, err := c.readRecords()
			if err != nil {
				return err
			}
			for _, r := range records {
				if r.ID == req.ID {
					return errors.New("Bay request already submitted; inspect bay ls before retrying")
				}
				if r.Kind != "bay" || r.App != req.App || r.State != "active" && !r.RecoveryRequired {
					continue
				}
				if r.Principal != req.Principal || r.Host != req.Host || r.OwnerKeyFingerprint != req.OwnerKeyFingerprint {
					return errors.New("prior Bay reservation has a different owner")
				}
				r.UpdatedAt = c.now().UTC().Format(time.RFC3339Nano)
				r.State = "failed"
				r.LeaseUntil = ""
				r.RecoveryRequired = false
				r.Result = "previous executor stopped; resources require Bay reconciliation"
				c.appendEvent(&r, c.now().UTC(), "handoff", phase, false)
				if err := c.writeRecord(r); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		h, err := c.Reserve(ctx, req)
		if err != nil {
			return err
		}
		p := PhaseRequest{ID: req.ID, Kind: req.Kind, App: req.App, Principal: req.Principal, Host: req.Host, OwnerKeyFingerprint: req.OwnerKeyFingerprint, PlanExpiresAt: req.PlanExpiresAt, Name: phase}
		err = c.runApplicationPhaseLocked(ctx, p, func(ctx context.Context, _ Record) error {
			if e := fn(ctx); e != nil {
				return KnownOutcome(e)
			}
			return nil
		})
		if err != nil {
			return errors.Join(err, h.Fail(fmt.Sprintf("Bay %s interrupted; inspect the preview ledger", phase)))
		}
		return h.Complete("Bay " + phase + " completed")
	})
}
