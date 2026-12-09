package install

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port"
)

// Timing of a rollback.
const (
	// addrFreeWait is how long a rollback waits for the workspace and the
	// device address to be free, once the daemon is stopped, before it
	// restores the legacy tunnel; addrFreePoll is the time between two
	// looks.
	addrFreeWait = 10 * time.Second
	addrFreePoll = 500 * time.Millisecond
)

// reconnectHint is the last part of the detail of a rollback that did not
// complete: how the employee gets a connection back.
const reconnectHint = "to connect again, run install again, or run the connect command of the bootstrap script"

// stopLegacy takes the confirmed legacy tunnel down, the start of the
// switch-over. It records the step in install.log first and writes the log
// out, so that an install killed from here on leaves the trace. From here on
// every failure rolls back; a failure of the stop itself too, returned as
// the result.
func (p *plan) stopLegacy(deps Deps) *Result {
	p.log.add("stopping legacy tunnel %s on %s", p.legacy.Name, p.legacy.Interface)
	if w := p.log.flush(deps.PrivFS, deps.Roots); w != "" {
		p.technical = append(p.technical, w)
	}
	p.legacyStopped = true
	if err := deps.Legacy.Stop(*p.legacy, *p.legacyConf, p.legacyTools); err != nil {
		res := p.rollback(deps, "cannot stop the legacy tunnel: "+err.Error())
		return &res
	}
	p.log.add("legacy tunnel stopped")
	return nil
}

// rollback undoes the switch-over after the legacy tunnel was taken down
// and the step why failed. It stops and removes the daemon service,
// whether this run registered it or found it, waits up to addrFreeWait
// until no interface but a running legacy tunnel holds the workspace or the
// device address, and restores the legacy tunnel; when the addresses stay
// held it does not try. Each part is tried whatever came of the one before.
//
// The result is INSTALL_ROLLED_BACK when the service is gone and the
// legacy tunnel runs again, else INTERNAL_ERROR. The detail says, in this
// order, what failed, what became of the service, what became of the
// legacy tunnel, and, when not everything was undone, how the employee
// connects again. Neither ~/.ssh/config nor the legacy state directory was
// changed before, so nothing there is undone.
func (p *plan) rollback(deps Deps, why string) Result {
	p.log.add("rolling back: %s", why)
	parts := []string{why}
	removed, rmErr := removeService(deps)
	switch {
	case removed && rmErr != nil:
		parts = append(parts, "the daemon service was removed, but: "+flat(rmErr))
	case rmErr != nil:
		parts = append(parts, "the daemon service could not be removed: "+flat(rmErr))
	case removed:
		parts = append(parts, "the daemon service was stopped and removed")
	default:
		parts = append(parts, "the daemon service was not registered")
	}
	if err := p.restoreLegacy(deps); err != nil {
		parts = append(parts, "the legacy tunnel was not restored: "+err.Error())
		rmErr = errors.Join(rmErr, err)
	} else {
		parts = append(parts, "the legacy tunnel "+p.legacy.Name+" was restored")
	}
	if rmErr != nil {
		p.log.add("rollback incomplete")
		parts = append(parts, reconnectHint)
		return *p.fail(codes.InternalError, strings.Join(parts, "; "))
	}
	p.log.add("rolled back")
	return *p.fail(codes.InstallRolledBack, strings.Join(parts, "; "))
}

// removeService stops the daemon service when it runs and removes it when
// it is registered. When its state cannot be read, it is stopped and
// removed all the same, so that a running daemon does not keep the
// addresses. removed reports that the removal succeeded; err holds every
// step that failed, a failed stop too even when the removal succeeded.
func removeService(deps Deps) (removed bool, err error) {
	var errs []error
	st, serr := deps.Service.Status()
	if serr != nil {
		errs = append(errs, fmt.Errorf("cannot read its state: %w", serr))
	} else if st == port.ServiceNotInstalled {
		return false, nil
	}
	if serr != nil || st == port.ServiceRunning {
		if err := deps.Service.Stop(); err != nil {
			errs = append(errs, fmt.Errorf("cannot stop it: %w", err))
		}
	}
	if err := deps.Service.Uninstall(); err != nil {
		errs = append(errs, fmt.Errorf("cannot remove it: %w", err))
		return false, errors.Join(errs...)
	}
	return true, errors.Join(errs...)
}

// restoreLegacy waits until the workspace and the device address are free
// and restores the legacy tunnel. A legacy tunnel that still runs, as when
// taking it down failed, is left out of the wait; Restore then does
// nothing.
func (p *plan) restoreLegacy(deps Deps) error {
	gw, dev := p.legacyConf.AllowedIPs.Addr(), p.legacyConf.Address.Addr()
	var exclude []string
	if cur, found, err := deps.Legacy.Find(p.legacy.Name); err == nil && found &&
		cur.PublicKey == p.legacy.PublicKey && cur.PeerPublicKey == p.legacy.PeerPublicKey {
		exclude = []string{cur.Interface}
	}
	start := deps.Clock.Now()
	for {
		held, err := deps.Legacy.Occupants(gw, dev, exclude)
		if err != nil {
			return fmt.Errorf("cannot read which interfaces hold the workspace address %s and the device address %s, so it was not tried: %w", gw, dev, err)
		}
		if len(held) == 0 {
			break
		}
		if deps.Clock.Now().Sub(start) >= addrFreeWait {
			return fmt.Errorf("the workspace address %s or the device address %s was still held by %s after %s, so it was not tried",
				gw, dev, strings.Join(held, ", "), addrFreeWait)
		}
		t := deps.Clock.NewTimer(addrFreePoll)
		<-t.C()
	}
	if err := deps.Legacy.Restore(*p.legacy, *p.legacyConf, p.legacyTools); err != nil {
		return err
	}
	p.log.add("legacy tunnel %s restored", p.legacy.Name)
	return nil
}

// flat joins the lines of a joined error on one line.
func flat(err error) string { return strings.ReplaceAll(err.Error(), "\n", "; ") }

// reason is the detail of res without the technical lines of the plan,
// which a result made from it adds again.
func (p *plan) reason(res *Result) string {
	tech := p.detail("")
	if tech == "" {
		return res.Detail
	}
	return strings.TrimSuffix(res.Detail, "\n"+tech)
}
