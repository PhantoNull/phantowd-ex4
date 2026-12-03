// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package thermalpolicy

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/bootidentity"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/configjson"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
)

var (
	ErrRestartBootMismatch = errors.New("thermal supervision record belongs to a different kernel boot")
	ErrShutdownNotRequired = errors.New("no thermal shutdown decision has been made")
)

const (
	restartCurrentName = "thermal-guard.json"
	restartPendingName = "thermal-guard.pending"
	restartIntentName  = "thermal-guard.intent"
	restartRecordLimit = 256
)

type restartRecord struct {
	Revision uint64 `json:"revision"`
	BootID   string `json:"boot_id"`
	Issues   Issue  `json:"shutdown_issues"`
}

func (r restartRecord) validate() error {
	const assessedIssues = InvalidInput | TemperatureUnavailable | ControllerUnavailable | FanUnavailable |
		TemperatureWarning | CriticalTemperature | ControllerFault | FanTooSlow | ObservationsSeparated |
		CoolingRecoveryExpired | ObservationDeadlineExpired
	if bootidentity.Valid(r.BootID) {
		if r.Revision == 1 && r.Issues == 0 {
			return nil
		}
		if r.Revision == 2 && r.Issues & ^assessedIssues == 0 && decide(Operating, r.Issues).Action == ShutdownRequired {
			return nil
		}
	}
	return revisionstore.ErrInvalid
}

func restartCodec() revisionstore.Codec[restartRecord] {
	return revisionstore.Codec[restartRecord]{
		CurrentName: restartCurrentName, PendingName: restartPendingName, IntentName: restartIntentName,
		MaxBytes: restartRecordLimit, RefusePending: true, RefuseExtraEntries: true,
		Validate: restartRecord.validate, Revision: func(r restartRecord) uint64 { return r.Revision },
		Decode: func(reader io.Reader) (restartRecord, error) {
			data, err := io.ReadAll(io.LimitReader(reader, restartRecordLimit+1))
			if err != nil {
				return restartRecord{}, err
			}
			if _, err := configjson.DecodeEnvelope(data, restartRecordLimit, 1, "revision", "boot_id", "shutdown_issues"); err != nil {
				return restartRecord{}, err
			}
			var record restartRecord
			if err := json.Unmarshal(data, &record); err != nil {
				return restartRecord{}, err
			}
			return record, record.validate()
		},
		ValidateTransition: func(previous, next restartRecord) error {
			if previous.Revision != 1 || next.Revision != 2 || previous.BootID != next.BootID {
				return revisionstore.ErrInvalid
			}
			return nil
		},
	}
}

// RestartGuard owns a supervisor and its boot-scoped interruption record.
// The startup owner supplies a private, independently provisioned directory
// that survives process restart. It must keep that directory for the boot.
// The guard must not be copied after first use.
type RestartGuard struct {
	mu         sync.Mutex
	supervisor *Supervisor
	store      *revisionstore.Store[restartRecord]
	bootID     string
	shutdown   Decision
	attempted  bool
	recordErr  error
	closed     bool
}

// StartRestartGuard durably arms supervision before evaluating any samples.
// Only a pristine directory can start a new guard. A process restart uses
// RecoverRestartDecision against the existing directory.
func StartRestartGuard(directory *os.File, profile Profile) (*RestartGuard, error) {
	supervisor, err := NewSupervisor(profile)
	if err != nil {
		return nil, err
	}
	bootID, err := bootidentity.Read()
	if err != nil {
		return nil, err
	}
	store, err := revisionstore.OpenDirectoryWithCodec(directory, restartCodec())
	if err != nil {
		return nil, err
	}
	if err := store.CommitPristine(restartRecord{Revision: 1, BootID: bootID}); err != nil {
		return nil, errors.Join(err, store.Close())
	}
	return &RestartGuard{supervisor: supervisor, store: store, bootID: bootID}, nil
}

// RecoverRestartDecision reports the recorded shutdown or the conservative
// interruption decision. Even with an error it requires shutdown and grants
// no admission. The record stays available for the boot owner to review.
func RecoverRestartDecision(directory *os.File) (Decision, error) {
	interrupted := Decision{ShutdownRequired, SupervisionInterrupted}
	bootID, err := bootidentity.Read()
	if err != nil {
		return interrupted, err
	}
	store, err := revisionstore.OpenDirectoryWithCodec(directory, restartCodec())
	if err != nil {
		return interrupted, err
	}
	record, err := store.Load()
	if err := errors.Join(err, store.Close()); err != nil {
		return interrupted, err
	}
	if record.BootID != bootID {
		return interrupted, ErrRestartBootMismatch
	}
	if record.Revision == 2 {
		return Decision{ShutdownRequired, record.Issues}, nil
	}
	return interrupted, nil
}

func (g *RestartGuard) Observe(now time.Duration, snapshot Snapshot) Decision {
	return g.evaluate(now, snapshot, false)
}

func (g *RestartGuard) Admit(now time.Duration, snapshot Snapshot) Decision {
	return g.evaluate(now, snapshot, true)
}

// AssessmentDeadline reports the supervisor's next operating deadline.
func (g *RestartGuard) AssessmentDeadline() (time.Duration, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return 0, false
	}
	return g.supervisor.AssessmentDeadline()
}

// CheckAssessmentDeadline records the first shutdown decision in memory.
// The runtime dispatches protection before persisting it with RecordShutdown.
func (g *RestartGuard) CheckAssessmentDeadline(now time.Duration) (Decision, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return Decision{ShutdownRequired, SupervisionInterrupted}, true
	}
	decision, expired := g.supervisor.CheckAssessmentDeadline(now)
	if expired {
		g.shutdown = decision
	}
	return decision, expired
}

func (g *RestartGuard) evaluate(now time.Duration, snapshot Snapshot, admit bool) Decision {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return Decision{ShutdownRequired, SupervisionInterrupted}
	}
	if deadline, armed := g.supervisor.AssessmentDeadline(); armed && now > deadline {
		g.shutdown, _ = g.supervisor.CheckAssessmentDeadline(now)
		return g.shutdown
	}
	decision := g.supervisor.evaluate(now, snapshot, admit)
	if decision.Action == ShutdownRequired {
		g.shutdown = decision
	}
	return decision
}

// RecordShutdown retains the first decision's issue flags. Dispatch protection
// before calling this method. A process interruption already requires shutdown
// even if this write fails or never starts. Repeated calls return the first
// publication result without retrying it.
func (g *RestartGuard) RecordShutdown() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return revisionstore.ErrClosed
	}
	if g.shutdown.Action != ShutdownRequired {
		return ErrShutdownNotRequired
	}
	if !g.attempted {
		g.attempted = true
		g.recordErr = g.store.Commit(1, restartRecord{Revision: 2, BootID: g.bootID, Issues: g.shutdown.Issues})
	}
	return g.recordErr
}

func (g *RestartGuard) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	return g.store.Close()
}
