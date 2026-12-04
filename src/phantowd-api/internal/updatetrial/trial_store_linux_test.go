// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
	"golang.org/x/sys/unix"
)

const (
	childMode = "PHANTOWD_UPDATE_TRIAL_TEST_CHILD"
	childExit = 67
)

func testDirectory(t *testing.T) (string, *os.File) {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { directory.Close() })
	return path, directory
}

func runTrialChild(t *testing.T, directory *os.File, mode string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTrialRecordChild$")
	cmd.Env = append(os.Environ(), childMode+"="+mode)
	cmd.ExtraFiles = []*os.File{directory}
	output, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != childExit {
		t.Fatalf("fixture did not exit at the expected boundary: %v %s", err, output)
	}
}

func setFixtureJournalBoot(journal *Journal, boot *BootObservation) {
	journal.readBoot = func() (string, time.Duration, error) {
		return boot.BootID, boot.At, nil
	}
}

func TestFallbackPublicationRequiresDurableReceiptAndStillFreshHealth(t *testing.T) {
	path, directory := testDirectory(t)
	journal, err := OpenJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	initial, boot, _ := newFixture(t)
	initial, err = NewPendingWithHealthDeadline(initial.data.Binding, boot.At+time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	setFixtureJournalBoot(journal, &boot)
	if err := journal.Begin(initial); err != nil {
		t.Fatal(err)
	}
	observed, err := journal.ObserveBoot(initial.Revision(), boot.TrialID, boot.ImageSHA256)
	if err != nil {
		t.Fatal(err)
	}
	review, err := journal.MarkInterrupted(observed.Revision())
	if err != nil {
		t.Fatal(err)
	}
	boot.BootID = strings.Repeat("9", 32)
	boot.ImageSHA256 = initial.data.FallbackSHA256
	health := readyHealth(boot.BootID, boot.At)
	failure := errors.New("receipt sync failed")
	confirm := func(ctx context.Context, retain func(Record) error) error {
		_, err := journal.ConfirmFallbackWithReceipt(ctx, review.Revision(), boot.TrialID, boot.ImageSHA256,
			health, time.Second, retain)
		return err
	}
	if err := confirm(t.Context(), func(Record) error { return failure }); !errors.Is(err, failure) {
		t.Fatalf("failed receipt did not stop publication: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := confirm(ctx, func(Record) error { cancel(); return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("publication continued after cancellation: %v", err)
	}
	if err := confirm(t.Context(), func(Record) error { boot.At += 2 * time.Second; return nil }); !errors.Is(err, ErrHealthPending) {
		t.Fatalf("receipt publication used expired readiness: %v", err)
	}
	if got, err := journal.Load(); err != nil || got != review {
		t.Fatalf("refusal changed the reviewed journal: %+v, %v", got, err)
	}

	boot.At = health.Management.At
	readinessReads := 0
	journal.readBoot = func() (string, time.Duration, error) {
		readinessReads++
		if readinessReads == 3 {
			// The receipt check passed, but time spent syncing the journal
			// used the remainder of the readiness window.
			boot.At += 2 * time.Second
		}
		return boot.BootID, boot.At, nil
	}
	receiptPath, receiptDir := testDirectory(t)
	receiptPath = filepath.Join(receiptPath, "fallback-approval.json")
	err = confirm(t.Context(), func(next Record) error {
		data, err := json.Marshal(next)
		if err != nil {
			return err
		}
		receipt, err := os.OpenFile(receiptPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, err = receipt.Write(data)
		return errors.Join(err, receipt.Sync(), receipt.Close(), receiptDir.Sync())
	})
	if !errors.Is(err, ErrHealthPending) || readinessReads != 3 {
		t.Fatalf("publication exposed confirmation after readiness expired: reads=%d err=%v", readinessReads, err)
	}
	want, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := Decode(want)
	if err != nil {
		t.Fatal(err)
	}
	published, err := os.ReadFile(filepath.Join(path, currentName))
	if err != nil || string(published) != string(want) {
		t.Fatalf("refusal did not preserve the exact approved replacement: %v", err)
	}
	intentPath := filepath.Join(path, intentName)
	if intent, err := os.Stat(intentPath); err != nil || !intent.Mode().IsRegular() || intent.Size() != 0 {
		t.Fatalf("refusal retired or changed the intent: %v", err)
	}
	if _, err := journal.Load(); !errors.Is(err, revisionstore.ErrReview) {
		t.Fatalf("expired confirmation remained visible through the journal: %v", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if err := reconcilePublishedFallback(t.Context(), directory, approved, initial.data.Binding, boot.ImageSHA256,
		readyHealth(boot.BootID, boot.At), time.Second, journal.readBoot); err != nil {
		t.Fatalf("fresh evidence could not reconcile the retained approval: %v", err)
	}
	if _, err := os.Stat(intentPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("successful reconciliation did not retire the intent: %v", err)
	}
	t.Log("Expired readiness withheld publication until the approved fallback was reconciled with fresh evidence.")
}

func TestTrialRecordAfterProcessExit(t *testing.T) {
	for _, name := range []string{"same boot requires new confirmation", "different boot enters review"} {
		t.Run(name, func(t *testing.T) {
			_, directory := testDirectory(t)
			runTrialChild(t, directory, "observed")
			store, err := OpenJournal(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			pending, boot, health := newFixture(t)
			setFixtureJournalBoot(store, &boot)
			expected, err := pending.ObserveBoot(boot)
			current, loadErr := store.Load()
			if err != nil || loadErr != nil || current != expected || current.Phase() != BootObserved {
				t.Fatalf("process exit failed to preserve unconfirmed record: %v, %v, %+v", err, loadErr, current)
			}
			if _, err := store.ObserveBoot(1, boot.TrialID, boot.ImageSHA256); !errors.Is(err, revisionstore.ErrConflict) {
				t.Fatalf("stale write unexpectedly succeeded: %v", err)
			}
			if _, err := store.ConfirmHealth(current.Revision(), boot.TrialID, boot.ImageSHA256, Health{}, time.Second); !errors.Is(err, ErrHealthPending) {
				t.Fatalf("reopen confirmed a boot without current health: %v", err)
			}
			want := HealthConfirmed
			boot.At = 6 * time.Second
			if _, err := store.ConfirmHealth(current.Revision(), boot.TrialID, boot.ImageSHA256, health, time.Nanosecond); !errors.Is(err, ErrHealthPending) {
				t.Fatalf("old health was accepted before publication: %v", err)
			}
			if name == "different boot enters review" {
				want = ReviewRequired
				boot.BootID = strings.Repeat("9", 32)
			}
			next, err := store.ConfirmHealth(current.Revision(), boot.TrialID, boot.ImageSHA256, health, time.Second)
			if err != nil || next.Phase() != want {
				t.Fatalf("unexpected result with a fresh boot observation: %v, %+v", err, next)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := OpenJournal(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			terminal, err := reopened.Load()
			if err != nil || terminal != next {
				t.Fatalf("terminal record not retained: %v, %+v", err, terminal)
			}
			if _, err := terminal.ConfirmHealth(boot, health, time.Second); !errors.Is(err, ErrTransition) {
				t.Fatalf("terminal record could be replayed: %v", err)
			}
		})
	}
}

func TestInterruptedStageRequiresReview(t *testing.T) {
	path, directory := testDirectory(t)
	runTrialChild(t, directory, "short-write")

	pending, boot, _ := newFixture(t)
	observed, err := pending.ObserveBoot(boot)
	if err != nil {
		t.Fatal(err)
	}
	currentFile := filepath.Join(path, currentName)
	pendingFile := filepath.Join(path, pendingName)
	initial, _ := json.Marshal(pending)
	next, _ := json.Marshal(observed)
	checkFile := func(file, expected string) {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil || string(data) != expected {
			t.Fatalf("unexpected retained bytes in %s: %v (size %d)", filepath.Base(file), err, len(data))
		}
	}
	checkFile(currentFile, string(initial))
	checkFile(pendingFile, string(next[:128]))
	if journal, err := OpenJournal(directory); !errors.Is(err, revisionstore.ErrReview) || journal != nil {
		t.Fatalf("interrupted stage admitted on reopen: %v", err)
	}
	checkFile(currentFile, string(initial))
	checkFile(pendingFile, string(next[:128]))
}

func TestRetainedPublicationIntentRequiresTrialReview(t *testing.T) {
	path, directory := testDirectory(t)
	runTrialChild(t, directory, "observed")
	journal, err := OpenJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	current, err := journal.Load()
	if err != nil || current.Phase() != BootObserved {
		t.Fatalf("successful publication left the journal unavailable: %v", err)
	}
	intent := filepath.Join(path, intentName)
	if _, err := os.Lstat(intent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("successful publication retained intent: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(path, pendingName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("successful publication retained a stage: %v", err)
	}
	marker, err := os.OpenFile(intent, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(marker.Sync(), marker.Close(), directory.Sync()); err != nil {
		t.Fatal(err)
	}
	if _, err := journal.Load(); !errors.Is(err, revisionstore.ErrReview) {
		t.Fatalf("journal ignored a retained publication intent: %v", err)
	}
	if _, err := journal.MarkInterrupted(current.Revision()); !errors.Is(err, revisionstore.ErrReview) {
		t.Fatalf("journal advanced while intent was retained: %v", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if reopened, err := OpenJournal(directory); reopened != nil || !errors.Is(err, revisionstore.ErrReview) {
		t.Fatalf("reopen ignored the retained publication intent: %v", err)
	}
	published, err := os.ReadFile(filepath.Join(path, currentName))
	expected, encodeErr := json.Marshal(current)
	if err != nil || encodeErr != nil || string(published) != string(expected) {
		t.Fatalf("refused operations changed the trial record: %v", errors.Join(err, encodeErr))
	}
	if info, err := os.Lstat(intent); err != nil || !info.Mode().IsRegular() || info.Size() != 0 {
		t.Fatalf("refused operations removed or changed intent: %v", err)
	}
}

func TestJournalRequiresPristineStateAndExclusiveLock(t *testing.T) {
	path, directory := testDirectory(t)
	journal, err := OpenJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	if competing, err := OpenJournal(directory); !errors.Is(err, revisionstore.ErrBusy) || competing != nil {
		t.Fatalf("second journal obtained the directory: %v", err)
	}
	initial, _, _ := newFixture(t)
	if _, err := journal.MarkInterrupted(0); !errors.Is(err, ErrTransition) {
		t.Fatalf("advance initialized the journal: %v", err)
	}
	unfamiliar := filepath.Join(path, "old-evidence")
	if err := os.WriteFile(unfamiliar, []byte("retain"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := journal.Begin(initial); !errors.Is(err, revisionstore.ErrReview) {
		t.Fatalf("journal was initialized over unfamiliar data: %v", err)
	}
	if _, err := journal.Load(); !errors.Is(err, revisionstore.ErrReview) {
		t.Fatalf("journal ignored existing evidence: %v", err)
	}
	if data, err := os.ReadFile(unfamiliar); err != nil || string(data) != "retain" {
		t.Fatalf("journal changed the existing evidence: %v", err)
	}
	if _, err := os.Stat(filepath.Join(path, currentName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal created a current record: %v", err)
	}
}

func TestUnrecognizedEvidenceBlocksTrialAdvance(t *testing.T) {
	path, directory := testDirectory(t)
	journal, err := OpenJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	initial, boot, _ := newFixture(t)
	if err := journal.Begin(initial); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(path, currentName)
	original, err := os.ReadFile(current)
	if err != nil {
		t.Fatal(err)
	}
	const evidenceName = "recovery-evidence"
	evidence := filepath.Join(path, evidenceName)
	if err := os.WriteFile(evidence, []byte("retain"), 0600); err != nil {
		t.Fatal(err)
	}
	if loaded, err := journal.Load(); !errors.Is(err, revisionstore.ErrReview) || loaded != (Record{}) {
		t.Errorf("journal loaded a trial alongside unfamiliar evidence: %v", err)
	}
	if _, err := journal.ObserveBoot(initial.Revision(), boot.TrialID, boot.ImageSHA256); !errors.Is(err, revisionstore.ErrReview) {
		t.Errorf("journal advanced alongside unfamiliar evidence: %v", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if reopened, err := OpenJournal(directory); !errors.Is(err, revisionstore.ErrReview) || reopened != nil {
		if reopened != nil {
			reopened.Close()
		}
		t.Errorf("journal reopened alongside unfamiliar evidence: %v", err)
	}
	report, err := InspectReview(context.Background(), directory)
	if err != nil || report.State != "unrecognized-entries" || !report.ReviewRequired {
		t.Errorf("diagnostic did not require review: %+v, %v", report, err)
	}
	for filename, want := range map[string]string{current: string(original), evidence: "retain"} {
		if got, err := os.ReadFile(filename); err != nil || string(got) != want {
			t.Errorf("journal changed %s: %v", filepath.Base(filename), err)
		}
	}
	for _, name := range []string{pendingName, intentName} {
		if _, err := os.Lstat(filepath.Join(path, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("journal created %s while refusing evidence: %v", name, err)
		}
	}
}

func TestTrialRecordChild(t *testing.T) {
	mode := os.Getenv(childMode)
	if mode == "" {
		return
	}
	directory := os.NewFile(3, "test-trial-directory")
	store, err := OpenJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	pending, boot, _ := newFixture(t)
	if err := store.Begin(pending); err != nil {
		t.Fatal(err)
	}
	setFixtureJournalBoot(store, &boot)
	if mode == "short-write" {
		var limit unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		limit.Cur = 128
		if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		if _, err := store.ObserveBoot(pending.Revision(), boot.TrialID, boot.ImageSHA256); !errors.Is(err, revisionstore.ErrIO) {
			t.Fatalf("expected a real write failure: %v", err)
		}
		if _, err := store.Load(); !errors.Is(err, revisionstore.ErrReview) {
			t.Fatalf("read admitted during pending review: %v", err)
		}
		if _, err := store.ObserveBoot(pending.Revision(), boot.TrialID, boot.ImageSHA256); !errors.Is(err, revisionstore.ErrReview) {
			t.Fatalf("retry admitted during pending review: %v", err)
		}
		os.Exit(childExit)
	}
	if mode != "observed" {
		t.Fatal("invalid trial fixture mode")
	}
	if _, err := store.ObserveBoot(pending.Revision(), boot.TrialID, boot.ImageSHA256); err != nil {
		t.Fatal(err)
	}
	// Exit before close or any health decision. The parent reopens the files.
	os.Exit(childExit)
}
