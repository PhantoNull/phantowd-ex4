// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"fmt"
	"io"
	"io/fs"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/fileservice"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/backingpin"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/servicestatus"
)

type rc0ServiceOwners struct {
	smb   *registeredSamba
	nfs   *registeredNFS
	iscsi *backingpin.NetworkTarget
}

const deviceTreeModel = "firmware/devicetree/base/model"

func rc0VersatileResearchMachine(sys fs.FS) bool {
	model, err := readThermalAttribute(sys, deviceTreeModel)
	if err != nil || string(model) != "ARM Versatile PB\x00" {
		return false
	}
	compatible, err := readThermalAttribute(sys, ex4DeviceTree)
	return err == nil && string(compatible) == "arm,versatile-pb\x00"
}

func rc0KernelVersatileResearchMachine() bool {
	sys, ok := openThermalSysFS()
	if !ok {
		return false
	}
	defer sys.Close()
	return rc0VersatileResearchMachine(sys)
}

// Report the board basis for the startup gate independently of the SoC sample.
// The sample is useful for diagnosis without qualifying the cooling system.
func writeRC0CoolingStatus(output io.Writer, sys thermalSource) error {
	cooling := "unverified"
	sample := socTemperatureObservation{status: socTempUnavailable}
	if sys != nil {
		if rc0VersatileResearchMachine(sys) {
			cooling = "qemu-research"
			sample.status = socTempNotApplicable
		} else {
			sample = observeEX4SoCTemperature(sys)
		}
	}
	line := fmt.Sprintf("cooling=%s soc_temperature_status=%s", cooling, sample.status)
	if sample.milliC != nil {
		line += fmt.Sprintf(" soc_temperature_millicelsius=%d", *sample.milliC)
	}
	_, err := fmt.Fprintln(output, line)
	return err
}

// Device startup has no admitted cooling provider yet. Keep the existing
// service rehearsals available only on the exact generic QEMU board profile.
func rc0StartupStorage(approval *rc0StorageApproval, researchMachine bool) (*rc0StorageApproval, servicestatus.Snapshot) {
	result := servicestatus.Snapshot{
		SMB: servicestatus.Inactive, NFS: servicestatus.Inactive, ISCSI: servicestatus.Inactive,
		CoolingGate: servicestatus.CoolingVerificationRequired,
	}
	if researchMachine {
		result.CoolingGate = servicestatus.CoolingQEMUResearch
	}
	if approval == nil {
		return nil, result
	}
	state, reason := servicestatus.Starting, servicestatus.Reason(0)
	if !researchMachine {
		state, reason = servicestatus.ReviewRequired, servicestatus.CoolingUnverified
	}
	if approval.SMB != nil {
		result.SMB, result.Reasons.SMB = state, reason
	}
	if approval.NFS != nil {
		result.NFS, result.Reasons.NFS = state, reason
	}
	if approval.ISCSI != nil {
		result.ISCSI, result.Reasons.ISCSI = state, reason
	}
	if !researchMachine {
		return nil, result
	}
	return approval, result
}

func rc0SambaReviewStatus(status servicestatus.Snapshot) servicestatus.Snapshot {
	if status.SMB == servicestatus.Starting {
		status.SMB, status.Reasons.SMB = servicestatus.ReviewRequired, servicestatus.SambaJournalUnresolved
	}
	if status.NFS == servicestatus.Starting {
		status.NFS, status.Reasons.NFS = servicestatus.ReviewRequired, servicestatus.SambaJournalUnresolved
	}
	if status.ISCSI == servicestatus.Starting {
		status.ISCSI, status.Reasons.ISCSI = servicestatus.ReviewRequired, servicestatus.SambaJournalUnresolved
	}
	return status
}

// Old revisions can be read and repaired even when their folders overlap.
// Leave only an explicitly requested NFS recovery eligible to start.
func rc0StartupFileServices(config fileservice.Config, approval *rc0StorageApproval,
	status servicestatus.Snapshot, recoveringNFS bool) (*rc0StorageApproval, servicestatus.Snapshot) {
	if config.ValidateSeparateRoots() == nil {
		return approval, status
	}
	held := *approval
	held.SMB = nil
	status.SMB, status.Reasons.SMB = servicestatus.ReviewRequired, servicestatus.FileServicePathOverlap
	if !recoveringNFS {
		held.NFS = nil
		status.NFS, status.Reasons.NFS = servicestatus.ReviewRequired, servicestatus.FileServicePathOverlap
	}
	return &held, status
}

func (o *rc0ServiceOwners) status(status servicestatus.Snapshot) servicestatus.Snapshot {
	if status.SMB != servicestatus.ReviewRequired {
		status.SMB, status.Reasons.SMB = o.smb.runtimeState()
	}
	if status.NFS != servicestatus.ReviewRequired {
		status.NFS, status.Reasons.NFS = o.nfs.runtimeState()
	}
	status.ISCSI, status.Reasons.ISCSI = o.iscsi.RuntimeStatus()
	return status
}

func (s *registeredSamba) runtimeState() (servicestatus.State, servicestatus.Reason) {
	if s == nil {
		return servicestatus.Inactive, 0
	}
	if !s.mu.TryLock() {
		return servicestatus.Transitioning, 0
	}
	defer s.mu.Unlock()
	switch {
	case s.review != nil:
		return servicestatus.ReviewRequired, servicestatus.ReasonForReview(s.review)
	case s.stopped || s.closed:
		return servicestatus.Stopped, 0
	case s.started:
		return servicestatus.Admitted, 0
	default:
		return servicestatus.Starting, 0
	}
}

func (s *registeredNFS) runtimeState() (servicestatus.State, servicestatus.Reason) {
	if s == nil {
		return servicestatus.Inactive, 0
	}
	if !s.mu.TryLock() {
		return servicestatus.Transitioning, 0
	}
	defer s.mu.Unlock()
	switch {
	case s.review != nil:
		return servicestatus.ReviewRequired, servicestatus.ReasonForReview(s.review)
	case s.closed:
		return servicestatus.Stopped, 0
	default:
		// Only the successfully started owner is published.
		return servicestatus.Admitted, 0
	}
}
