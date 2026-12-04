// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
)

const (
	restoreSpaceEstimateLimit     = 4096
	maxCombinedRestoreSpaceInputs = 16
)

var errInvalidRestoreSpaceEstimate = errors.New("invalid restore-space estimate")

type restoreSpaceEstimate struct {
	ReportSHA256                string                      `json:"report_sha256,omitempty"`
	ReportPinVerified           bool                        `json:"report_pin_verified,omitempty"`
	SourceManifestSHA256        string                      `json:"source_manifest_sha256,omitempty"`
	DestinationBlockBytes       uint64                      `json:"destination_block_bytes"`
	RequiredPerFilesystemInodes *uint64                     `json:"required_per_filesystem_inodes,omitempty"`
	Inputs                      []restoreSpaceInputEvidence `json:"inputs,omitempty"`
}

type restoreSpaceInput struct {
	path string
	pin  string
}

type restoreSpaceInputEvidence struct {
	ReportSHA256                string `json:"report_sha256"`
	SourceManifestSHA256        string `json:"source_manifest_sha256"`
	RequiredPerFilesystemBytes  uint64 `json:"required_per_filesystem_bytes"`
	RequiredPerFilesystemInodes uint64 `json:"required_per_filesystem_inodes"`
}

func (r *filesystemSpaceRequest) load(pin string) error {
	if r != nil && len(r.combinedInputs) != 0 {
		if pin != "" {
			return errors.New("a combined restore-space input supplies its own SHA-256")
		}
		return r.loadCombined()
	}
	if r == nil || r.estimatePath == "" {
		if pin != "" {
			return errors.New("--restore-space-estimate-sha256 requires --restore-space-estimate")
		}
		return nil
	}
	estimate, required, err := loadRestoreSpaceEstimate(r.estimatePath, pin)
	if err != nil {
		return err
	}
	r.estimate, r.bytes = estimate, required
	return nil
}

func (r *filesystemSpaceRequest) loadCombined() error {
	if len(r.combinedInputs) < 2 {
		return errors.New("specify at least two combined restore-space inputs")
	}
	combined := &restoreSpaceEstimate{ReportPinVerified: true}
	seen := make(map[string]bool, len(r.combinedInputs))
	var totalBytes, totalInodes uint64
	for _, input := range r.combinedInputs {
		estimate, required, err := loadRestoreSpaceEstimate(input.path, input.pin)
		if err != nil {
			return err
		}
		if estimate.RequiredPerFilesystemInodes == nil {
			return errors.New("every combined restore-space input must account for inodes")
		}
		if seen[estimate.SourceManifestSHA256] {
			return errors.New("combined restore-space inputs repeat a source manifest")
		}
		seen[estimate.SourceManifestSHA256] = true
		if combined.DestinationBlockBytes == 0 {
			combined.DestinationBlockBytes = estimate.DestinationBlockBytes
		}
		if estimate.DestinationBlockBytes != combined.DestinationBlockBytes {
			return errors.New("combined restore-space inputs disagree on the destination block size")
		}
		var byteOverflow, inodeOverflow uint64
		inodes := *estimate.RequiredPerFilesystemInodes
		totalBytes, byteOverflow = bits.Add64(totalBytes, required, 0)
		totalInodes, inodeOverflow = bits.Add64(totalInodes, inodes, 0)
		if byteOverflow != 0 || inodeOverflow != 0 {
			return errors.New("combined restore-space requirements exceed the supported range")
		}
		combined.Inputs = append(combined.Inputs, restoreSpaceInputEvidence{
			ReportSHA256: estimate.ReportSHA256, SourceManifestSHA256: estimate.SourceManifestSHA256,
			RequiredPerFilesystemBytes: required, RequiredPerFilesystemInodes: inodes,
		})
	}
	combined.RequiredPerFilesystemInodes = &totalInodes
	r.estimate, r.bytes = combined, totalBytes
	return nil
}

func loadRestoreSpaceEstimate(path, pin string) (*restoreSpaceEstimate, uint64, error) {
	file, size, err := openRegular(path)
	if err != nil {
		return nil, 0, errors.New("could not open a regular restore-space estimate")
	}
	defer file.Close()
	if size <= 0 || size > restoreSpaceEstimateLimit {
		return nil, 0, errors.New("restore-space estimate size is outside the supported range")
	}
	data, err := io.ReadAll(io.LimitReader(file, restoreSpaceEstimateLimit+1))
	if err != nil || int64(len(data)) != size {
		return nil, 0, errors.New("could not read the recorded restore-space estimate size")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	if pin != "" && digest != pin {
		return nil, 0, errors.New("restore-space estimate SHA-256 differs from the independently recorded digest")
	}
	estimate, required, err := parseRestoreSpaceEstimate(data)
	if err != nil {
		return nil, 0, err
	}
	estimate.ReportSHA256 = digest
	estimate.ReportPinVerified = pin != ""
	return estimate, required, nil
}

func parseRestoreSpaceEstimate(data []byte) (*restoreSpaceEstimate, uint64, error) {
	fields, err := readRestoreSpaceFields(data)
	if err != nil {
		return nil, 0, err
	}
	invalid := errInvalidRestoreSpaceEstimate
	var format string
	var additional, required uint64
	var estimate restoreSpaceEstimate
	if !takeRestoreSpaceFields(fields, map[string]any{
		"format":                        &format,
		"source_manifest_sha256":        &estimate.SourceManifestSHA256,
		"destination_block_bytes":       &estimate.DestinationBlockBytes,
		"additional_bytes":              &additional,
		"required_per_filesystem_bytes": &required,
	}) || !validSHA256(estimate.SourceManifestSHA256) {
		return nil, 0, invalid
	}
	block := estimate.DestinationBlockBytes
	if block < 1024 || block > 65536 || block&(block-1) != 0 {
		return nil, 0, invalid
	}
	var allocated, requiredInodes uint64
	switch format {
	case "phantowd-share-restore-space-v1", "phantowd-share-restore-space-v2":
		var inodes, logical, sparse uint64
		if !takeRestoreSpaceFields(fields, map[string]any{
			"regular_file_inodes":                 &inodes,
			"logical_file_bytes":                  &logical,
			"allocated_bytes_if_sparse_preserved": &sparse,
			"allocated_bytes_if_dense":            &allocated,
		}) || (inodes == 0 && logical != 0) || (logical == 0 && allocated != 0) || logical > allocated ||
			sparse > allocated || sparse%block != 0 {
			return nil, 0, invalid
		}
		if format == "phantowd-share-restore-space-v2" {
			var directories, symlinks, extraInodes uint64
			if !takeRestoreSpaceFields(fields, map[string]any{
				"directory_inodes":               &directories,
				"symlink_inodes":                 &symlinks,
				"additional_inodes":              &extraInodes,
				"required_per_filesystem_inodes": &requiredInodes,
			}) || !matchesRestoreSpaceTotal(requiredInodes, inodes, directories, symlinks, extraInodes) {
				return nil, 0, invalid
			}
			estimate.RequiredPerFilesystemInodes = &requiredInodes
		}
	case "phantowd-lun-restore-space-v1":
		var luns, logical, extraInodes uint64
		if !takeRestoreSpaceFields(fields, map[string]any{
			"lun_count":                      &luns,
			"logical_lun_bytes":              &logical,
			"allocated_lun_bytes":            &allocated,
			"additional_inodes":              &extraInodes,
			"required_per_filesystem_inodes": &requiredInodes,
		}) || luns == 0 || luns > 64 || logical < luns || allocated < luns*block || logical > allocated ||
			allocated-logical > luns*(block-1) || !matchesRestoreSpaceTotal(requiredInodes, luns, extraInodes) {
			return nil, 0, invalid
		}
		estimate.RequiredPerFilesystemInodes = &requiredInodes
	default:
		return nil, 0, invalid
	}
	if len(fields) != 0 || allocated%block != 0 || !matchesRestoreSpaceTotal(required, allocated, additional) {
		return nil, 0, invalid
	}
	return &estimate, required, nil
}

func readRestoreSpaceFields(data []byte) (map[string]json.RawMessage, error) {
	invalid := errInvalidRestoreSpaceEstimate
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, invalid
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || fields[key] != nil {
			return nil, invalid
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil || bytes.Equal(value, []byte("null")) {
			return nil, invalid
		}
		fields[key] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, invalid
	}
	return fields, nil
}

func takeRestoreSpaceFields(fields map[string]json.RawMessage, destinations map[string]any) bool {
	for key, destination := range destinations {
		value, ok := fields[key]
		if !ok || json.Unmarshal(value, destination) != nil {
			return false
		}
		delete(fields, key)
	}
	return true
}

func matchesRestoreSpaceTotal(total uint64, amounts ...uint64) bool {
	for _, amount := range amounts {
		if amount > total {
			return false
		}
		total -= amount
	}
	return total == 0
}
