// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

const restoreSpaceEstimateLimit = 4096

type restoreSpaceEstimate struct {
	ReportSHA256                string  `json:"report_sha256"`
	ReportPinVerified           bool    `json:"report_pin_verified,omitempty"`
	SourceManifestSHA256        string  `json:"source_manifest_sha256"`
	DestinationBlockBytes       uint64  `json:"destination_block_bytes"`
	RequiredPerFilesystemInodes *uint64 `json:"required_per_filesystem_inodes,omitempty"`
}

func (r *filesystemSpaceRequest) load(pin string) error {
	if r == nil || r.estimatePath == "" {
		if pin != "" {
			return errors.New("--restore-space-estimate-sha256 requires --restore-space-estimate")
		}
		return nil
	}
	file, size, err := openRegular(r.estimatePath)
	if err != nil {
		return errors.New("could not open a regular restore-space estimate")
	}
	defer file.Close()
	if size <= 0 || size > restoreSpaceEstimateLimit {
		return errors.New("restore-space estimate size is outside the supported range")
	}
	data, err := io.ReadAll(io.LimitReader(file, restoreSpaceEstimateLimit+1))
	if err != nil || int64(len(data)) != size {
		return errors.New("could not read the recorded restore-space estimate size")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	if pin != "" && digest != pin {
		return errors.New("restore-space estimate SHA-256 differs from the independently recorded digest")
	}
	estimate, required, err := parseRestoreSpaceEstimate(data)
	if err != nil {
		return err
	}
	estimate.ReportSHA256 = digest
	estimate.ReportPinVerified = pin != ""
	r.estimate, r.bytes = estimate, required
	return nil
}

func validRestoreSHA256(digest string) bool {
	if len(digest) != sha256.Size*2 || digest != strings.ToLower(digest) {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

func parseRestoreSpaceEstimate(data []byte) (*restoreSpaceEstimate, uint64, error) {
	invalid := errors.New("invalid share restore-space estimate")
	var format string
	var inodes, logical, sparse, dense, additional, required uint64
	var directories, symlinks, extraInodes, requiredInodes uint64
	var estimate restoreSpaceEstimate
	fields := map[string]any{
		"format":                              &format,
		"source_manifest_sha256":              &estimate.SourceManifestSHA256,
		"destination_block_bytes":             &estimate.DestinationBlockBytes,
		"regular_file_inodes":                 &inodes,
		"logical_file_bytes":                  &logical,
		"allocated_bytes_if_sparse_preserved": &sparse,
		"allocated_bytes_if_dense":            &dense,
		"additional_bytes":                    &additional,
		"required_per_filesystem_bytes":       &required,
	}

	inodeFields := map[string]any{
		"directory_inodes":               &directories,
		"symlink_inodes":                 &symlinks,
		"additional_inodes":              &extraInodes,
		"required_per_filesystem_inodes": &requiredInodes,
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, 0, invalid
	}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		field, expected := fields[key]
		if !expected {
			field, expected = inodeFields[key]
		}
		if err != nil || !ok || !expected {
			return nil, 0, invalid
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil || bytes.Equal(value, []byte("null")) || json.Unmarshal(value, field) != nil {
			return nil, 0, invalid
		}
		delete(fields, key)
		delete(inodeFields, key)
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || len(fields) != 0 {
		return nil, 0, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, 0, invalid
	}
	block := estimate.DestinationBlockBytes
	if !validRestoreSHA256(estimate.SourceManifestSHA256) {
		return nil, 0, invalid
	}
	if block < 1024 || block > 65536 || block&(block-1) != 0 ||
		(inodes == 0 && logical != 0) || (logical == 0 && dense != 0) || logical > dense || sparse > dense || dense%block != 0 || sparse%block != 0 ||
		dense > math.MaxUint64-additional || required != dense+additional {
		return nil, 0, invalid
	}
	switch format {
	case "phantowd-share-restore-space-v1":
		if len(inodeFields) != 4 {
			return nil, 0, invalid
		}
	case "phantowd-share-restore-space-v2":
		if len(inodeFields) != 0 {
			return nil, 0, invalid
		}
		remaining := requiredInodes
		for _, count := range []uint64{inodes, directories, symlinks, extraInodes} {
			if count > remaining {
				return nil, 0, invalid
			}
			remaining -= count
		}
		if remaining != 0 {
			return nil, 0, invalid
		}
		estimate.RequiredPerFilesystemInodes = &requiredInodes
	default:
		return nil, 0, invalid
	}
	return &estimate, required, nil
}
