// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package volumeregistry

import (
	"bytes"
	"context"
	"encoding/json"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"
)

// OpenWriter borrows a separately provisioned trusted directory descriptor.
// The store retains its own descriptor and exclusive lock, which excludes the
// protected Reader. Opening neither initializes claims nor adopts a volume.
// Successful commits persist desired identity claims, not storage authority.
func OpenWriter(directory *os.File) (*revisionstore.Store[Document], error) {
	return revisionstore.OpenDirectoryWithCodec(directory, registryCodec())
}

func registryCodec() revisionstore.Codec[Document] {
	return revisionstore.Codec[Document]{
		CurrentName: currentName, PendingName: pendingName, MaxBytes: MaxInputBytes,
		Decode: Decode, Validate: Document.Validate,
		Revision:           func(d Document) uint64 { return d.Revision },
		ValidateTransition: retainRegisteredIdentities,
		RefusePending:      true,
		IntentName:         intentName,
	}
}

// ConfirmPublished verifies independently approved canonical bytes already
// present as the registry and completes its durable publication. A pending
// file is evidence and cannot be promoted or removed by this operation.
func ConfirmPublished(ctx context.Context, directory *os.File, approved []byte) error {
	document, err := Decode(bytes.NewReader(approved))
	if err != nil {
		return ErrObservation
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonical, approved) {
		return ErrObservation
	}
	return revisionstore.ReconcilePublishedIntent(ctx, directory, registryCodec(), document)
}

// Both documents have already passed the shared strict validator. Evaluate
// under the transaction lock, before any pending-file inspection or cleanup.
// An unavailable disk does not retire its ID or permit a different backing.
func retainRegisteredIdentities(current, next Document) error {
	expected := make(map[shareconfig.VolumeID]shareconfig.FilesystemUUID, len(next.Volumes))
	for _, claim := range next.Volumes {
		expected[claim.ID] = claim.FilesystemUUID
	}
	for _, claim := range current.Volumes {
		if uuid, exists := expected[claim.ID]; !exists || uuid != claim.FilesystemUUID {
			return ErrObservation
		}
	}
	return nil
}
