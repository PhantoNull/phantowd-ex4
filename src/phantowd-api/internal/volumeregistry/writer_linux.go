// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package volumeregistry

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strconv"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"
	"golang.org/x/sys/unix"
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

func ReviewPublication(ctx context.Context, directory *os.File) (revisionstore.PublicationReview, error) {
	return revisionstore.ReviewPublication(ctx, directory, registryCodec())
}

// ConfirmPublished verifies independently approved canonical bytes already
// present as the registry and completes its durable publication. A pending
// file is evidence and cannot be promoted or removed by this operation.
func ConfirmPublished(ctx context.Context, directory *os.File, approved []byte) error {
	document, err := decodeApprovedRegistry(approved)
	if err != nil {
		return err
	}
	return revisionstore.ReconcilePublishedIntent(ctx, directory, registryCodec(), document)
}

// ResumeStage moves a complete, independently approved stage into the current
// role and leaves its existing intent in place for offline confirmation.
func ResumeStage(ctx context.Context, directory *os.File, base, next []byte, baseProof, nextProof unix.Stat_t) error {
	current, err := decodeApprovedRegistry(base)
	if err != nil {
		return err
	}
	successor, err := decodeApprovedRegistry(next)
	if err != nil {
		return err
	}
	return revisionstore.ResumeUnpublishedIntent(ctx, directory, registryCodec(), current, successor, baseProof, nextProof)
}

// RetainStage uses the verified current revision to keep interrupted evidence
// in the original protected state root without adopting the staged claims.
func RetainStage(ctx context.Context, directory, parent *os.File, approved []byte) error {
	document, err := decodeApprovedRegistry(approved)
	if err != nil {
		return err
	}
	revision := strconv.FormatUint(document.Revision, 10)
	return revisionstore.RetainUnpublishedStage(ctx, directory, parent, registryCodec(), document,
		".volume-registry-retained-"+revision, ".volume-registry-retained-intent-"+revision)
}

func decodeApprovedRegistry(approved []byte) (Document, error) {
	document, err := Decode(bytes.NewReader(approved))
	if err != nil {
		return Document{}, ErrObservation
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonical, approved) {
		return Document{}, ErrObservation
	}
	return document, nil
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
