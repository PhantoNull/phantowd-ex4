// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package naspolicyrpc

import (
	"context"
	"encoding/binary"
	"errors"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"
)

// Allow the fixed passdb and session workers, synchronous journal commits,
// and final original-daemon handoff to settle under concurrent storage I/O.
const sambaDisableBudget = 24 * time.Second
const sambaDisableWireBudget = sambaDisableBudget + 2*time.Second
const SambaDisableResponseTimeout = sambaDisableWireBudget + time.Second

type SambaDisableRequest struct {
	RegistryRevision uint64
	JournalRevision  uint64
	AccountID        string
}

func (r SambaDisableRequest) Valid() bool {
	return r.RegistryRevision > 0 && r.JournalRevision > 0 && r.JournalRevision <= ^uint64(0)-2 &&
		shareconfig.ValidUserID(r.AccountID)
}

const (
	sambaDisabled byte = iota + 1
	sambaDisableBusy
	sambaDisableConflict
	sambaDisableReview
)

func readSambaDisableFrame(frame []byte) (SambaDisableRequest, bool) {
	// The ordinary frame revision is the registry revision. The payload
	// contains one journal revision followed by the exact management ID.
	if len(frame) < 19 || len(frame) > 82 || frame[0] != 1 || frame[1] != sambaDisable {
		return SambaDisableRequest{}, false
	}
	request := SambaDisableRequest{
		RegistryRevision: binary.BigEndian.Uint64(frame[2:10]),
		JournalRevision:  binary.BigEndian.Uint64(frame[10:18]),
		AccountID:        string(frame[18:]),
	}
	return request, request.Valid()
}

func sambaDisableReply(ctx context.Context, disable func(context.Context, SambaDisableRequest) error, request SambaDisableRequest) []byte {
	if disable == nil || ctx.Err() != nil {
		return message(0, 0, []byte{sambaDisableBusy})
	}
	err := disable(ctx, request)
	switch {
	case err == nil:
		return message(0, request.JournalRevision+2, []byte{sambaDisabled})
	case errors.Is(err, naspolicystore.ErrBusy):
		return message(0, 0, []byte{sambaDisableBusy})
	case errors.Is(err, naspolicystore.ErrConflict):
		return message(0, 0, []byte{sambaDisableConflict})
	default:
		// A durable Samba intent may require review. The channel stays
		// available for a read-only journal observation after this reply.
		return message(0, 0, []byte{sambaDisableReview})
	}
}

func (c *Client) DisableSambaAccount(ctx context.Context, request SambaDisableRequest) error {
	if !request.Valid() {
		return naspolicystore.ErrInvalid
	}
	payload := append(binary.BigEndian.AppendUint64(nil, request.JournalRevision), request.AccountID...)
	var outcome byte
	err := c.call(ctx, sambaDisable, request.RegistryRevision, payload, func(revision uint64, data []byte) bool {
		if len(data) != 1 {
			return false
		}
		outcome = data[0]
		switch outcome {
		case sambaDisabled:
			return revision == request.JournalRevision+2
		case sambaDisableBusy, sambaDisableConflict, sambaDisableReview:
			return revision == 0
		default:
			return false
		}
	})
	if err != nil {
		return err
	}
	switch outcome {
	case sambaDisabled:
		return nil
	case sambaDisableBusy:
		return naspolicystore.ErrBusy
	case sambaDisableConflict:
		return naspolicystore.ErrConflict
	default:
		return naspolicystore.ErrReview
	}
}
