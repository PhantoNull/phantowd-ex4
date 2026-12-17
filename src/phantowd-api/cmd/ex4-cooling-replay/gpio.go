// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/thermalpolicy"
)

// recordedGPIO decodes reviewed Linux gpio_v2_line_event records from a
// single-line, rising-only request on little-endian ARM. No GPIO is opened.
// Sequence numbers can disprove continuity. They cannot establish that the
// input was connected or that the kernel saw every physical edge.
func (t tachometer) recordedGPIO(p profile, capture *thermalpolicy.TachometerCapture) error {
	if t.StartSequence == nil || t.EndSequence == nil || t.Events == nil || t.Pulses != nil || t.LastEarliest != nil || t.LastLatest != nil {
		return errors.New("expected only GPIO event bytes and both sequence boundaries")
	}
	data, err := base64.StdEncoding.Strict().DecodeString(*t.Events)
	if err != nil || base64.StdEncoding.EncodeToString(data) != *t.Events {
		return errors.New("invalid GPIO recording encoding")
	}
	const eventSize = 48 // include/uapi/linux/gpio.h, including six reserved words
	const rising = 1
	start, end := *t.StartSequence, *t.EndSequence
	if end < start || len(data)%eventSize != 0 || uint64(len(data)/eventSize) != uint64(end-start) {
		capture.Continuous = false
		return nil
	}
	edges := make([]thermalpolicy.AcquisitionWindow, len(data)/eventSize)
	uncertainty := uint64(*p.GPIOErrorNS)
	for i := range edges {
		rec := data[i*eventSize:][:eventSize]
		stamp := binary.LittleEndian.Uint64(rec)
		word := binary.LittleEndian.Uint32
		seq := start + uint32(i) + 1
		if word(rec[8:]) != rising || word(rec[12:]) != *p.GPIOLine || word(rec[16:]) != seq ||
			word(rec[20:]) != seq || stamp < uncertainty || stamp > math.MaxInt64-uncertainty ||
			[24]byte(rec[24:]) != [24]byte{} {
			capture.Continuous = false
			return nil
		}
		edges[i] = thermalpolicy.AcquisitionWindow{Earliest: time.Duration(stamp - uncertainty), Latest: time.Duration(stamp + uncertainty)}
	}
	capture.SequenceBefore = start
	capture.Pulses = end - start
	capture.Edges = edges
	return nil
}
