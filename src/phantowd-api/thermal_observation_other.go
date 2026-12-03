// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build !linux

package main

func observeKernelSoCTemperature() socTemperatureObservation {
	return socTemperatureObservation{status: socTempNotApplicable}
}
