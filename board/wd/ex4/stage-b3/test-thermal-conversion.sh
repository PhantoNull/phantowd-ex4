#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

driver=${1:?path to the patched Kirkwood thermal driver required}
scratch=$(mktemp -d "${TMPDIR:-/tmp}/kirkwood-thermal.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
trap 'exit 1' INT TERM

{
    cat <<'C'
#include <errno.h>
#include <stdint.h>
#include <stdio.h>

struct kirkwood_thermal_priv {
    uint32_t *sensor;
};
struct thermal_zone_device {
    struct kirkwood_thermal_priv *priv;
};
static struct kirkwood_thermal_priv *thermal_zone_device_priv(struct thermal_zone_device *zone)
{
    return zone->priv;
}
static uint32_t readl_relaxed(uint32_t *sensor)
{
    return *sensor;
}
C
    # Compile the actual patched conversion and register definitions with a
    # synthetic register. The probe and hardware operations stay outside it.
    awk '
        /^#define KIRKWOOD_THERMAL_/ { print }
        /^static int kirkwood_get_temp\(/ { copying = 1 }
        copying { print }
        copying && /^}$/ { exit }
    ' "$driver"
    cat <<'C'
int main(void)
{
    uint32_t sensor;
    struct kirkwood_thermal_priv priv = { &sensor };
    struct thermal_zone_device zone = { &priv };

    for (uint32_t raw = 0; raw < 512; raw++) {
        int expected = (int)(((322 - (int64_t)raw) * 10000000) / 13625);
        int temperature = 123;
        sensor = raw << 10;
        if (kirkwood_get_temp(&zone, &temperature) != -EIO || temperature != 123) {
            fprintf(stderr, "invalid sample accepted for raw=%u\n", raw);
            return 1;
        }
        sensor |= 1U << 9;
        if (kirkwood_get_temp(&zone, &temperature) != 0 || temperature != expected) {
            fprintf(stderr, "raw=%u expected=%d actual=%d\n", raw, expected, temperature);
            return 1;
        }
    }

    puts("PHANTOWD_KIRKWOOD_TEMPERATURE valid=512 invalid=512 signed=true");
    return 0;
}
C
} > "$scratch/test.c"

"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror "$scratch/test.c" -o "$scratch/test"
if [ -n "${PHANTOWD_TEST_RUNNER:-}" ]; then
    "$PHANTOWD_TEST_RUNNER" "$scratch/test"
else
    "$scratch/test"
fi
