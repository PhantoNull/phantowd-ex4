// SPDX-License-Identifier: GPL-2.0-only
/* EX4 RAM review only. One read-only snapshot window, no GPIO owner,
 * mux change, interrupt, clock request to turn on, RPM or safety decision.
 * Layout: kirkwood.dtsi, pinctrl-kirkwood.c and gpio-mvebu.c, Linux 6.18.68.
 */
#include <linux/clk.h>
#include <linux/clk-provider.h>
#include <linux/delay.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/irqflags.h>
#include <linux/ktime.h>
#include <linux/of_address.h>

#define EX4_LINE BIT(7)

static void __iomem * __init ex4_bank(struct device_node *np, u32 start, u32 size)
{
	struct resource res;

	if (of_address_to_resource(np, 0, &res) || res.start != start ||
	    resource_size(&res) != size)
		return NULL;
	return of_iomap(np, 0);
}

static int __init ex4_observe(void)
{
	struct device_node *gpio, *pins, *gate;
	struct of_phandle_args clock;
	struct clk *clk = NULL;
	void __iomem *bank = NULL, *mux = NULL;
	const char *reason = "tree";
	unsigned int n = 0, rises = 0, falls = 0;
	u64 begin = 0, prev = 0, gap = 0, now;
	bool last = false;

	if (!of_machine_is_compatible("wd,my-cloud-ex4") ||
	    !of_machine_is_compatible("marvell,kirkwood-88f6282"))
		return 0;
	gpio = of_find_node_by_path("/ocp@f1000000/gpio@10140");
	pins = of_find_node_by_path("/ocp@f1000000/pin-controller@10000");
	if (!gpio || !pins || !of_device_is_compatible(gpio, "marvell,orion-gpio") ||
	    !of_device_is_compatible(pins, "marvell,88f6282-pinctrl") ||
	    of_property_match_string(gpio, "status", "disabled") != 0)
		goto out;
	reason = "clock-binding";
	if (of_parse_phandle_with_args(gpio, "clocks", "#clock-cells", 0, &clock))
		goto out;
	gate = of_find_node_by_path("/ocp@f1000000/clock-gating-control@2011c");
	if (!gate || clock.np != gate || clock.args_count != 1 || clock.args[0] != 7 ||
	    !of_device_is_compatible(gate, "marvell,kirkwood-gating-clock")) {
		of_node_put(gate);
		of_node_put(clock.np);
		goto out;
	}
	of_node_put(gate);
	of_node_put(clock.np);
	reason = "clock";
	clk = of_clk_get(gpio, 0);
	if (IS_ERR_OR_NULL(clk) || !__clk_is_enabled(clk))
		goto out;
	reason = "mapping";
	bank = ex4_bank(gpio, 0xf1010140, 0x40);
	mux = ex4_bank(pins, 0xf1010000, 0x20);
	if (!bank || !mux)
		goto out;
	/* Run before clk_disable_unused. Never drive a pin or change its mux.
	 * MPP39 occupies bits 31..28 of the fifth pin-control word.
	 */
	do {
		bool level;
		unsigned long flags;

		/* Single CPU. Keep the clock check and reads together. */
		local_irq_save(flags);
		if (!__clk_is_enabled(clk))
			reason = "clock";
		else if ((readl(mux + 0x10) >> 28) || !(readl(bank + 4) & EX4_LINE))
			reason = "not-gpio-input";
		else {
			level = !!((readl(bank + 0x10) ^ readl(bank + 0xc)) & EX4_LINE);
			reason = NULL;
		}
		local_irq_restore(flags);
		if (reason)
			goto out;
		now = ktime_get_ns();
		if (!n)
			begin = now;
		else {
			gap = max(gap, now - prev);
			rises += !last && level;
			falls += last && !level;
		}
		last = level;
		prev = now;
		n++;
		if (now - begin >= NSEC_PER_SEC)
			break;
		usleep_range(400, 600);
	} while (n < 3000);
	pr_info("PHANTOWD_EX4_RAM_TACH samples=%u rising=%u falling=%u window_ns=%llu max_gap_ns=%llu continuous=no calibrated=no\n",
		n, rises, falls, now - begin, gap);
	reason = NULL;
out:
	if (reason)
		pr_info("PHANTOWD_EX4_RAM_TACH unavailable=%s calibrated=no\n", reason);
	if (mux)
		iounmap(mux);
	if (bank)
		iounmap(bank);
	if (!IS_ERR_OR_NULL(clk))
		clk_put(clk);
	of_node_put(pins);
	of_node_put(gpio);
	return 0;
}
late_initcall(ex4_observe);
