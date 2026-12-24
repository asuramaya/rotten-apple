// SPDX-License-Identifier: GPL-2.0
/*
 * Lets a Xen PV dom0 wake from suspend-to-idle.
 *
 * Interrupts that Xen routes to dom0 belong to the "xen-pirq" chip, which as
 * of Linux 7.0 does not say that it can wake the system. Linux then sleeps
 * with every wakeup interrupt off, the lid and the power button included, and
 * never comes back. Nothing has to be done in hardware, so saying it is enough.
 *
 * The flags are those of Simon Gaiser's patch "xen/events: Add wakeup support
 * to xen-pirq" (2023), not merged as of 7.0. Once it is, this does nothing.
 */
#include <linux/irq.h>
#include <linux/irqnr.h>
#include <linux/module.h>
#include <linux/string.h>
#include <xen/xen.h>

#define WAKE_FLAGS (IRQCHIP_SKIP_SET_WAKE | IRQCHIP_ENABLE_WAKEUP_ON_SUSPEND | \
		    IRQCHIP_MASK_ON_SUSPEND)

static struct irq_chip *chip;
static unsigned long added;

static int __init ra_xen_wake_init(void)
{
	unsigned int irq, end = irq_get_nr_irqs();

	if (!xen_pv_domain() || !xen_initial_domain())
		return -ENODEV;
	for (irq = 0; irq < end && !chip; irq++) {
		struct irq_data *d = irq_get_irq_data(irq);

		if (d && d->chip && d->chip->name &&
		    !strcmp(d->chip->name, "xen-pirq"))
			chip = d->chip;
	}
	if (!chip)
		return -ENOENT;
	added = WAKE_FLAGS & ~chip->flags;
	chip->flags |= added;
	pr_info("ra_xen_wake: interrupts from Xen can wake this system%s\n",
		added ? "" : " (they could already)");
	return 0;
}

static void __exit ra_xen_wake_exit(void)
{
	chip->flags &= ~added;
}

module_init(ra_xen_wake_init);
module_exit(ra_xen_wake_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Let interrupts from Xen wake dom0 from suspend-to-idle");
