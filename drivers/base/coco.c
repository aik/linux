// SPDX-License-Identifier: GPL-2.0
/* Copyright (C) 2026 Intel Corporation */
#include <linux/device.h>
#include <linux/export.h>
#include <linux/lockdep.h>
#include "base.h"

/*
 * The device_cc_*() helpers record whether a device has been accepted for
 * private memory access. Recording acceptance does not enable DMA. Bus code
 * can check this state before enabling DMA during driver attachment.
 */

/**
 * device_cc_accept() - Record acceptance for private memory access
 * @dev: device to accept
 *
 * Call after the required verification and device setup have succeeded.
 * This helper only records acceptance; it does not enable DMA.
 *
 * Context: The caller must hold dev->mutex. No driver may be attached.
 * Return: 0 on success, or -EBUSY if a driver is attached.
 */
int device_cc_accept(struct device *dev)
{
	lockdep_assert_held(&dev->mutex);

	if (dev->driver)
		return -EBUSY;

	dev->p->cc_accepted = 1;

	return 0;
}
EXPORT_SYMBOL_GPL(device_cc_accept);

/**
 * device_cc_reject() - Clear acceptance for private memory access
 * @dev: device whose acceptance state is cleared
 *
 * This helper only clears the recorded state; it does not disable DMA.
 *
 * Context: The caller must hold dev->mutex. No driver may be attached.
 * Return: 0 on success, or -EBUSY if a driver is attached.
 */
int device_cc_reject(struct device *dev)
{
	lockdep_assert_held(&dev->mutex);

	if (dev->driver)
		return -EBUSY;

	dev->p->cc_accepted = 0;

	return 0;
}

/**
 * device_cc_accepted() - Read the recorded acceptance state
 * @dev: device to check
 *
 * Context: The caller must hold dev->mutex to serialize with state changes.
 * Return: true if the device is accepted for private memory access.
 */
bool device_cc_accepted(struct device *dev)
{
	return dev->p->cc_accepted;
}
