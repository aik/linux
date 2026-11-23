.. SPDX-License-Identifier: GPL-2.0
.. include:: <isonum.txt>

========================================================
PCI Trusted Execution Environment Security Manager (TSM)
========================================================

Overview
========

A "TSM", as detailed by PCIe r7.0 section 11 "TEE Device Interface
Security Protocol (TDISP)", is an entity within the platform's Trusted
Computing Base (TCB) that enforces security policies on the host. It
serves to mitigate a threat model where devices may be under the control
of an adversary. The adversarial threats are:

- Identity: Device may be mimicking a legitimate device identity / firmware
- Physical: link may be under observation, or control (reorder / drop data)
- Virtual: Device MMIO presented to a guest may not actually map the
  device, device DMA may be redirected.

Linux exposes a TSM class device and PCI sysfs attributes for the
operations supported by its TSM driver. A host uses ``tsm/connect`` and
``tsm/disconnect`` to request or release the TSM's connection to a device.
A confidential guest uses ``tsm/lock`` and ``tsm/unlock`` to lock or unlock
an assigned device's security-sensitive configuration.

Successful connect or lock does not necessarily mean that userspace has
verified the device or that it is ready for use. Userspace retrieves
evidence through the attestation subsystem and verifies it before
requesting device use through ``evidence-accept``.

Device Interface LOCK
=====================
The lock operation facilitated by tsm/lock (see
Documentation/ABI/testing/sysfs-bus-pci) places the device in a mode
where any security sensitive changes to the device configuration results
in the device transitioning to the ERROR state. Userspace retrieves
evidence about the locked configuration through the attestation subsystem
and verifies it before requesting device use.
The relying party is responsible for verifying not only the evidence but
that the device is trusted to maintain those attested values while
locked. Accepting the locked configuration also asserts that device is
trusted to cease TCB interactions (send T=1 DMA / accept T=1 MMIO TLPs)
when it is subsequently unlocked. The TSM is responsible for enforcing
that the device is not unlocked within the interval between evidence
collection and acceptance, by correlating the evidence from LOCK to the
subsequent RUN request.

While the PCIe specification allows for the device to operate outside
the TCB when locked, depending on the TSM architecture implementation,
T=0 DMA from the device may be blocked until the device is next
unlocked.

Subsystem Interfaces
====================

.. kernel-doc:: include/linux/pci-ide.h
   :internal:

.. kernel-doc:: drivers/pci/ide.c
   :export:

.. kernel-doc:: include/linux/pci-tsm.h
   :internal:

.. kernel-doc:: drivers/pci/tsm.c
   :export:
