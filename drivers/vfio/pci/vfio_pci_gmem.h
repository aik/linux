/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef VFIO_PCI_GMEM_H
#define VFIO_PCI_GMEM_H

#include <linux/guest_memfd.h>

struct iommufd_vdevice;
struct vfio_pci_core_device;

struct vfio_pci_gmem {
	struct guest_memfd_device *gmem;
	struct vfio_pci_core_device *vdev;
	struct iommufd_vdevice *ivdev;
	struct address_space *mapping;
	bool has_private_ranges;
};

#endif /* VFIO_PCI_GMEM_H */
