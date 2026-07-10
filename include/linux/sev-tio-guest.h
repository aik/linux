/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __LINUX_SEV_TIO_GUEST_H
#define __LINUX_SEV_TIO_GUEST_H

#include <linux/err.h>
#include <linux/errno.h>

struct device;
struct pci_dev;
struct snp_msg_desc;
struct tsm_dev;

#if IS_REACHABLE(CONFIG_AMD_SEV_TIO_GUEST)
/*
 * Register/unregister the SEV-TIO guest PCI TSM. @dev is the sev-guest device
 * and @mdesc is its SNP message descriptor used for PSP guest requests.
 */
struct tsm_dev *sev_tio_guest_register(struct device *dev, struct snp_msg_desc *mdesc);
void sev_tio_guest_unregister(struct tsm_dev *tsmdev);
/* Move a locked TDI to RUN and accept the device, to be called from evidence-accept */
int sev_tio_guest_accept(struct pci_dev *pdev);
#else
static inline struct tsm_dev *sev_tio_guest_register(struct device *dev,
						     struct snp_msg_desc *mdesc)
{
	return ERR_PTR(-ENODEV);
}

static inline void sev_tio_guest_unregister(struct tsm_dev *tsmdev)
{
}

static inline int sev_tio_guest_accept(struct pci_dev *pdev)
{
	return -ENODEV;
}
#endif

#endif /* __LINUX_SEV_TIO_GUEST_H */
