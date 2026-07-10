# SPDX-License-Identifier: GPL-2.0
attestation-y := \
	core/core.o \
	core/ctlv.o \
	core/mr.o \
	generated/ctlv_attestation_gen.o \
	tsm-mr.o \
	tsm-report.o
obj-$(CONFIG_ATTESTATION) += attestation.o

obj-$(CONFIG_ATTESTATION_AMD_SEV_GUEST) += amd/
obj-$(CONFIG_ATTESTATION_ARM_CCA_GUEST) += arm/
obj-$(CONFIG_ATTESTATION_INTEL_TDX_GUEST) += intel/
obj-$(CONFIG_ATTESTATION_SPDM) += spdm/
obj-$(CONFIG_AMD_SEV_TIO_HOST) += amd/host/
obj-$(CONFIG_AMD_SEV_TIO_GUEST) += amd/guest/
