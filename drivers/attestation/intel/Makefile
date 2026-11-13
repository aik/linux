# SPDX-License-Identifier: GPL-2.0
attestation_intel_tdx_guest-y := tdx-guest.o attestation.o ctlv_attestation_tdx_gen.o

# The generated family header includes its parent's.
ccflags-y += -I $(srctree)/drivers/attestation/generated

obj-$(CONFIG_ATTESTATION_INTEL_TDX_GUEST) += attestation_intel_tdx_guest.o
