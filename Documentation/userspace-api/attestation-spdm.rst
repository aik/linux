.. SPDX-License-Identifier: GPL-2.0-only

SPDM host and guest attestation
===============================

The experimental ``ctlv-attestation-spdm`` family separates individual object
inspection, complete evidence delivery and device-use authorization. The
operation layouts are shared by SPDM 1.2 and 1.3. Information and key
selection depend on device and firmware capabilities, not on the version
number alone. The schema is
``Documentation/ctlv/specs/ctlv-attestation-spdm.yaml``.

Individual objects and complete bundles
---------------------------------------

``spdm-get`` without a request reads SPDM metadata. Its optional
``certificate`` request takes ``device-generation``, ``slot`` and an output
``data`` blob. It reads one captured root-first DER certificate chain without
an SPDM certificate wrapper. This remains available for candidate inspection.
Before host authentication it requires completed firmware discovery. A known
empty discovered slot returns ``ENOENT``; an unavailable chain returns
``ENODATA``. Reading does not advance firmware, change a generation or issue
an acceptance receipt.

The optional ``object`` request takes ``device-generation``, ``id`` and
``data``. It is mutually exclusive with ``certificate``. On host and guest
attestation endpoints it copies the current cached object without running
firmware. A future discovery backend can expose its partial, unauthenticated
discovery transcript this way. After guest
``evidence-get``, measurements, report, bindings and nonce are also readable.
An object-service endpoint instead refreshes measurements and reports when
those objects are requested.

The reply's ``object-result`` reports ID, format and actual length. A stale
device generation returns ``ESTALE``; a short buffer returns ``EMSGSIZE`` with
``required-length``. There is no snapshot identifier: each call reads the
current objects, and separate calls need not observe the same collection.

``spdm-get`` individual object IDs are:

* 0 through 7: certificate chains by slot.
* 8: available VCA or message transcript.
* 9: measurement exchange.
* 10: TDISP interface report.
* 11: firmware-reported device state, sequence values and evidence digests.
* 12: caller nonce, for a nonce-bearing bundle.

``device-get`` advertises supported addresses, provider role and bundle version.
``spdm-get`` reports currently available addresses. Fixed supported slots and
discovered population are distinct bitmaps.
Unknown slot population remains absent. Discovery capture is not
authenticated merely because it is readable.

The reusable schema record is named ``spdm-state``. Operations return it in
their ``spdm`` field, for example ``spdm.device-generation`` and
``spdm.selected-slot``.

The ``spdm`` reply record reports its ``device-generation``,
authentication/acceptance ``state``, ``selected-slot`` after authentication
and ``available-objects`` bitmap. Discovery support is the fixed
``device-get`` capability ``pre-auth-discovery``; the ``discovered`` state
means discovery completed and authentication has not yet run. After
authentication, the state and selected slot identify the authenticated
session. Transcript formats are reported with individual object results and
bundle sections, and capture completeness is recorded in the bundle flags.
These properties are not duplicated in SPDM state attributes.

``available-objects`` uses the individual object IDs above: bit N is set when
object N is currently readable. For example, 257 (``0x101``) has bits 0 and 8
set, indicating the slot-0 certificate chain and transcript. This bitmap does
not enumerate the output objects accepted by ``evidence-get``.

``evidence-get`` output object IDs are:

* 0: one complete evidence bundle for the selected identity, containing all
  objects required by the provider's host or guest role.

No other ``evidence-get`` output object IDs are defined by the SPDM family.
The common attestation API supports multiple evidence outputs, so its
inherited ``objects`` list must explicitly name ID 0 and provide its output
``data`` blob. ``device-get`` advertises this bundle in
``caps.evidence.objects`` with class ``bundle`` and vendor format
``spdm-bundle``. The class identifies an evidence container; the format
identifies the SPDM encoding defined in ``linux/attestation_spdm.h``. ID 0
here does not select certificate slot 0, and ID 8 cannot request just the
transcript. Use ``spdm-get`` for those individual object reads. Host identity
selection is made by ``spdm-authenticate``; guest measurement identity
selection uses the evidence collection parameters.

The required ``parameters`` record contains ``device-generation``. Every
``evidence-get`` refreshes the complete evidence required by the provider's
role. There is no collection identifier or request replay guarantee.

A host bundle contains the selected chain, available authentication transcript
and connection/identity metadata. A guest bundle
additionally contains fresh measurements, the locked interface report,
firmware-reported state and digests, and the caller nonce. The verifier must
require and check a signed measurement exchange bound to that nonce before
acceptance. Its ``parameters.slot`` selects the measurement identity, optional
``public-key-digest`` identifies its public key, and the common ``challenge``
is the verifier's 32-byte nonce. The host must omit slot, public-key digest
and challenge. These fields select guest measurements, not the host
KEY_EXCHANGE identity.

The endpoint retains the latest complete bundle, at most 64 MiB, with each
payload at most 16 MiB. Individual reads can inspect its objects without
changing its receipt. Another ``evidence-get`` replaces the bundle and
invalidates its receipt, even when collection fails after firmware starts.
A lock-contention refusal (``EAGAIN``) preserves the existing bundle and receipt.
A short-buffer retry is another ``evidence-get`` and may run firmware again.
Use an adequately sized output buffer to avoid an extra collection.

The SPDM-specific ``details`` reply record contains ``device-generation`` and,
when acceptance is available, ``receipt``. These fields extend the common
``evidence-get`` reply; other attestation families need not provide them.

Only full bundle delivery can return an acceptance receipt.
``evidence-accept`` validates the current generation and receipt before
calling the backend to enable device use. A receipt records delivery of one
set of evidence; it is not a cryptographic trust verdict. A new collection
requires verification of its returned bundle and use of its new receipt. A
bundle retrieved after acceptance does not grant another acceptance.
Acceptance, restart and device cleanup discard the retained bundle.
Provider removal unregisters attestation and waits for ongoing commands
before freeing device resources. Expiring a receipt alone does not stop
already-authorized access; device cleanup removes that access.

Extensible opaque transport
---------------------------

The output is opaque to CTLV and ``ctlvctl``, which save exactly the returned
length. Verifiers parse the common format in
``include/uapi/linux/attestation_spdm.h``. The 48-byte little-endian header has
magic ``SPDM``, version 1, header length, total length, device generation,
a reserved 64-bit word, role, capture flags, selected slot and section count.
Writers zero the reserved word and readers ignore it. Host role is 0; guest
role is 1. The device generation differs from the CTLV transport generation.

Each section has a 24-byte header containing object type, family format,
flags, zero reserved field and 64-bit payload length. Its unchanged canonical
payload follows, padded with zero bytes to an eight-byte boundary. Types occur
once. Length excludes the section header and padding. For host role the
selected chain and transcript sections are required. Guest role also requires
measurements, interface report, firmware state/digests and nonce. Extra
authenticated chains, where available, are optional sections.

A verifier checks all bounds, versions, required sections and supported flags.
It may skip unknown optional sections using their lengths, but must reject an
unknown required section, required format or unsupported header flags. Future
optional sections or longer headers can extend a bundle without changing the
CTLV request/output layout. An incompatible meaning needs another bundle
version. The container is common across backends; it is not a platform-specific
opaque structure with a digest over an unspecified concatenation.

The container itself is not signed. A verifier applies the canonical objects'
signature/digest rules, checks their relationships and uses its original
nonce. Copying a nonce into a section does not prove a signed nonce binding. A
complete bundle is not necessarily a complete transcript. A partial VCA
capture can lack KEY_EXCHANGE/FINISH proof. ``transcript`` format preserves
each message's length and direction as specified by the schema; its name alone
does not assert complete capture. The completeness flag is set only when the
backend supplies every required session-signature input. A policy needing
stronger proof must reject insufficient capture.

This design follows Jason's request for a common transcript/object ABI that
can grow from partial to full capture without an API replacement:
`November 12 <https://lore.kernel.org/all/20261112145254.GL738765@nvidia.com/>`_,
`November 13 <https://lore.kernel.org/all/20261113191220.GC3706007@nvidia.com/>`_
and `November 16 <https://lore.kernel.org/all/20261116143319.GA2245175@nvidia.com/>`_.
The specific container is an implementation choice, not a format prescribed
in those messages. Retaining one result for variable-length transfer addresses
`the November 3 sizing discussion
<https://lore.kernel.org/all/20261103131211.GH274202@nvidia.com/>`_.
