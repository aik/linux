.. SPDX-License-Identifier: GPL-2.0
.. include:: <isonum.txt>

==============
The attestation subsystem gives each provider device a node of the
``attestation`` class, ``/dev/attestation/attestationN``, which answers as a
descendant of the ``ctlv-attestation`` family, one family per provider.  A
program tells providers apart by the last entry of ``family-get`` on the open
device, and generic tools use the ``ctlv-attestation`` operations on any of
them.  The subsystem owns common evidence retrieval and measurement-register
topology.  Providers retain ownership of hardware access and immutable
capability descriptions.

Registering a provider
======================

A provider embeds ``struct attestation_dev`` first in its own structure and
allocates both with ``attestation_alloc()``, passing its
``struct attestation_provider`` and its family descriptor, which inherits
``ctlv-attestation``:

.. code-block:: c

    struct foo {
            struct attestation_dev att;
            struct foo_hw *hw;
    };

    foo = attestation_alloc(parent, &foo_provider,
                            &ctlv_attestation_foo_family, struct foo, att);
    if (IS_ERR(foo))
            return PTR_ERR(foo);
    foo->hw = hw;
    ret = attestation_register(&foo->att);
    if (ret) {
            attestation_put(&foo->att);
            return ret;
    }

A provider callback gets the ``struct attestation_dev`` and reaches the
provider's structure with ``container_of()``.  A CTLV callback of the
provider's own family gets the CTLV instance, which
``attestation_from_ctlv()`` turns into the device.  No provider callback runs
before ``attestation_register()``, so the provider finishes its own setup in
between.  The descriptor, evidence capabilities, fixed MR properties, strings
and arrays remain immutable until the last ``attestation_put()``.

The subsystem embeds the CTLV instance, and its hooks run every operation,
those of the device's family included, under one instance mutex.  That
serializes an operation and its provider callback.

Every MR can be read, so a provider with MRs implements ``mr_read``.
Fixed MRs are listed in the provider descriptor.  Their property storage
remains valid until the last ``attestation_put()``.

The evidence capabilities list the objects ``evidence-get`` produces, each
object's ID being its index.  An object gives its class and the formats it
may have, ``ctlv-attestation``'s ``evidence-format`` or its family's
``evidence-vendor-format``, and a signed object its challenge lengths.
``attestation_alloc()`` refuses a format the family does not give.

The SPDM provider advertises only its complete container through
``evidence-get``, using the ``bundle`` class. This class does not imply a
signature over the container itself; its format defines nonce requirements,
required objects and verification rules. Bundle capabilities may advertise
challenge lengths when collection needs a nonce. Individual certificates and
protocol objects are read through ``spdm-get`` instead.

The optional family-specific ``parameters`` request extension is exposed to
providers through ``request->parameters``. A provider sets
``result->has_details`` to emit the ``details`` reply extension. The common
handler calls the family's extension fill callback after copying the output
blobs. SPDM defines its device generation and acceptance receipt in that
extension; the common attestation schema does not define those fields.

``evidence_get`` writes each object with ``attestation_evidence_write()``,
which fails the operation with ``-EMSGSIZE`` where the caller's blob is too
short, and tells the caller how long it has to be.  It fills in each object's
result: the format written and its length.  A format the object does not list
fails the call with ``-EPROTO``.

Other writers
=============

This interface is not the only way to extend a measurement register, and it
does not arbitrate between the ways there are.  Every program holding a
read-write descriptor of the device can extend a register through
``mr-extend``, and a register with a separate device interface can be extended
through that too, as a TPM's PCRs are by programs using ``/dev/tpm0`` or
``/dev/tpmrm0`` and by IMA.  Nothing reserves a register for one writer.  A
register two writers extend holds the extensions of both, in the order they
arrived, and ``mr-read`` and the evidence report it as it is. A program that
replays a register from its own records has to be its only writer, by
agreement with whatever else runs on the system.

Teardown
========

``attestation_unregister()`` first removes the node, so nothing opens the
device again. It then removes the device from the kernel registry, refusing
operations on files still open. It calls ctlv_unpublish(), which takes
ctlv->registration_lock for write and waits for ongoing commands. No provider
callback runs after it returns, so the provider can free device data before
``attestation_put()``.  Open files keep the structure until they close.

SPDM platform drivers
=====================

The SPDM provider interface in ``include/linux/attestation-spdm.h`` separates
common userspace operations from platform authentication and device resources::

    drivers/attestation/spdm/           common CTLV operations and evidence

Each provider implements ``struct attestation_spdm_ops``, allocates an endpoint
with ``attestation_spdm_alloc()``, and publishes it with
``attestation_register(&spdm->att)``. It imports the ``ATTESTATION`` namespace
and depends on ``ATTESTATION_SPDM``.

SPDM objects and metadata remain in attestation. Providers interpret captured
bytes and supply them through attestation object helpers. Generic SPDM depends
only on generic attestation and CTLV. TDX Connect
and SEV-TIO providers can implement the same operations with their own device
and firmware interfaces, without CCA types or changes to common CTLV layouts.

The common layer owns the CTLV connection state, generation checks, evidence
object addressing and acceptance receipts. It does not know firmware handles,
mailbox layouts or how a platform enables device use. It does not perform SPDM
cryptographic authentication; the platform driver must accurately report what
its firmware has authenticated and captured.

Capabilities and callbacks
--------------------------

``supported_slots`` describes fixed certificate slot addresses the backend
can authenticate. A backend may support only one slot. It must not report
that address mask as discovered slot population.

``pre_auth_discovery`` explicitly describes whether discovery can pause before
session authentication. It requires ``start()``, but providing a ``start()``
callback alone does not imply discovery support. A backend may need firmware
initialization without being able to expose early evidence.

``start()`` is optional. When supplied, it must succeed before authentication
can proceed. With discovery support, it completes discovery on the connection
that ``authenticate()`` will continue. Without discovery, it initializes a
backend authentication attempt and leaves the common state ``prepared``.
Repeating start discards even an initialized attempt that has not reached
authentication. With no start callback, initial start is a no-op and
``authenticate()`` runs the full backend authentication sequence.

``prepare_restart(spdm, acceptance_started)`` discards the old attempt. The
boolean records whether ``accept()`` was invoked, including a failed
invocation. The backend decides whether it can safely restart. Success must
revoke any previously enabled device use, discard old evidence and leave the
backend ready for another start/authentication sequence. This must also be
safe for any assigned devices still using the authenticated connection;
otherwise restart must refuse.

A return of ``-EBUSY`` or ``-EAGAIN`` is a refusal before changing device
state. The core preserves the previous state, generation, discovery
information and receipt. The caller can use the device's restart or disconnect
interface instead. Other errors enter ``failed`` and invalidate the old
generation and receipt because restart may have partially changed device state.
Map a firmware busy error after partial restart to another error rather than
claiming a side-effect-free refusal. A platform may allow restart after
acceptance if it can stop device use by existing assignments.

Operations that produce objects receive a zero-initialized
``struct attestation_spdm_data`` result. They supply copied bytes through
``attestation_spdm_object_set()`` or ``attestation_spdm_object_append()`` and
fill discovery and authentication metadata in ``data->info``.
Unknown population remains absent. Available
objects, discovered slots and authenticated slots are separate sets.
The backend reports the transcript format and completeness it actually supplies;
the common layer does not infer these from the SPDM version or platform.

The core owns these results, publishes them on success and releases unpublished
results on failure. The backend may borrow an object with
``attestation_spdm_object()`` while producing a result, for example to extract
the selected certificate's public key. It must not keep borrowed pointers.

``authenticate()`` authenticates the selected slot without permitting device
use. The backend chooses when to allocate firmware objects and how to pass the
slot. ``accept()`` permits device use after the core validates an
evidence-delivery receipt. A receipt is not a cryptographic trust verdict.

Individual objects and complete evidence
----------------------------------------

The host selects its authentication slot after optional discovery reads. Its
``evidence-get`` then returns a complete host bundle, not an arbitrary object
subset. The guest starts from an already locked device; its nonce-bearing
``collect()`` obtains measurements and an interface report for the selected
supported identity. The guest callback verifies each object and rechecks
firmware-reported device state after the final object read, before returning
the result. Its acceptance callback checks that binding again before enabling
use.

``role`` selects the host or guest operation sequence. ``supported_objects``
describes fixed individual addresses; ``binding_format`` identifies the format
of firmware-reported state and digests without putting platform types in the
common layer. The common layer handles framing and delivery but does not interpret those
platform-specific digest fields.

On host and guest endpoints, the optional ``spdm-get`` object request copies
current attestation-owned objects under the endpoint mutex without running
firmware or changing acceptance authority.

``evidence-get`` requires one output object, ID 0, and the current device
generation. Guest measurements also take nonce, slot and optional public-key
digest. Every call refreshes the role's complete evidence; there are no
collection or snapshot identifiers. Once a backend operation starts, the old
bundle and receipt are invalidated even on failure. Lock contention returns
``-EAGAIN`` without changing the cached bundle or receipt. Short-buffer retries
may repeat firmware collection. One complete bundle is retained per endpoint,
bounded to 64 MiB; individual payloads are bounded to 16 MiB.

The common versioned container preserves canonical payloads and message
boundaries. Unknown optional sections can be skipped by length; unknown
required sections prevent verification. Adding optional sections does not
change the CTLV operation layout. The bundle header records device generation,
role, selected slot and capture flags; its reserved word is written as zero
and ignored by readers. A successful complete output can issue a new receipt.
The core invokes ``accept()`` with the validated receipt still retained. A
backend refusal with ``-EAGAIN`` leaves it valid for retry. Otherwise the core
invalidates the receipt and discards the bundle after the callback. Failure
still requires the backend's device cleanup.

The protocol steps remain backend responsibilities. With the proposed
firmware support, SPDM 1.3 multi-key binds DIGESTS during session
authentication. SPDM 1.2 can use and capture CHALLENGE before KEY_EXCHANGE if
supported, or compare secured-session GET_DIGESTS against plaintext discovery
and fail authentication on mismatch. The backend must reach its authenticated
state only after the applicable checks succeed. Early discovery does not
give SPDM 1.2 the multi-key semantics of SPDM 1.3.

Final ``evidence-get`` does not promise a complete transcript. Each backend
must report the actual format and completeness. For the SPDM 1.2
secured-DIGESTS alternative, exporting decrypted responses alone does not
independently prove the firmware's comparison. Userspace must trust that
firmware check unless independently verifiable proof is available; complete
host-visible capture does not remove that distinction. Evidence-delivery
receipts do not establish either completeness or cryptographic verification.

Lifetime and locking
--------------------

Callbacks run under ``spdm->att.lock``. Each backend acquires and releases the
locks required by its device operations. The generic interface has no
lock/unlock, get/read or separate acceptance-lock callbacks. Host/guest
``spdm-get`` and host ``evidence-get`` read cached objects using only
``spdm->att.lock``. Object-service measurement/report ``spdm-get`` invokes the
backend's collection callback.

A callback returns ``-EAGAIN`` only before starting a device operation or
changing state. The core preserves the generation, cached objects and receipt.
After starting a device operation, map a firmware error to another errno.
Partial results are discarded on failure.

The provider calls ``attestation_spdm_unregister()`` before freeing
device data or communication buffers. Unregister waits for ongoing
commands, then frees cached attestation objects and the evidence bundle. The
driver then drops its attestation reference with ``attestation_put()``. Open
files may keep that allocation until close; subsequent operations return
``-ENODEV`` without accessing device data. Failed registration must release
any initially populated objects with ``attestation_spdm_data_clear()`` before
dropping the allocation.

For the userspace operations and provider workflows, see
:doc:`../userspace-api/attestation-spdm`.

Anonymous attestation files
---------------------------

``attestation_register_anonymous()`` registers an attestation device without a
class device node or parent-device lookup. The provider obtains files with
``attestation_file_create()`` and installs them only after successfully
returning the FD number. Multiple attestation devices can share a physical
parent, and multiple files can refer to one attestation device. The interface
returning the FD checks access to the provider device.
