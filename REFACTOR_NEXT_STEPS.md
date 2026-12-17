# Refactor status

This document tracks the follow-up work after introducing the application-layer
interfaces in `internal/app`.

## Completed

1. **Application-layer tests and interface assertions**
   - Added `CryptoPort` and `GUIAdapter` compile-time assertions.
   - `go test ./internal/app` passes.

2. **Application layer wired into the API**
   - Certificate refresh and PDF signing use `app.UseCase`.
   - The API retains transport concerns, password prompts, spinner behavior,
     output saving, and response formatting.

3. **Certificate lookup and output naming**
   - Added case-insensitive thumbprint and serial lookup helpers.
   - Shared signed-output naming between the API and CLI, with filename tests.

4. **IRMS signing use case**
   - Moved certificate selection, stamp text/creation, and signature metadata
     construction into the application layer.
   - Added use-case tests for selection, metadata, defaults, and short serials.

5. **Request and certificate safety**
   - Added validation for empty signing data/thumbprints, negative coordinates,
     and unsupported visual-signature, timestamp, multi-sign, and field-image
     options.
   - Made certificate response conversion safe for nil certificates and
     missing X.509 policy data.

6. **Lifecycle and model boundaries**
   - Made API shutdown safe before server startup and added graceful shutdown
     with a timeout.
   - Stopped signal notification during shutdown and made the Linux USB
     listener exit when its context is canceled.
   - Removed application interfaces from `internal/model`.

7. **Crypto service and PDF dependencies**
   - Split the crypto service into `service.go`, `certificates.go`, `signer.go`,
     `stamps.go`, and `pages.go`.
   - Updated to `pdf v0.3.0` and compatible `pdfsign v1.0.1`; this requires
     Go 1.27.

## Remaining

1. **Validate coordinates against the selected PDF**
   - Current request validation rejects negative coordinates, but does not
     check that the requested stamp position fits within the PDF page bounds.
   - Decide and implement the expected behavior for out-of-page coordinates.

2. **Run the full test suite in a complete build environment**
   - The local environment lacks GTK and libudev development libraries.
   - PDF signing tests require fixture files that are not present in this
     checkout.
   - Re-run `go test ./...` where those native libraries and fixtures are
     available, and resolve any remaining test failures.
