# PdfSet signature preview (#1976)

`PdfSetSignPreview.svelte` renders only when `enabled` is explicitly true.
It has no route, persistence, request or signing operation. The host owns
the feature gate and supplies two immutable inputs to `validateEnvelope`.

- `company` represents the current server-authorized CompanyTx projection.
  Derive it from the authenticated session and active company grant in
  Setjoin's single database. Keep it independent of envelope responses.
- `envelope` contains the ordered signers and linked PdfSet evidence.
  Both must match the current tenant, company, envelope, PDF version and
  access revision. Clear the current grant immediately on revocation or
  session change. Use a fresh revision on reauthorization so an older
  response cannot restore the preview.

The validator accepts one-based consecutive positions and a signed prefix
with nondecreasing UTC timestamps. A signed PDF must be read-only. PdfSet
owns outer encryption and supplies the original and restored byte lengths
and SHA-256 digests for the same version. The preview compares this evidence.
It never handles PDF bytes or validates signature certificates.

`envelope.test.ts` covers the pure validator. `PdfSetSignPreview.test.ts`
covers gating, live updates, revocation, local translations and network
isolation. Fixtures are synthetic and confined to the tests.
