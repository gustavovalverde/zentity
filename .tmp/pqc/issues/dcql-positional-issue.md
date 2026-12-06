Title: [Bug] dcql: a presentation passes a check on one array position when a different position has the value

### What goes wrong

A verifier can ask for a value at a specific position in a list. For example, a bank may require that the holder's first listed nationality is German, written in DCQL as `{ path: ['nationalities', 0], values: ['DE'] }`.

When the verifier checks the presentation it received, `dcql` doesn't look at position 0. It accepts the presentation if any nationality in the list is German. A holder whose credential lists `['FR', 'DE']` passes, although their first nationality is French.

The same happens without `values`:

- Asking for the second nationality, `['nationalities', 1]`, passes when the holder has only one.
- Asking for the country of the first address, `['addresses', 0, 'country']`, passes when only the second address has a country.

The verifier is told its requirement was met, and it has no way to tell otherwise.

### Reproduction (dcql 5.0.1; 4.0.1 behaves the same)

```js
import { DcqlPresentationResult, DcqlQuery } from 'dcql'

const check = (claims, data) => {
  const q = DcqlQuery.parse({
    credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['urn:example:pid'] }, claims }],
  })
  return DcqlPresentationResult.fromDcqlPresentation(
    { pid: [{ credential_format: 'dc+sd-jwt', vct: 'urn:example:pid', claims: { vct: 'urn:example:pid', ...data }, cryptographic_holder_binding: true }] },
    { dcqlQuery: q }
  ).can_be_satisfied
}

check([{ path: ['nationalities', 0], values: ['DE'] }], { nationalities: ['FR', 'DE'] }) // true, expected false
check([{ path: ['nationalities', 1] }], { nationalities: ['FR'] })                      // true, expected false
check([{ path: ['addresses', 0, 'country'] }], { addresses: [{}, { country: 'DE' }] })  // true, expected false
```

`DcqlQuery.query`, which matches stored credentials before a presentation is made, checks the requested position correctly. Only presentation checking is affected, so the same query can reject a credential and then accept its presentation.

### What the specification says

OpenID4VP 1.0, section 7.1.1: "If the component is a non-negative integer, select the element at the respective index in the currently selected array(s). If the index is out of bounds, remove that element from the selection." A number means one position. To match any element, a query uses `null`.

### Why it might be this way, and what would help

This may be deliberate for SD-JWT credentials. A holder can choose not to disclose some list items, and those items are removed from the presentation, so position 0 in the presentation may not be position 0 in the original credential.

If so, the library can't honor a position check on a presentation. It currently weakens the check silently instead of saying so. Either of these would let verifiers rely on the result:

1. Check the element at the requested position, and document that positions refer to the presented list.
2. Keep the current matching, but report position checks as unverifiable (for example, behind a strict option) so a verifier can refuse them.

In the code, the presentation branch of `getJsonClaimParser` (`src/dcql-parser/dcql-claims-query-result.ts`) loops over all elements and returns on the first match. The credential-matching branch uses `value[pathElement]`.
