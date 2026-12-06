Title: [Bug] dcql: an empty list passes a check that requires a value in that list

### What goes wrong

A verifier can require a value anywhere in a list. For example, an online shop that only sells within the EU may require that at least one of the holder's nationalities is German, written in DCQL as `{ path: ['nationalities', null], values: ['DE'] }`.

When the verifier checks the presentation it received, `dcql` accepts a presentation whose nationality list is empty. The holder disclosed no nationality at all, yet the verifier is told its requirement was met.

The same happens without `values`. A verifier asking to see the holder's nationalities, `['nationalities', null]`, or the countries of their addresses, `['addresses', null, 'country']`, accepts an empty list. A non-empty list is checked correctly.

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

check([{ path: ['nationalities', null], values: ['DE'] }], { nationalities: [] })   // true, expected false
check([{ path: ['nationalities', null] }], { nationalities: [] })                   // true, expected false
check([{ path: ['addresses', null, 'country'] }], { addresses: [] })                // true, expected false
check([{ path: ['nationalities', null], values: ['DE'] }], { nationalities: ['FR'] }) // false, correct
```

### What the specification says

OpenID4VP 1.0, section 7.1.1: "If the component is null, select all elements of the currently selected array(s)." An empty list selects nothing, so the requested claim is not in the presentation, and the check should fail the same way it does when the list is missing.

### Where it happens

For an empty list, the `null` branch of `getJsonClaimParser` (`src/dcql-parser/dcql-claims-query-result.ts`) returns `z.NEVER` without adding a validation issue, and Zod treats that as a successful parse.
