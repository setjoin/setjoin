# Exchange-first support questionnaire

Use [support_questionnaire.py](support_questionnaire.py) to prepare the
[customer facts for #2](https://github.com/setjoin/setjoin/issues/2). Each
copy describes one combination of source build, classic Outlook builds,
authentication methods and pilot scope. Keep separate copies for different
combinations. The initial form has no customer answers. Exchange 2019 and
300 mailboxes are planning targets in [#1](https://github.com/setjoin/setjoin/issues/1).

The tool uses Python 3.10+ and its standard library. It reads only standard
input and writes JSON to standard output. It never contacts Exchange, AD,
GitHub or a Setjoin instance. The questionnaire has no collector, import,
support or authorization role. Keep it separate from the
[assessment bundles and estate reports](../../server/crates/domains/mailboxes/RUNNER_EXCHANGE.md#offline-estate-properties-1563-stage-a).

## Prepare a private copy

From the repository root in Bash, point `PRIVATE_DIR` at an approved,
restricted local directory outside the checkout. Use a new filename for
each combination. The first command refuses to overwrite an existing file.

```bash
(umask 077 && set -C && python3 -B scripts/exchange-assessment/support_questionnaire.py template > "${PRIVATE_DIR:?}/questions.json")
python3 -B scripts/exchange-assessment/support_questionnaire.py check < "$PRIVATE_DIR/questions.json"
```

The unfilled form returns `2` with the outstanding fields and affected issue
links. Retain the answers, local evidence index and summaries under the
[approved handling rules](../../docs/guides/exchange-replacement/handling-and-retention.md).
Never enter passwords, tokens, mailbox identities, hostnames, private
addresses or content. Keep the supporting records in local custody.

## Record the administrator's answers

Keep `schemaVersion`, field names, `format` and `affects` unchanged. The form
accepts one UTF-8 JSON object without a BOM, at most 128 KiB. Each field
has its own source and one of three states.

| Status | Value | Source and reason |
| --- | --- | --- |
| `unknown` | `null` | Leave the original `not_supplied` source, or cite the administrator's response if it reports a gap. Keep `reason` null. |
| `confirmed` | One listed choice or a value of the indicated type | An administrator's record is required. Keep `reason` null. |
| `not_applicable` | `null` | Cite the administrator and set `reason` to `not_deployed`, `not_used` or `outside_pilot`. Review the affected tasks independently. |

For an administrator's record, set `source.kind` to `customer_admin`.
Use a local evidence index number, `E-1` through `E-99999999`, as
`source.reference` and the date of the response as `source.as_of`
(`YYYY-MM-DD`, through today UTC). The reference only identifies the record.
The tool cannot authenticate it or establish its continuing relevance.
Leave a fact unknown when its value cannot be represented accurately.

- Record the exact Exchange CU and four-part build. Separately record each
  classic client's three- or four-part build, channel, license, actual auth
  method and original profile and cache availability. Keep
  [Windows #11](https://github.com/setjoin/setjoin/issues/11) and
  [Mac #14](https://github.com/setjoin/setjoin/issues/14) independent.
- Record AD topology, current auth and the existing OU delegation for
  [login and revocation #16](https://github.com/setjoin/setjoin/issues/16)
  and [provisioning #17](https://github.com/setjoin/setjoin/issues/17).
  These answers grant no rights.
- For [migration #19](https://github.com/setjoin/setjoin/issues/19) and
  [recovery #20](https://github.com/setjoin/setjoin/issues/20), count each
  mailbox once across personal, shared, room, equipment and other.
  Use the same population for total and largest mailbox sizes. Enter sizes
  in bytes and recovery targets in minutes. Counts and sizes accept integers
  from zero through 9007199254740991 for lossless JSON interchange.
  Use explicit UTC or numeric offsets for both ends of a maintenance window.
- Record observed dependencies as JSON booleans. An observed absence is
  `false`. A missing answer stays `unknown`. Retain the details of any
  additional integration with its source record.

## Review and repeat

Run `check` after editing. Exit `1` indicates invalid input. Diagnostics
use fixed field names and omit supplied values. Exit `2` means
`needs_info`. Exit `0` from `check` means `review_only` with all answers
accounted for, including explicit exclusions. No result verifies customer
evidence or admits a gate. Review every exclusion and dependency with the
customer administrator before selecting any test inputs.

To compare with a previously reviewed copy, supply its `input_sha256`.
A byte change including whitespace returns `3` and `STALE` within the
input limit. Have the owner reassess changes before reusing any evidence.

```bash
python3 -B scripts/exchange-assessment/support_questionnaire.py check "${REVIEWED_SHA256:?}" < "${PRIVATE_DIR:?}/questions.json"
```

Run the [synthetic offline regressions](test_support_questionnaire.py) with
`python3 -B scripts/exchange-assessment/test_support_questionnaire.py`.
The tests exercise form generation, per-client gaps, provenance,
inconsistent capacity, window ordering, invalid input and repeat checks.
