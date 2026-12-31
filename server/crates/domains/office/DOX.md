# Office (F15, #270)

The Office domain uses foundation crates and three pure format libraries for
[DOCX](#native-docx-version-handoff-1066), [XLSX](#pinned-xlsx-handoff-1067)
and [PPTX](#pptx-version-handoff-1068) version handoffs.
[Stage B](src/ooxml_roundtrip.rs) checks no-edit part fidelity in memory for #993, #994 and #996.
All three formats take the same transaction advisory lock per Drive space
before registering chunks. This orders saves across files so two writers
cannot both hold a shared space lock while upgrading it to charge quota.
Drive and Office chunk promotion reserve the authorized tree before the
chunk advisory lock. Bound registration rechecks the epoch under that tree.

WOPI uses the SHA-256 of an opaque launch token. `office_wopi_file_query` resolves
actor, file and live authority together; URL IDs never supply ownership.
The HTTP edge is `crates/http-adapters/src/office.rs`. Office is mounted at `/api`.
WOPI lock changes and saves use READ COMMITTED. Both reserve the same
Drive tree before examining session locks. After waiting, recheck launch
and lease deadlines against wall time. A peer session's live lock blocks
acquisition and fresh saves without returning its value. An authorized
retry can recover its committed receipt. See the [database contract](../../../../sql/reducers/CONTRACTS.md#v036-concurrency-and-signed-decisions)
and the two-backend `office_recorded::lock_races` cases.
The gateway and curated apps use the same
[Office response projection](../platform/DOX.md) in
`setjoin_platform::http::office_response`. It preserves Office SQLSTATE
slugs and plain JSON escaping. Unconfirmed commits return a 503 Problem
with `commit outcome unknown` and no operation ID.

Run `cargo test -p setjoind --test suite_drive -- office_` against a
disposable database. [office_admin](../../../bins/setjoind/tests/office_admin.rs)
checks configuration, permissions, audits and provider qualification.
[office_recorded](../../../bins/setjoind/tests/office_recorded.rs) exercises
live WOPI sessions with HTTPS discovery, storage and Drive revisions.

## Native macro replay (I04 Stage A, #1048)

[`native_macro_replay::preflight`](src/native_macro_replay.rs) checks the
authenticated tenant, actor and approved workflow revision. Each staged mail
send or Drive write needs its own displayed step, target, payload SHA-256
and named approver. Supply current decisions separately from the capture.
`Plan::compare` verifies ordered inputs, calculations, artifact bytes and
effects. A terminal error requires restoration of the original snapshot
and disposal of all staged effects. Only a complete success earns
`native_action_equivalent`. This in-memory check runs no VBA and performs
no delivery or writes.

## PdfSet signed PDF envelopes (#1532)

[`pdf_envelope_encryption`](src/pdf_envelope_encryption.rs) creates one
in-memory envelope per already signed version. Verify signatures upstream.
Supply a sealed principal, a fresh [Drive grant and protection snapshot](../drive/DOX.md#pdfset-envelopes-1532)
and a [tenant key](../../authz/DOX.md#pdfset-envelope-keys) selected by policy.
[P01](../../mime/DOX.md#pdfset-admission-p01) rejection blocks use. All signed
inputs remain read-only.

The 41-byte Office prefix binds tenant, space, object, version and protection
flags to the [AES-256-GCM frame](../../config-secret/DOX.md#pdfset-envelope-encryption-1532).
Opening verifies the original size and SHA-256 before returning exact bytes.
Occupied slots reject replacement. Deletion requires fresh delete permission,
an authentic envelope and no active tag, Legal Hold or WORM. Drive owns
durable enforcement. No route or storage write is enabled.

## PdfSet scoped envelopes and redaction (#1532, #1533)

[`pdfset_envelope_redaction_guard`](src/pdfset_envelope_redaction_guard.rs)
checks a fresh member grant per operation. The tenant key authenticates mailbox,
company and Drive version with a distinct document ID. Opening checks the exact
signed bytes against the source SHA-256. A separate unsigned copy requires a
complete server audit of one rewritten revision, matching burns, zero faux
redactions and zero recoverable text. Surviving probes in the PDF, extracted
text or decoded objects block approval. The guard performs no storage writes.

The redaction guard reads each stream to its declared byte length and checks
the delimited `endstream` there, allowing one intervening line ending. A text
literal inside the stream may contain that word. Ambiguous closing lines and
invalid extents fail. An indirect `/Length` must resolve to a unique standalone
integer object with the matching generation, even for forward references.
At most 65,536 indirect stream lengths may await confirmation.

## [COM add-in comparison (I12 Stage A, #1125)](OFFICE.md#com-add-in-comparison-i12-stage-a-1125)

## [PdfSet sidecar (P01)](OFFICE.md#pdfset-sidecar-p01)

## [PdfSet Phase B viewport (#1521)](OFFICE.md#pdfset-phase-b-viewport-1521)

## [PdfSet oracle qualification (#1534)](OFFICE.md#pdfset-oracle-qualification-1534)

## [Edit history and restore (#1061)](OFFICE.md#edit-history-and-restore-1061)

## [Current version relay (P02 Stage A, #1023)](OFFICE.md#current-version-relay-p02-stage-a-1023)

## [Desktop handoff (#1062)](OFFICE.md#desktop-handoff-1062)

### [Desktop return plan (P04 Stage A)](OFFICE.md#desktop-return-plan-p04-stage-a)

## [P06 paragraph co-authoring (#1129)](OFFICE.md#p06-paragraph-co-authoring-1129)

## [External editor qualification and exit (#1063)](OFFICE.md#external-editor-qualification-and-exit-1063)

## [Legacy extension inventory (I03 Stage A, #1007)](OFFICE.md#legacy-extension-inventory-i03-stage-a-1007)

### [External editor channel guard (P05 Stage A)](OFFICE.md#external-editor-channel-guard-p05-stage-a)

## [Windows COM and VSTO boundary (I11 Stage A, #1051)](OFFICE.md#windows-com-and-vsto-boundary-i11-stage-a-1051)

## [Editor keyboard navigation (P07 Stage A, #1064)](OFFICE.md#editor-keyboard-navigation-p07-stage-a-1064)

## [Office.js host capabilities (I07 Stage A, #1124)](OFFICE.md#officejs-host-capabilities-i07-stage-a-1124)

## [Offline recovery (#1065)](OFFICE.md#offline-recovery-1065)

### [Offline edit journal (P08 Stage A)](OFFICE.md#offline-edit-journal-p08-stage-a)

## [PPTX playback (D04 Stage A #1034)](OFFICE.md#pptx-playback-d04-stage-a-1034)

## [PPTX slide object copies (D03 Stage A, #1033)](OFFICE.md#pptx-slide-object-copies-d03-stage-a-1033)

## [PPTX master edit rehearsal (#1032)](OFFICE.md#pptx-master-edit-rehearsal-1032)

## [Basic PPTX transitions (#1141)](OFFICE.md#basic-pptx-transitions-1141)

## [D16 deck coauthoring policy (#1146)](OFFICE.md#d16-deck-coauthoring-policy-1146)

## [D09 transition validation (#1144)](OFFICE.md#d09-transition-validation-1144)

## [PPTX transition validation (#1143)](OFFICE.md#pptx-transition-validation-1143)

## [PPTX mask transitions (#1142)](OFFICE.md#pptx-mask-transitions-1142)

## [Remote presentation (D18 Stage A, #1108)](OFFICE.md#remote-presentation-d18-stage-a-1108)

## [PPTX animation timeline (#1106 D12 Stage A)](OFFICE.md#pptx-animation-timeline-1106-d12-stage-a)

## [PPTX Zoom path validation (#1105)](OFFICE.md#pptx-zoom-path-validation-1105)

## [PPTX transition timing (#1104)](OFFICE.md#pptx-transition-timing-1104)

## [PPTX round-trip verification (D01 Stage A, #996)](OFFICE.md#pptx-round-trip-verification-d01-stage-a-996)

## [PPTX version handoff (#1068)](OFFICE.md#pptx-version-handoff-1068)

## [PPTX Morph transition (#1145)](OFFICE.md#pptx-morph-transition-1145)

## [Slide media validation (#1107)](OFFICE.md#slide-media-validation-1107)

## [D19 deck compatibility (#1035)](OFFICE.md#d19-deck-compatibility-1035)

## [Qualified adapters](OFFICE.md#qualified-adapters)

## [DOCX review relay (B04 Stage A, #1025)](OFFICE.md#docx-review-relay-b04-stage-a-1025)

## [DOCX contract pagination (B02 Stage A, #1024)](OFFICE.md#docx-contract-pagination-b02-stage-a-1024)

## [DOCX caption integrity (B06 Stage A, #1130)](OFFICE.md#docx-caption-integrity-b06-stage-a-1130)

## [DOCX table pagination (B03 Stage A, #1069)](OFFICE.md#docx-table-pagination-b03-stage-a-1069)

## [DOCX independent copies (B01 Stage A, #993)](OFFICE.md#docx-independent-copies-b01-stage-a-993)

## [Native DOCX version handoff (#1066)](OFFICE.md#native-docx-version-handoff-1066)

### [DOCX Drive handoff guard (P09 Stage A)](OFFICE.md#docx-drive-handoff-guard-p09-stage-a)

## [DOCX outline and TOC (B05 Stage A, #1070)](OFFICE.md#docx-outline-and-toc-b05-stage-a-1070)

## [XLSX coauthoring policy (C16 Stage A, #1173)](OFFICE.md#xlsx-coauthoring-policy-c16-stage-a-1173)

## [XLSX lookup verification (#1164)](OFFICE.md#xlsx-lookup-verification-1164)

## [DOCX complex objects (B15 Stage A, #1132)](OFFICE.md#docx-complex-objects-b15-stage-a-1132)

## [Mail merge preview (B09 Stage A #1026)](OFFICE.md#mail-merge-preview-b09-stage-a-1026)

## [Document exchange (B16 Stage A, #1027)](OFFICE.md#document-exchange-b16-stage-a-1027)

## [Mail merge generation plan (B10 #1131)](OFFICE.md#mail-merge-generation-plan-b10-1131)

## Mail merge draft batches (B09–B12 Stage B, #1026, #1131, #1160, #1172)

Keep one [`BatchGuard`](src/docx_mail_merge_batch.rs) per merge generation.
Supply the trusted B09 grant, B10 generation seal and B11 context. The
preview revision and batch version must advance together on every edit.
The entire ordered batch must match the preview and fit the inclusive
tenant cap of 1–1,000 recipients. B11 requires sender permission and owner
confirmation, followed by the designated reviewer for dual review.

Resolve live access on every operation. Only the owner can read drafts,
pause, resume and acknowledge. Deduplicate each draft by its full cursor.
Pause preserves an outstanding cursor. Only acknowledgement advances it.
Revocation or a changed grant permanently halts the guard. Reconcile any
outstanding work before restarting. State is in memory only. No mail is
sent and no draft is persisted.

## [XLSX CUBE verification (X29 Stage A, #1103)](OFFICE.md#xlsx-cube-verification-x29-stage-a-1103)

## [XLSX database functions (X26 Stage A, #1100)](OFFICE.md#xlsx-database-functions-x26-stage-a-1100)

## [XLSX depreciation and fractional dollars (X22, #1096)](OFFICE.md#xlsx-depreciation-and-fractional-dollars-x22-1096)

## [X21 bond and security verifier (#1095)](OFFICE.md#x21-bond-and-security-verifier-1095)

## [X17 continuous distribution verifier (#1091)](OFFICE.md#x17-continuous-distribution-verifier-1091)

## [XLSX statistical verifier (X18 Stage A, #1092)](OFFICE.md#xlsx-statistical-verifier-x18-stage-a-1092)

## [XLSX legacy statistics verifier (#1101)](OFFICE.md#xlsx-legacy-statistics-verifier-1101)

## [X12 text verification (#1086)](OFFICE.md#x12-text-verification-1086)

## [DOCX notes and bibliography (B07 Stage A, #1071)](OFFICE.md#docx-notes-and-bibliography-b07-stage-a-1071)

## [DOCX review merge (#1074)](OFFICE.md#docx-review-merge-1074)

## [XLSX sum and rounding verifier (X01 Stage A, #1080)](OFFICE.md#xlsx-sum-and-rounding-verifier-x01-stage-a-1080)

## [Contract PDF gate (B08 Stage A, #1072)](OFFICE.md#contract-pdf-gate-b08-stage-a-1072)

## [DOCX styles and sections (B14 Stage A, #1073)](OFFICE.md#docx-styles-and-sections-b14-stage-a-1073)

## [XLSX cross-sheet recalculation (C02 Stage A, #1028)](OFFICE.md#xlsx-cross-sheet-recalculation-c02-stage-a-1028)

## [Protected workbook exchange (C14 Stage A, #1030)](OFFICE.md#protected-workbook-exchange-c14-stage-a-1030)

## [XLSX round trip (C01 Stage A, #994)](OFFICE.md#xlsx-round-trip-c01-stage-a-994)

## [Pinned XLSX handoff (#1067)](OFFICE.md#pinned-xlsx-handoff-1067)

## [Microsoft 365 function comparisons (C15 Stage A, #1031)](OFFICE.md#microsoft-365-function-comparisons-c15-stage-a-1031)

## [Microsoft 365 text and statistics verifier (X31 Stage A, #1140)](OFFICE.md#microsoft-365-text-and-statistics-verifier-x31-stage-a-1140)

## [XLSX entity fields (X30 Stage A, #1139)](OFFICE.md#xlsx-entity-fields-x30-stage-a-1139)

## [XLSX lexical evaluation (X10 Stage A, #1138)](OFFICE.md#xlsx-lexical-evaluation-x10-stage-a-1138)

## [XLSX array verifier (X08 Stage A, #1137)](OFFICE.md#xlsx-array-verifier-x08-stage-a-1137)

## [XLSX array verifier (X05 Stage A, #1135)](OFFICE.md#xlsx-array-verifier-x05-stage-a-1135)

## [XLSX automation review (I15 Stage A, #1052)](OFFICE.md#xlsx-automation-review-i15-stage-a-1052)

## [External refresh policy (C11 Stage A, #1134)](OFFICE.md#external-refresh-policy-c11-stage-a-1134)

## [Monthly pivot validation (C06 Stage A, #1133)](OFFICE.md#monthly-pivot-validation-c06-stage-a-1133)

## [Dynamic array verifier (X07 Stage A, #1136)](OFFICE.md#dynamic-array-verifier-x07-stage-a-1136)

## [XLSX web function policy (X28 Stage A, #1102)](OFFICE.md#xlsx-web-function-policy-x28-stage-a-1102)

## [XLSX information verifier (X25, #1099)](OFFICE.md#xlsx-information-verifier-x25-1099)

## [X24 engineering verifier (#1098 Stage A)](OFFICE.md#x24-engineering-verifier-1098-stage-a)

## [XLSX engineering verifier (X23 Stage A, #1097)](OFFICE.md#xlsx-engineering-verifier-x23-stage-a-1097)

## [XLSX cash flows and interest (X20 Stage A, #1094)](OFFICE.md#xlsx-cash-flows-and-interest-x20-stage-a-1094)

## [X19 discrete distribution verifier (#1093)](OFFICE.md#x19-discrete-distribution-verifier-1093)

## [XLSX statistics verifier (X15 Stage A, #1089)](OFFICE.md#xlsx-statistics-verifier-x15-stage-a-1089)

## [XLSX date and workday verifier (X13, #1087)](OFFICE.md#xlsx-date-and-workday-verifier-x13-1087)

## [X11 text verifier (#1085 Stage A)](OFFICE.md#x11-text-verifier-1085-stage-a)

## [XLSX logic and error verifier (X09, #1084)](OFFICE.md#xlsx-logic-and-error-verifier-x09-1084)

## [XLSX statistics verifier (#1088)](OFFICE.md#xlsx-statistics-verifier-1088)

## [X04 numeric verifier (#1083)](OFFICE.md#x04-numeric-verifier-1083)

## [X03 math verifier (#1082 Stage A)](OFFICE.md#x03-math-verifier-1082-stage-a)

## [XLSX numeric verifier (X02 Stage A, #1081)](OFFICE.md#xlsx-numeric-verifier-x02-stage-a-1081)

## [XLSX spill recovery (C04 Stage A, #1076)](OFFICE.md#xlsx-spill-recovery-c04-stage-a-1076)

## [XLSX calculation controller (C03 Stage A, #1075)](OFFICE.md#xlsx-calculation-controller-c03-stage-a-1075)

## [XLSX scale limits (C09 Stage A, #1078)](OFFICE.md#xlsx-scale-limits-c09-stage-a-1078)

## [XLSX what-if analysis (C13 Stage A, #1079)](OFFICE.md#xlsx-what-if-analysis-c13-stage-a-1079)

## [XLSX tables, names and validation (C05 Stage A, #1077)](OFFICE.md#xlsx-tables-names-and-validation-c05-stage-a-1077)

## [X16 forecast verifier (#1090 Stage A)](OFFICE.md#x16-forecast-verifier-1090-stage-a)

## [VBA and legacy macro audit (I05 Stage A, #1049)](OFFICE.md#vba-and-legacy-macro-audit-i05-stage-a-1049)

## [VSTO runtime evidence (I13 Stage A, #1126)](OFFICE.md#vsto-runtime-evidence-i13-stage-a-1126)

## [Office.js sample (I08 Stage A, #1155)](OFFICE.md#officejs-sample-i08-stage-a-1155)

## [MS Compatibility gradient (#1535)](OFFICE.md#ms-compatibility-gradient-1535)

## [Pivot chart refresh (C07 Stage A, #1162)](OFFICE.md#pivot-chart-refresh-c07-stage-a-1162)

## [Print area PDF (C08 Stage A, #1029)](OFFICE.md#print-area-pdf-c08-stage-a-1029)

## [Workbook data model policy (C12, #1163 Stage A)](OFFICE.md#workbook-data-model-policy-c12-1163-stage-a)

## [Third-party sidecar catalog](OFFICE.md#third-party-sidecar-catalog)

### [Sidecar admin policy (#1536 Stage A, refs #1526)](OFFICE.md#sidecar-admin-policy-1536-stage-a-refs-1526)
