--------------------------- MODULE ErpLedgerTx ---------------------------
EXTENDS Naturals

\* Two independent races start from the same authorized company A.
\* sql/reducers/erp_m0_company_tx.sql:3-16,19-42 binds actor, tenant and company.
\* sql/reducers/erp_m0_accounting_fiscal_parties.sql:10-28 locks live authority.
\* sql/reducers/erp_m1_m3_trade_inventory.sql:10-27 does likewise for operations.
CONSTANT ReceiptSize
VARIABLES
    phase,          \* sql/reducers/erp_m0_accounting_fiscal_parties.sql:238-286
                    \* sql/reducers/erp_m1_m3_trade_inventory.sql:170-179,261-299
                    \* sql/reducers/erp_m4_w4_ops_cn_governance.sql:149-183
    period,         \* sql/reducers/erp_m0_accounting_fiscal_parties.sql:129-143
    atDecision,     \* sql/reducers/erp_m0_accounting_fiscal_parties.sql:188-200,271-286
    debit, credit,  \* sql/reducers/erp_m0_accounting_fiscal_parties.sql:194-199,251-254
    account, party, \* Owners of supplied IDs, sql/reducers/erp_m0_accounting_fiscal_parties.sql:255-263
    po, receipts,   \* sql/reducers/erp_m1_m3_trade_inventory.sql:170-173,204-212,236-244
    unitCost,       \* sql/reducers/erp_m1_m3_trade_inventory.sql:201-203,236-240,277-278
    attempts,       \* Calls completed, sql/reducers/erp_m1_m3_trade_inventory.sql:261-299
    billOne, billTwo, \* Committed inserts by call, sql/reducers/erp_m1_m3_trade_inventory.sql:288-299
    variant,        \* Second input relative to first, sql/reducers/erp_m4_w4_ops_cn_governance.sql:139-153,166-172
    bankOne, bankTwo \* Per-import result, sql/reducers/erp_m4_w4_ops_cn_governance.sql:149-183

journal == <<period, atDecision, debit, credit, account, party>>
trade == <<po, receipts, unitCost, attempts, billOne, billTwo>>
bank == <<variant, bankOne, bankTwo>>
vars == <<phase, journal, trade, bank>>

Periods == {"open", "closing", "closed"}
Results == {"waiting", "checked", "inserted", "conflict", "replay", "changed", "taken"}

TypeOK ==
    /\ phase \in {"ready", "request", "draft", "checked", "posted", "rejected",
                  "buying", "matching", "banking"}
    /\ period \in Periods /\ atDecision \in Periods
    /\ debit \in 0..2 /\ credit \in 0..2
    /\ account \in {"A", "B"} /\ party \in {"A", "B", "absent"}
    /\ po \in {"draft", "approved", "received", "billed"}
    /\ receipts \in 0..2 /\ attempts \in 0..2
    /\ unitCost \in {1, 2, 4}
    /\ billOne \in BOOLEAN /\ billTwo \in BOOLEAN
    /\ variant \in {"same", "newDate", "newRef", "short"}
    /\ bankOne \in Results /\ bankTwo \in (Results \cup {"invalid"})

\* One initially open period and a draft order. Other fields are inactive
\* until a call supplies them. sql/dbschema/V031__erp_m0_accounting_fiscal_parties.sql:70-81
\* sql/dbschema/V032__erp_m1_m3_trade_inventory.sql:107-121
Init ==
    /\ phase = "ready"
    /\ period = "open" /\ atDecision = "open"
    /\ debit = 0 /\ credit = 0 /\ account = "A" /\ party = "absent"
    /\ po = "draft" /\ receipts = 0 /\ unitCost = 2 /\ attempts = 0
    /\ billOne = FALSE /\ billTwo = FALSE
    /\ variant = "same" /\ bankOne = "waiting" /\ bankTwo = "waiting"

\* sql/reducers/erp_m0_accounting_fiscal_parties.sql:234-236,250-259,292-301
\* Empty array or two single-sided lines. Only the debit line varies by
\* owner. The credit account is local and its party is absent.
RequestPosting ==
    /\ phase = "ready"
    /\ phase' = "request"
    /\ \/ /\ debit' = 0 /\ credit' = 0 /\ account' = "A" /\ party' = "absent"
       \/ /\ debit' \in 1..2 /\ credit' \in 1..2
          /\ account' \in {"A", "B"} /\ party' \in {"A", "B", "absent"}
    /\ UNCHANGED <<period, atDecision, trade, bank>>

\* sql/reducers/erp_m0_accounting_fiscal_parties.sql:238-249
\* The first shared lock tests existence only. It persists through the
\* trigger's second shared lock at :188-190 and until commit or rollback.
LockPeriod ==
    /\ phase = "request"
    /\ phase' = "draft"
    /\ UNCHANGED <<journal, trade, bank>>

\* sql/reducers/erp_m0_accounting_fiscal_parties.sql:129-141,188-190,238-240
\* The exclusive period update cannot pass either shared-lock stage.
CanClose == phase \in {"request", "posted", "rejected"}

\* sql/reducers/erp_m0_accounting_fiscal_parties.sql:121-144
BeginClose ==
    /\ CanClose /\ period = "open"
    /\ period' = "closing"
    /\ UNCHANGED <<phase, atDecision, debit, credit, account, party, trade, bank>>

\* sql/reducers/erp_m0_accounting_fiscal_parties.sql:129-144
FinishClose ==
    /\ CanClose /\ period = "closing"
    /\ period' = "closed"
    /\ UNCHANGED <<phase, atDecision, debit, credit, account, party, trade, bank>>

\* sql/reducers/erp_m0_accounting_fiscal_parties.sql:163-169,251-263,287-288
\* The draft parent is locked. Collapse the active joins, row-count check
\* and composite keys into one test of both supplied IDs.
\* sql/dbschema/V031__erp_m0_accounting_fiscal_parties.sql:138-151
LocalLines == account = "A" /\ (party = "absent" \/ party = "A")

\* sql/reducers/erp_m0_accounting_fiscal_parties.sql:186-200,271-275
\* In-range date. Zero represents an empty sum. A failed call rolls back.
CheckDraft ==
    /\ phase = "draft"
    /\ phase' = IF LocalLines /\ period = "open" /\ debit > 0 /\ debit = credit
                THEN "checked" ELSE "rejected"
    /\ atDecision' = period
    /\ UNCHANGED <<period, debit, credit, account, party, trade, bank>>

\* sql/reducers/erp_m0_accounting_fiscal_parties.sql:271-286
\* Sample the actual period at publication, independently of the earlier test.
CommitPosting ==
    /\ phase = "checked"
    /\ phase' = "posted"
    /\ atDecision' = period
    /\ UNCHANGED <<period, debit, credit, account, party, trade, bank>>

\* sql/reducers/erp_m1_m3_trade_inventory.sql:162-179
\* The second actor approves the first actor's draft.
ApproveOrder ==
    /\ phase = "ready" /\ po = "draft"
    /\ phase' = "buying" /\ po' = "approved"
    /\ UNCHANGED <<journal, receipts, unitCost, attempts, billOne, billTwo, bank>>

\* sql/reducers/erp_m1_m3_trade_inventory.sql:201-212,221-226,236-245
\* Atomic order update and receipt. The update waits behind the matching
\* transaction's order lock. Each partial receipt has a distinct reference.
ReceiveGoods ==
    /\ phase = "buying" /\ attempts < 2 /\ receipts < 2
    /\ po \in {"approved", "received"}
    /\ po' = "received" /\ receipts' = receipts + 1
    /\ unitCost' \in (IF receipts = 0 THEN {1, 2, 4} ELSE {unitCost})
    /\ UNCHANGED <<phase, journal, attempts, billOne, billTwo, bank>>

\* sql/reducers/erp_m1_m3_trade_inventory.sql:257-265
\* Number the two contenders in order of acquiring the exclusive row lock.
LockOrder ==
    /\ phase = "buying" /\ attempts < 2
    /\ phase' = "matching"
    /\ UNCHANGED <<journal, trade, bank>>

\* sql/reducers/erp_m1_m3_trade_inventory.sql:266-295
\* Local active vendor, one unit, matching currency. Bill and order total
\* two minor units. Bill quantity is 1000 thousandths. A single half at
\* cost four has the right value but the wrong quantity.
\* The guarded update repeats the state test under the same lock.
\* sql/dbschema/V032__erp_m1_m3_trade_inventory.sql:155-156 excludes a second live bill.
CanBill ==
    /\ po \in {"approved", "received"}
    /\ receipts > 0 /\ receipts * ReceiptSize = 1000
    /\ receipts * ReceiptSize * unitCost = 2 * 1000
    /\ ~(billOne \/ billTwo)

\* sql/reducers/erp_m1_m3_trade_inventory.sql:279-299
\* A failed match consumes an attempt but changes neither order nor invoices.
ResolveMatch ==
    LET ok == CanBill IN
    /\ phase = "matching"
    /\ phase' = "buying" /\ attempts' = attempts + 1
    /\ po' = IF ok THEN "billed" ELSE po
    /\ billOne' = IF attempts = 0 /\ ok THEN TRUE ELSE billOne
    /\ billTwo' = IF attempts = 1 /\ ok THEN TRUE ELSE billTwo
    /\ UNCHANGED <<journal, receipts, unitCost, bank>>

\* sql/reducers/erp_m4_w4_ops_cn_governance.sql:139-155
\* Both callers target this one local invoice in its currency. Schedule
\* both independent reads before either insert. Only the short amount fails.
CheckImports ==
    /\ phase = "buying" /\ attempts = 2 /\ (billOne \/ billTwo)
    /\ phase' = "banking"
    /\ variant' \in {"same", "newDate", "newRef", "short"}
    /\ bankOne' = "checked"
    /\ bankTwo' = IF variant' = "short" THEN "invalid" ELSE "checked"
    /\ UNCHANGED <<journal, trade>>

\* sql/reducers/erp_m4_w4_ops_cn_governance.sql:156-165,181-183
\* sql/dbschema/V033__erp_m4_w4_ops_cn_governance.sql:104-116 (reference)
\* sql/dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql:390-392 (invoice)
\* The insert waits for a competing transaction. An aborted competitor
\* leaves no row. Only an inserted row produces a new accounting event.
RefConflict(peer) == peer = "inserted" /\ variant # "newRef"
InvoiceConflict(peer) == peer = "inserted"
InsertResult(peer) ==
    IF RefConflict(peer) \/ InvoiceConflict(peer) THEN "conflict" ELSE "inserted"

\* sql/reducers/erp_m4_w4_ops_cn_governance.sql:159-165,181-183
InsertFirst ==
    /\ bankOne = "checked"
    /\ bankOne' = InsertResult(bankTwo)
    /\ UNCHANGED <<phase, journal, trade, variant, bankTwo>>

\* sql/reducers/erp_m4_w4_ops_cn_governance.sql:159-165,181-183
InsertSecond ==
    /\ bankTwo = "checked"
    /\ bankTwo' = InsertResult(bankOne)
    /\ UNCHANGED <<phase, journal, trade, variant, bankOne>>

\* sql/reducers/erp_m4_w4_ops_cn_governance.sql:165-179
\* Fresh lookup by reference. Missing winner gives 23505, different
\* payload gives BZ040. Only an exact match returns the original ID.
ReadWinner ==
    IF variant = "newRef" THEN "taken"
    ELSE IF variant = "same" THEN "replay" ELSE "changed"

\* sql/reducers/erp_m4_w4_ops_cn_governance.sql:165-179
ResolveFirst ==
    /\ bankOne = "conflict"
    /\ bankOne' = ReadWinner
    /\ UNCHANGED <<phase, journal, trade, variant, bankTwo>>

\* sql/reducers/erp_m4_w4_ops_cn_governance.sql:165-179
ResolveSecond ==
    /\ bankTwo = "conflict"
    /\ bankTwo' = ReadWinner
    /\ UNCHANGED <<phase, journal, trade, variant, bankOne>>

\* Terminal stutter after both calls end, never during a lock wait.
\* sql/reducers/erp_m0_accounting_fiscal_parties.sql:138-145,271-289
\* sql/reducers/erp_m1_m3_trade_inventory.sql:279-300
\* sql/reducers/erp_m4_w4_ops_cn_governance.sql:173-184
Done ==
    /\ \/ period = "closed" /\ phase \in {"posted", "rejected"}
       \/ phase = "buying" /\ attempts = 2 /\ ~(billOne \/ billTwo)
       \/ /\ phase = "banking"
          /\ bankOne \notin {"checked", "conflict"}
          /\ bankTwo \notin {"checked", "conflict"}
    /\ UNCHANGED vars

Next ==
    \/ RequestPosting
    \/ LockPeriod
    \/ BeginClose
    \/ FinishClose
    \/ CheckDraft
    \/ CommitPosting
    \/ ApproveOrder
    \/ ReceiveGoods
    \/ LockOrder
    \/ ResolveMatch
    \/ CheckImports
    \/ InsertFirst
    \/ InsertSecond
    \/ ResolveFirst
    \/ ResolveSecond
    \/ Done

\* Independent obligations on committed outcomes, including after later close.
LedgerBalanced == phase = "posted" => (debit = credit /\ credit > 0)
NoPostToClosedPeriod == phase = "posted" => atDecision = "open"
NoCrossCompanyPosting == phase = "posted" => (account = "A" /\ party \in {"A", "absent"})
NoDoubleBankRecApply ==
    /\ ~(billOne /\ billTwo)
    /\ ((billOne \/ billTwo) => (po = "billed" /\ receipts = 2 /\ unitCost = 2))
    /\ ((bankOne = "inserted" \/ bankTwo = "inserted") => (billOne \/ billTwo))
    /\ ~(bankOne = "inserted" /\ bankTwo = "inserted")
    /\ (bankOne = "replay" => (variant = "same" /\ bankTwo = "inserted"))
    /\ (bankTwo = "replay" => (variant = "same" /\ bankOne = "inserted"))
    /\ (variant = "short" => bankTwo # "inserted")
=============================================================================
