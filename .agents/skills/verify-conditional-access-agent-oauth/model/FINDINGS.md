# Current access at agent execution

The owner can pass HTTP admission and lose access before the claim. The approval transaction must reject that request without consuming the proposal. The same owner can try again with fresh evidence.

## Original failure

At `adb571b4f4d48d8e5ac7cfe90c4104df33ffd1bf`, the grant preflight checked eligibility, scope and application entitlement. The three-argument claim received the owner, action and address. It checked the grant and action deadlines without comparing the owner's assurance and device evidence with current Conditional Access.

The original model admitted this eight-step trace. A reporting rule initially permits an owner at level 1.

1. `ExchangeCode` issues the scoped grant.
2. `Propose` stages a chat post.
3. `CheckDevice` passes with lockdown off.
4. `CheckPolicy` admits the owner.
5. `Approve` records the owner's decision for this request.
6. `CheckGrant` accepts the grant and chat scope.
7. `PromotePolicy` makes the block effective.
8. `ClaimAndExecute` commits the message and receipt despite the block.

The same gap allowed a new assurance requirement or lockdown on an unapproved device. A second preflight would still leave an interval for a policy writer.

## Expected outcomes

`verified_approval_snapshot` in `server/crates/domains/agent/src/actions.rs` checks the locked projection with `GateAdmission::agent_execution_allowed`. The SQL projection in `sql/reducers/agent_pending_action_execution_policy.sql` includes the transaction ID and request context hash. The claim reducer compares the evaluated snapshot before claiming and again before returning the result. The final check sits outside the domain savepoint.

| Ordering | Observable result |
| --- | --- |
| A policy writer commits before the approval locks its inputs. | `CheckExecutionPolicy` refuses a block, insufficient assurance or an unapproved device under lockdown. The row stays pending with no post or success receipt. |
| The request proves an approved device, then the device loses approval under lockdown. | `RevokeDevice` changes the current status. The earlier proof cannot carry the request through the execution check. |
| The owner retries after a late assurance refusal. | `RetryApproval` clears the decision. A new level 2 request must pass both HTTP checks, receive approval and repeat preflight before execution. |
| The approval locks first. | An eligible request can commit once. The waiting writer can change future decisions only after the transaction ends. A duplicate loses and a later revocation preserves the first post. |
| The time window changes under lock. | `TimeRuleStarts` invalidates the projection. `RollbackDrift` leaves the proposal pending with no visible effect. |

The model treats both SQL comparisons as one guard on publication. It cannot prove the physical lock order or detect the removal of just one comparison. Compare the two writer orders in `server/bins/setjoind/tests/agent_access/policy.rs` for mailbox and worker approvals. Use `execution.rs` in that directory for commit outcome checks.

## Expected state count

The following count is a prediction for the checked-in bounds. Count states by current device approval. A revoked device joins an existing unapproved state. A retry rejoins the level 2 request.

| State family | Approved | Unapproved |
| --- | ---: | ---: |
| Unused code and issued grant | 2 | 2 |
| Waiting and device check passed, each with five policy and assurance pairs | 10 | 10 |
| One challenge, one ban and a possible lockdown denial | 2 | 3 |
| Admitted, approved and rejected for each pair | 15 | 15 |
| Grant preflight with six possible authority states for each pair | 30 | 30 |
| Locked or refused for the four authority states that leave the proposal pending | 20 | 20 |
| Seven claim outcomes for each eligible pair | 21 | 14 |
| Time rule starts and claim rolls back | 2 | 2 |
| **Total** | **102** | **96** |

The five pairs are open at level 1, block at level 1, lockdown at level 1 and step-up at either level. Open and level 2 step-up qualify on both devices. Lockdown also qualifies on the approved device. Each eligible pair has three unsuccessful claim outcomes and four successful histories. The latter distinguish a duplicate attempt and a later revocation independently. The sum is **198 distinct states**. See the [scratch mutations](../SKILL.md#review-and-maintenance) for the counterexamples each invariant must detect.

## Verified run

TLC reached 198 distinct states in 0.76 seconds with exit 0.
All configured invariants and deadlock checking passed.
All 6 scratch mutations produced their named counterexample with exit 12.

The four reachability checks cover an execution-time block, device
lockdown, a time rule forcing rollback and a stronger request succeeding.
The model represents a current policy decision. The HTTP tests separately
exercise issuer factor names, risk changes, web and mobile conditions,
session revocation and device wipes on mailbox and worker connections.
