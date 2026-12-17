# ADR-0001: Asset revision on repair records

- **Status**: Proposed
- **Date**: 2026-11-23
- **Authors**: amussis maintainers

## Context

**Short version.** An approved repair must be tied to the commissioned state
of the plant item it covers. Action records name an intent, an agent and an
action type (`ledger/mod.rs:341-348`). Halt-latch records have no subject
(`ledger/mod.rs:446-451`). This ADR adds a typed asset number and revision
to repair proposals, tickets, votes and action records. Existing sealed
heads keep their binary layout (`ledger/mod.rs:635-652`).

amussis (Latin for the mason's levelling board, pronounced ah-MOOS-sis)
houses the decision engine, its Wasm module and its Go binding
(`docs/index.md:8-18`). This ADR puts repair approval and audit there.
In the upstream projects' terms, Tornus (Latin for a lathe, pronounced
TOR-noos) owns asset design. Rhizomorph (Greek *rhiza*, root, and *morphe*,
form, pronounced RY-zo-morf) owns commissioning and operation. Its kernel
records the identities at that boundary.

**Rhizomorph side.** `crates/kernel/src/lib.rs` in lusoris/rhizomorph (merged
in its pull request 38 on 2026-11-23, read at commit 555363e1b4a0) defines
`Revision(NonZeroU32)`, `AssetId(pub u32)`, `ModelId(pub u32)` and
`RevisionIdentity<S>`, with aliases `AssetRevision` and `ModelRevision`. The
`no_std` kernel uses numbers. The host maps external names to them.

**amussis 0.2.0** (`Cargo.toml:18`). Rust paths below are relative to
`crates/amussis-decision/src` unless they name the Wasm module or tests.

- `ActionType` has five variants with tags 1 to 5. Deletion, escalation
  and system configuration have a Tier A floor (`risk.rs:41-54,64-83`).
- `Proposal` has public fields and denies unknown fields. `ProposalVersion`
  and `ProposalError` are non-exhaustive (`proposal.rs:59-61,68-70,93-113`).
  `ApprovalTicket` has private fields (`oversight.rs:177-184`).
- The pre-image embeds `CONTRACT_VERSION` (`ledger/mod.rs:641`).
  `read_anchor` checks it and rejects extra bytes (`ledger/anchor.rs:185-188`).
  JSONL has no version field (`ledger/jsonl.rs:20-52`).
- `cargo-semver-checks` compares the API with the last release tag
  (`.github/workflows/ci.yml:32-34`, `Makefile:11,302-304`). HISS-14 requires
  a `!` subject and a `Migration:` footer for a break (`AGENTS.md:34`).
- The decision crate depends on neither Rhizomorph nor Tornus
  (`crates/amussis-decision/Cargo.toml:23-32`).

## Decision

**D1. Own value type, no Rhizomorph dependency.** A new module
`crates/amussis-decision/src/revision.rs`, re-exported from the crate root,
defines `AssetRevision { asset: u32, revision: NonZeroU32 }`.

- `new(asset: u32, revision: u32) -> Result<AssetRevision, RevisionError>`
  refuses revision 0. `asset()` returns `u32`. `revision()` returns
  `NonZeroU32`.
- serde form is `{"asset": 7, "revision": 3}` with `deny_unknown_fields`.
  Revision 0 is refused on decode.
- It mirrors Rhizomorph's numbers. The host converts with
  `AssetId::as_u32()` and `Revision::get()`.

**D2. New action `ActionType::AssetRepair`.** Serde name `asset-repair`,
tag 6, minimum tier A, because a repair touches physical plant.

**D3. Exactly `asset-repair` carries a revision, end to end.**

- Use one fit check in `revision.rs` for proposals, intents, tickets,
  registry insertion and record sealing.
- `Proposal` gains `asset_revision: Option<AssetRevision>`. Its private
  `ProposalWire` keeps the kebab-case keys and rejects unknown fields. A
  missing or null `asset-revision` means `None`. The writer omits `None`,
  preserving canonical V1 bytes and decode of escaped spellings
  (`proposal.rs:93-96`, `tests/proposal_text.rs:77-83,115-119`).
  Derive `Deserialize` with `#[serde(try_from = "ProposalWire")]`. The
  conversion checks the fit, so `serde_json::from_str::<Proposal>` refuses
  a revisionless repair. `Proposal::decode` parses the wire struct after its
  size check and calls the same conversion, preserving the typed fit error
  as a new `ProposalError` variant (`proposal.rs:69-70,138-148,194-206`).
- `IntentSpec` gains the same field (`intent.rs:27`). `Proposal::spec()`
  copies it into the spec and `Proposal::from_spec()` copies it back
  (`proposal.rs:118-129,153-163`). `Proposal::intent()` calls
  `ActionIntent::new(self.spec())` (`proposal.rs:171-173`). The constructor
  (`intent.rs:63`) checks the fit and returns
  `IntentError::AssetRevisionMismatch` on failure. `IntentError` becomes
  `#[non_exhaustive]` (`intent.rs:11`).
  `ActionIntent::asset_revision()` exposes the validated value.
- `ApprovalTicket::new` takes an additional `Option<AssetRevision>` and
  returns `Result<Self, OversightError>` (`oversight.rs:189-204`). It refuses
  a repair without a revision and a non-repair with one, both with
  `OversightError::AssetRevisionMismatch`. The revision stays private and
  `asset_revision()` reads it (`oversight.rs:177-184`). The engine passes the
  intent's revision into construction and copies the intent or ticket value
  into action records (`engine.rs:682-694,797-801,870-874`).
- `PendingRegistry::insert` checks the fit independently. Either mismatch
  returns `RegistryError::AssetRevisionMismatch`. Success still returns
  `Ok(())` (`registry.rs:43-59,147-160`). The hold ID comes from sealing.

**Hold identity.** `HoldId` wraps the `Digest32` of the hold's sealed
`PendingApproval` record. Its pre-image includes the sequence number and
predecessor digest (`ledger/mod.rs:643-644,661-663,1137-1143`). Assuming
collision resistance, two pending records on one chain have distinct IDs.
A new chain also gives a different ID unless the entire pre-image matches.
`DecisionEngine::continue_from` creates an empty registry with
`PendingRegistry::with_bound` (`engine.rs:243-259`, `registry.rs:85-89`).
The digest needs no stored counter.

1. `open_ticket` inserts the ticket. Its request ID copies the intent ID
   (`engine.rs:661-666,682-694`).
2. `seal_and_release` calls `DecisionEngine::append`, which seals the
   pending record via `AuditLedger::append`. Both append methods return
   `Result<Digest32, LedgerError>` (`engine.rs:486-491,700-710`,
   `ledger/mod.rs:1114-1133`). Today the engine discards the digest.
3. `seal_and_release` binds that digest to the live ticket before returning
   an `InterceptorOutcome`. The new `PendingRegistry::bind_hold_id` takes
   the request ID, hold ID and time. It refuses unknown, decided, expired
   or already bound requests. Return the updated ticket in `RequireApproval`
   (`outcome.rs:127-128`, `oversight.rs:219-223`).
   `ApprovalTicket::hold_id()` returns `Option<HoldId>`, and construction
   starts it at `None`. Every ticket the engine returns carries an ID. A
   `PendingRegistry` a caller fills directly can return an unbound ticket
   (`registry.rs:147-160,189-194`). Nothing sealed that hold, so no vote
   can name it. Only repair votes require the ID.

A failed seal already releases the hold and blocks the action
(`engine.rs:634-644,711-717`). Do the same for the new hold if binding fails.
`decide` takes `&mut self` (`engine.rs:572-583`). No vote can intervene.
A caller of the engine never sees a hold without an ID.

**Votes.**

- Rust exports `DecisionEngine` (`engine.rs:191`, `lib.rs:187`). Wasm's
  `Engine` aliases it (`binding.rs:17-19`).
  `DecisionEngine::adjudicate` keeps the request-ID vote for non-repairs.
  On a held repair it returns `OversightError::ReviewedRevisionRequired`
  through `DecisionError::Oversight` (`engine.rs:733-738,755-760`,
  `error.rs:30-32`).
- `DecisionEngine::adjudicate_repair` takes the request ID, `HoldId`, panel,
  vote and reviewed `AssetRevision`. Both vote methods run one private path
  (`engine.rs:733-763`), so the new one cannot miss a guard of the old one.
  The path refuses with `SystemHalted` first while the latch is engaged,
  then reads the clock and halts if that fails. A halt leaves holds in the
  registry, so a matching repair vote must not pass it. The repair method
  adds only the two checks below. It looks up the live repair by request
  ID and checks the hold ID first. A wrong hold ID returns
  `OversightError::StaleVote`. So does a late vote for an expired hold whose
  request was opened again, even if asset and revision still match. A reviewed
  value that differs from the ticket's `asset_revision()` returns
  `OversightError::ReviewedRevisionMismatch`. That covers either wrong number,
  and a repair vote on a hold of another action, whose ticket has no revision.
  Each refusal leaves the live hold pending and seals no vote. A match
  proceeds through the deadline, panel and recording checks
  (`engine.rs:755-760,788-814`).

**Records.**

- `RecordSubject` gains `asset_revision: Option<AssetRevision>`
  (`ledger/mod.rs:341-348`). `RecordDraft::is_well_formed()` checks the fit
  for every subject, so a missing repair revision or a revision on another
  action fails sealing with `PreimageError::Shape` (`ledger/mod.rs:541-562`,
  `ledger/mod.rs:635-638`).
  For a repair it also refuses a recorded level whose tier is below
  `ActionType::minimum_tier()`. Today `fits_decision` judges the recorded
  level alone (`ledger/mod.rs:430-441`), so an `Approved` repair at Standard
  Tier C would need no checker and contradict D2. The other five actions
  keep their present check, so existing heads still continue.
- The field fits the memory budget with nothing to spare. Measured on x86-64
  with Rust 1.99.1 on 2026-12-17, an `AuditRecord` grows from 1016 to 1024
  bytes when the subject holds an `Option` of a `u32` and a `NonZeroU32`. Two
  copies of 4096 records are then 8,388,608 bytes, exactly
  `MAX_RETAINED_AUDIT_BYTES` (`lib.rs:140-147`,
  `tests/allocation_bounds.rs:172-187`). Any later field in the record needs
  its own decision on the budget or the window. The longest pre-image grows by
  16 bytes, from 454 to 470, below `MAX_PREIMAGE_BYTES` of 512 (`lib.rs:150`).
- In `RecordBody::canonical_preimage`, the byte after the timestamp is the
  status, followed by the action byte and two refusal-reason bytes
  (`ledger/mod.rs:635-651,724-737`). `read_anchor` currently skips all
  four together after reading the timestamp (`ledger/anchor.rs:42-44,176`).
  Retain all four for tag 6. For every other tag, retain the action only
  and read the latch as today.
- For action tag 6, append exactly two big-endian `u64` words after the
  principals, asset first and revision second. The reader consumes each word
  (`ledger/anchor.rs:153-156`) and checks its conversion to `u32`, refusing
  either value above `u32::MAX` and revision zero. Tag 6 requires a status
  that carries a subject (status tags 1 through 5, `ledger/mod.rs:305-314`).
  The framed intent and agent must both be nonempty UTF-8 and pass
  `IntentId::parse` and `AgentId::parse`, respectively
  (`identity.rs:79-85,109,139-141,172-176`). For tag 6, retain the names,
  level, maker and both checker fields now skipped (`ledger/anchor.rs:178-183`).
  Require principals that fit the status. Use the writer's
  `RecordDraft::is_well_formed`, which calls `RecordPrincipals::fits_decision`
  (`ledger/mod.rs:430-441,556-562,635-638`) and checks the repair's level.
  Then apply one closing rule to tag 6. Rebuild the `RecordBody` from the
  values read, encode it with `RecordBody::canonical_preimage` and refuse
  the head as `AnchorError::Malformed` unless the result equals the input
  byte for byte. A field with no value in its type ends the read, including
  an unknown reason tag. `BlockReason` gains a crate-private reader for its
  two tag bytes (`ledger/mod.rs:724-737`). The two checker fields are read
  by position: an empty first field with a filled second one is no
  `CheckerSet`, because the writer puts a sole checker first
  (`ledger/mod.rs:369-377`). The named refusals above follow from this rule,
  and it also covers any other spelling the writer cannot produce. Heads of
  tags 1 to 5 are not rebuilt, so every head read today stays readable.
  Every other action ends at the principals. Both layouts require end of
  input (`ledger/anchor.rs:188`) and use the existing `CONTRACT_VERSION`.
- `LedgerLine` gains an optional `asset_revision`, defaulted and omitted
  when absent. JSONL projects a sealed record for the operator. It omits
  the action type, so a parser cannot distinguish a stripped revision
  from a non-repair (`ledger/jsonl.rs:6-10,20-52,73-102,154-155`).

**D4. Version 0.3.0.** The new public field breaks Rust struct literals for
`RecordSubject`, `Proposal`, `IntentSpec` and `LedgerLine`
(`ledger/mod.rs:341`, `proposal.rs:96`, `intent.rs:27`, `ledger/jsonl.rs:20`).
New variants break exhaustive matches on `ActionType`, `IntentError`,
`OversightError` and `RegistryError` (`risk.rs:43`, `intent.rs:11`,
`oversight.rs:18`, `registry.rs:43`). Mark the intent and oversight errors
`#[non_exhaustive]`. Ticket construction gains a parameter, becomes fallible
and ceases to be a `const fn` (`oversight.rs:189-204`). Read the digest
from the ticket the engine returns via `hold_id()`. Registry insertion keeps
its signature (`registry.rs:147-151`). Ship with a `!` subject and a
`Migration:` footer.
Mark `ActionType` and `RecordSubject` `#[non_exhaustive]` and add
`RecordSubject::new` so later additions are append-only.

Ship the ninth Wasm function export with the Go loader. Raise the module's
`ABI_VERSION` and Go's `abiVersion` from 6 to 7
(`crates/amussis-decision-wasm/src/lib.rs:177`,
`bindings/go/decision/surface.go:15`). Add `amussis_adjudicate_repair`
with signature `(i32) -> i32` to `moduleExports` (`surface.go:38-49`).
Rebuild `bindings/go/decision/amussis_decision.wasm` for v7. The package
embeds those bytes, loads them, checks the exact export table and checks the
reported version (`decision.go:65-66,374,432-437,477-484`,
`surface.go:101-114`). A v7 loader refuses a v6 module and a v6 loader
refuses a v7 module.

The stored chain `testdata/v0.1.0-chain.hex` names the interface it was
written at, and its test stops when the loader speaks another one
(`released_test.go:140-145`). Keep that file unchanged. Its test then accepts
a fixed list of interfaces whose records this loader continues, 6 and 7, and
still compares every byte and continues from the head and from the halted
record (`released_test.go:165-187`). The 0.3.0 release adds a second file,
written by `TestWriteReleasedChain` on its tag, with a repair in it.

**Module interface 7.** Use the shared `INPUT` buffer at `amussis_input()`
(`abi.rs:114-126,214-229`). Today the outcome code drops the ticket
(`binding.rs:167-172,376-377`). For `RequireApproval`, `amussis_decide`
writes both IDs there. Go copies them into `Outcome` before the next call
(`outcome.go:102-110`, `decision.go:593-613`). Go's `Engine.AdjudicateRepair`
sends the existing adjudication prefix followed by 40 bytes to
`amussis_adjudicate_repair` (`len` is the total byte count)
(`decision.go:246-265`, `wire.rs:42-50,69-81,265-287`).

Offsets are in bytes. Request and checker lengths n and m are each 1 to 64
(`lib.rs:160`, `decision.go:143-148`). Use the identity alphabet
(`identity.rs:33-37`) and copy `Digest32::as_bytes()` unchanged
(`ledger/hash.rs:83,95-99`, `lib.rs:169`). The first checker starts at
k = 3+n. Advance k by 1+m per checker. Let p be k after the last checker.

| INPUT use | Offset | Bytes | Field and byte order |
| :--- | ---: | ---: | :--- |
| Held output | 0 | 1 | Request ID length n, u8 |
| Held output | 1 | n | Request ID, ASCII in text order |
| Held output | 1+n | 32 | Hold digest in stored byte order |
| Held total | | 33+n | 34 to 97 bytes |
| Other classes | | 0 | Host reads nothing |
| Repair input | 0 | 1 | Vote, u8 (1 approve, 2 reject) |
| Repair input | 1 | 1 | Request ID length n, u8 |
| Repair input | 2 | n | Request ID, ASCII in text order |
| Repair input | 2+n | 1 | Checker count, u8 (1 or 2) |
| Per checker | k | 1 | Checker ID length m, u8 |
| Per checker | k+1 | m | Checker ID, ASCII in text order |
| Repair input | p | 32 | Hold digest in stored byte order |
| Repair input | p+32 | 4 | Asset, little-endian u32 |
| Repair input | p+36 | 4 | Revision, little-endian u32 |
| Repair total | | p+40 | 46 to 237 bytes |

Require exactly the stated lengths. Refuse any malformed repair input,
including a short or long payload or revision zero, with
`Class::Refused` and `Refusal::Adjudication` (Go `RefusedAdjudication`,
`binding.rs:61-63,394-401`, `decision.go:581-590`). Apply this even past
buffer capacity, before the usual `TooLong` check (`abi.rs:275-279`).
Seal nothing on refusal. Leave the live hold pending.

A well-formed repair vote answers with the classes of `amussis_adjudicate`
(`binding.rs:383-413`): `Allow` or `Rejected` when it is recorded and
otherwise `NotAdjudicated` with a detail. Details 1 to 8 keep their meaning
(`binding.rs:70-92`). Interface 7 adds three, in Rust and Go alike:

| Detail | Rust `Unadjudicated` | Go | Engine error |
| ---: | :--- | :--- | :--- |
| 9 | `Stale` | `UnadjudicatedStale` | `StaleVote` |
| 10 | `RevisionMismatch` | `UnadjudicatedRevisionMismatch` | `ReviewedRevisionMismatch` |
| 11 | `RevisionRequired` | `UnadjudicatedRevisionRequired` | `ReviewedRevisionRequired` |

`amussis_adjudicate` answers 11 for a plain vote on a held repair. Go's
`validNotAdjudicated` accepts 1 to 11 (`outcome.go:214-219`). Without that
change Go would take a stale vote for a broken module and refuse every later
call (`decision.go:609-612`). The halt byte follows the present rule.

**D5. Model revisions are out of scope.** The exhaustive action set has no
Tornus design-release action (`risk.rs:43-54`). Revisit the upstream
`ModelRevision` alias when a proposal approves a design-model change.

**D6. Sequencing and tests.** Implement D1 to D4 after the Rhizomorph type.

- Accept revisions 1 and `u32::MAX` and refuse 0 in construction and decode.
- Give both `Proposal::decode` and `serde_json::from_str::<Proposal>` a
  revisionless repair and a non-repair with a revision. Both refuse each
  input (`proposal.rs:93-96,138-148`). Sealing refuses both record shapes
  (`ledger/mod.rs:635-638`).
- Call `ActionIntent::new` with a caller-built `IntentSpec` of each shape.
  Both return `IntentError::AssetRevisionMismatch` (`intent.rs:63`). The
  decode tests stop before the constructor and cannot cover it.
- Seal an `Approved` repair with a valid revision and a maker but no checker
  at Standard Tier C, then at Tier B. Sealing refuses both with
  `PreimageError::Shape`. Anchor reading refuses the same two heads, each
  with its own digest. Tier A with one separate checker seals and continues.
  Refuse the same way an `Approved` Annex III repair at Tier C and at Tier B
  with two valid checkers. Its vote is complete, so only the floor refuses
  it (`risk.rs:106-118`).
- Commit five whole record frames written by release 0.2.0, one for each
  action tag 1 to 5. A frame holds the pre-image, digest, key ID and
  signature, and `FrameParts::split` refuses one without the last two
  (`wire.rs:152-176`). The `FileDeletion` file records Standard
  Tier C, below the floor of its action. The present writer must produce the
  same pre-image for each, and `ChainAnchor` must continue each
  (`tests/chain_continuation.rs:286-306,329-343`). Go's `Continue` opens the
  same five frames through the bundled v7 module and appends the next linked
  record. The present Go test writes its head with the module under test
  (`bindings/go/decision/continue_test.go:184-198`), so it cannot notice a
  change made to writer and reader together.
- At `ApprovalTicket::new` and independently at `PendingRegistry::insert`,
  refuse a repair with no revision and `FileDeletion` with one. Supply the
  malformed tickets directly to the insertion tests.
- Match the ID of each ticket the engine returns to the sealed pending
  digest, including a non-repair. A ticket inserted into a standalone
  `PendingRegistry` reports `None` until it is bound. Refuse binding to
  unknown, decided, expired or bound requests. Fail sealing
  and assert that no ticket is returned or left pending.
- Extend `tests/registry_lifecycle.rs:38-64,70-88`. Refuse a plain vote on
  a repair. Decide a hold at revision 3, reopen its request at revision 4
  and refuse the delayed revision-3 vote. Separately, expire a hold and
  reopen the same request for the same asset and revision. Repeat across
  `continue_from` (`tests/chain_continuation.rs:405-427`). Assert distinct
  pending digests and hold IDs. Voting with the old ID must
  return `StaleVote`, leave the new hold pending and append no record. With
  the live ID, refuse a wrong asset or revision independently, then accept
  the matching vote (`engine.rs:755-760,792-801`).
- Hold a repair, halt the engine and cast the fully matching vote. It returns
  `SystemHalted`, seals no vote and leaves the hold. The engine that engaged a
  halt cannot release it (`engine.rs:416-427`), so continue the chain from the
  halted head and release there. The new registry is empty
  (`engine.rs:243-252`): the same vote returns `UnknownRequest`. Open the
  repair again. The old hold ID returns `StaleVote` and the new one is
  accepted. Run the halt and the release for a non-repair through `adjudicate`
  as well, where the vote on the reopened request is accepted.
- Send a repair vote to a held `FileDeletion` and expect
  `ReviewedRevisionMismatch`.
- Through Go, draw details 9, 10 and 11 in turn on one engine. The engine
  still answers after each, and after the third the matching vote is
  accepted. Detail 12 is still refused as no outcome of the module.
- Anchor tests extend `tests/chain_continuation.rs:511-513,528-532`. Accept a
  tag-6 head with both words. Accept a sealed `Halted` repair that carries
  `KillswitchEngaged` and its halt reason, and assert that the chain
  continues halted (`engine.rs:594-596`).
  Give each malformed head its own digest. Test each refusal separately for a
  missing word, an extra byte, revision zero, asset above `u32::MAX`, revision
  above `u32::MAX`, status `HaltEngaged`, status `HaltReleased`, and a
  trailing byte on a legacy action. Refuse an `Approved` tag-6 head with valid
  words, its own digest and empty intent and agent. Also refuse each malformed
  identifier with the other valid (`ledger/anchor.rs:178-183`,
  `identity.rs:40-58`). Refuse an `Approved` tag-6 head with valid names and
  words, empty principals and its own digest. Refuse one whose only checker
  stands in the second field, one with an unknown reason tag and one with an
  unknown second reason byte. Then change each byte of a valid tag-6 head in
  turn, each under its own digest. Every head that is still accepted must
  encode to exactly the bytes given. A v6-layout reader fixture must refuse
  the valid tag-6 head.
- Pass a digest with 32 distinct bytes from the module to Go and back.
  Compare every byte in each direction. Refuse repair payloads one byte
  short, one byte long, with revision zero, one byte above the `INPUT`
  capacity or with the length `u32::MAX`. All five return
  `Refusal::Adjudication`, while the same two oversized lengths still return
  `TooLong` from `amussis_adjudicate` (`adjudicate_test.go:342-347`). Check
  the refusal code, unchanged ledger and pending hold. Then accept the exact
  matching vote.
- Pin the last 16 bytes of a sealed repair pre-image as a literal for asset
  `0x01020304` and revision `0x05060708`: `00 00 00 00`, `01 02 03 04`,
  `00 00 00 00`, `05 06 07 08`. Test writer and anchor reader against it separately,
  so a swap of the two words on both sides cannot pass.
- Seal a repair whose intent, agent, maker and both checkers have 64 bytes
  each and continue from it. Through Go and the module, accept the vote of 237
  bytes with a 64-byte request ID and two 64-byte checkers. The prefix limit
  of 197 bytes (`wire.rs:78-81`) holds for the prefix alone.
- Cast the vote with the live hold ID and the matching revision exactly at the
  deadline. It returns `ApprovalExpired` and seals no vote
  (`engine.rs:756-758`). One second earlier it is accepted.
- Pin the 40 bytes that follow the last checker as a literal in the Rust and
  in the Go tests: the digest bytes 0 to 31, then asset `0x01020304` as
  `04 03 02 01` and revision `0x05060708` as `08 07 06 05`. The Go encoder must
  produce the literal and the Rust decoder must read it, each without the
  other, so two matching mistakes in byte order cannot pass.
- Round-trip a sealed repair through JSONL. Assert asset 7 and revision 3.
  Decode a pre-0.3.0 line to the same fields with no revision. Re-encode
  it byte for byte (`ledger/jsonl.rs:142-145,154-155`).

## Consequences

- **Positive**: An audit reader can recover the asset number and revision
  from the same pre-image that determines the digest (`ledger/mod.rs:661-663`).
- **Positive**: Existing heads still continue (`ledger/anchor.rs:168-188`).
  Existing V1 texts still decode and their canonical forms keep their bytes
  (`tests/proposal_text.rs:77-83,115-119`). Omitting an absent revision
  preserves existing JSONL output (`ledger/jsonl.rs:142-145`).
- **Positive**: After request ID reuse on one chain, a repair vote must
  match the live pending digest, asset and revision, even after continuation.
- **Negative**: Plain adjudication for non-repairs still votes by request ID.
  A delayed vote can decide a reopened request. Track that existing reuse
  window in a follow-up issue outside this ADR (`engine.rs:733-738,755-760`,
  `registry.rs:13-29`).
- **Negative**: Rust callers must update the struct literals, exhaustive
  matches and ticket constructor calls in D4.
- **Negative**: The host mapping can drift from Rhizomorph's types.
  No compile-time check ties them together.
- **Negative**: External pre-image readers must read both words for tag 6.
  Even a matched 0.2.0 loader and v6 module refuse to continue from a
  tag-6 head. The two words are trailing bytes to that reader
  (`binding.rs:335-336,470-477`, `ledger/anchor.rs:96-106,180-188`).
  Continue with 0.3.0 or roll back before the first repair record.
- **Negative**: `Proposal` is not made `#[non_exhaustive]` here, so its next
  new field is again a breaking change.
- **Negative**: The Tier A floor requires a checker even for a low-hazard
  repair. Standard Tier A requires one checker. Annex III requires two
  distinct checkers at every tier (`risk.rs:106-116`).

## Alternatives considered

- **Depend on the Rhizomorph kernel.** This couples releases for two integers.
- **Copy generic `RevisionIdentity<S>`.** A model variant adds unused API
  (D5). Removing it later would break that API (`AGENTS.md:34`).
- **Put the revision in `TargetResource` text.** The parser rejects empty,
  oversized or invalid text (`identity.rs:40-58,195-202`). Target text has no
  typed revision and the vote never carries it (`engine.rs:733-738`).
- **Derive the request ID from the intent ID and revision.** This would
  distinguish successive revisions of one intent (`engine.rs:682`), but the
  vote would still omit which asset and revision the checker reviewed
  (`engine.rs:733-738`).
- **Per-registry counter.** It restarts with the empty registry on
  continuation (`engine.rs:243-252`, `registry.rs:85-89`).
- **Record sequence alone.** Each new chain starts at sequence 1
  (`ledger/mod.rs:217,259-264`).
- **Bump `CONTRACT_VERSION`.** This would refuse every old head
  (`ledger/mod.rs:641`, `ledger/anchor.rs:185`).
- **Insert the revision before the principals.** Appending both words
  keeps the existing prefix intact (`ledger/mod.rs:649-652`).

## Open questions

- Must a repair approval also check that the revision is the asset's current
  one? The host would need to query it. The engine stores configuration,
  halt state, pending tickets, ledger and clock state. It holds no plant
  state (`engine.rs:191-208`), and the Wasm host effects are clock, signer
  and sink (`docs/index.md:30-31`).
- Is Tier A the right floor, or should the class come from the plant's own
  hazard rating?
