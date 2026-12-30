<!--
SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
SPDX-License-Identifier: EUPL-1.2
-->

# Go binding

Use Amussis to check a proposed action before your program runs it. Start with
[one decision](https://github.com/plurano/amussis#go-binding), then choose the
host services and approval rules for your application.

This guide follows the repository checkout. Run the
[examples](https://github.com/plurano/amussis/blob/main/examples/go-consumer/example_test.go)
from the root of that checkout to see how a routine action runs and a
consequential action waits for approval.

```sh
(cd examples/go-consumer && go test -mod=readonly -v ./...)
```

## Configure the host

The package embeds the WebAssembly module and runs it in the process with
[wazero](https://github.com/tetratelabs/wazero): no cgo, no shared library and
no Rust toolchain for the consumer. The module has no access to the operating
system. It asks the host for three effects and nothing else, and the loader
refuses a module that imports anything beyond them:

| Effect | The host supplies | When it cannot deliver |
| :--- | :--- | :--- |
| `Clock` | Seconds since the Unix epoch. | The decision is blocked and the engine halts. |
| `Signer` | A signature over the SHA-256 digest of each record. | Blocked and halted; nothing unsigned reaches the sink. |
| `Sink` | Durable storage of each signed record, within a deadline. | Blocked and halted; the engine keeps no record the sink does not hold. |

No effect has a default. `New` refuses a missing one, and a module that imports
a host function the host does not hold fails to load. `Mode` is named by the
caller as well: `Compiled` (amd64 and arm64; `New` returns an error on any other
architecture) or `Interpreted` (no machine code of its own, about sixty times
as long per decision as `Compiled` on amd64, per `BenchmarkDecide`); the
package never picks one or falls back to the other. A module that traps, or an answer the
loader cannot read, yields a blocked outcome and an error, and the engine
answers blocked from then on.

## Resume an audit chain

The audit chain lives in the `Sink` and has no bound of its own: the module
keeps a window of 4,096 records in memory and drops it when it is full
(`TestTheChainRunsPastTheWindowAsOneChain`). A program that starts again does
not start a second chain. It hands the last record its sink stored to
`decision.Continue`, and the next record links onto it:

```go
engine, err := decision.Continue(ctx, config, decision.Continuation{Head: lastStored})
```

The module recomputes the digest of that record and reads the chain position
and the halt state out of its content; a record that does not hash to its
digest is refused with `decision.ErrHead`. A chain that ends halted continues
halted, so a restart is no release.

## Release a halt

A halt is a record of the chain and stands at a risk level: the level of the
action the engine had in hand when a fault halted it, and the highest level
where no action names one. `Continuation.Release` is the one release of a halt
the binding has. It names the person who releases and the checkers, and the
engine holds it to the approval rule it holds an action of that level to:

```go
from := decision.Continuation{
    Head:    lastStored,
    Release: &decision.Release{Releaser: "olga", Checkers: []string{"petra"}},
}
engine, err := decision.Continue(ctx, config, from)
```

| Level of the halt | Who releases it |
| :--- | :--- |
| Routine or material action, standard oversight | The releaser alone. |
| Consequential action, standard oversight | The releaser and one checker. |
| Any action under Annex III oversight, and a halt with no level of an action | The releaser and two distinct checkers. |

No checker is the releaser. The release is written into the chain as a record
of its own before the first decision, and a release that is refused writes
nothing and sets up no engine:

| Error | The release is refused because |
| :--- | :--- |
| `decision.ErrApproval` | a checker the level demands is missing, named twice, or is the releaser |
| `decision.ErrNotHalted` | the chain does not end halted |
| `decision.ErrCompromised` | the chain is halted as compromised; that halt is not released |
| `decision.ErrRelease` | a person is no identity of the engine, or more than two checkers are named |
| `decision.ErrReleaseFailed` | the clock, the signer or the sink did not deliver the release record |

The cases are replayed both ways in `bindings/go/decision/continue_test.go`
(`TestTheLowestLevelIsReleasedByOnePerson`,
`TestAReleaseWithoutTheNeededApprovalIsRefused`).

## Decide a pending approval

An action the engine holds (`RequireApproval`) is named by the `id` of its
proposal. The program brings the checkers' decision to the engine with
`Adjudicate`:

```go
outcome, err := engine.Adjudicate(ctx, decision.Adjudication{
    IntentID: "intent-0042",
    Vote:     decision.Approve,
    Checkers: []string{"carol"},
})
if outcome.Permits() {
    act() // approved: the held action runs
}
```

Who may approve is the program's decision. The engine holds the checkers it is
given to the approval rule of the action (one checker, or two distinct ones
under Annex III oversight, none of them the maker of the proposal) and writes
the vote into the chain. Only an approval permits:

| Outcome class | Meaning | Record of the vote |
| :--- | :--- | :--- |
| `Allowed` | The checkers approved; the held action may run. | the approval |
| `Rejected` | The checkers rejected the action. | the rejection |
| `NotAdjudicated` | The engine took no vote; `Detail` says why. | none |
| `Refused` | The adjudication cannot be read (`RefusedAdjudication`). | none |

| `Detail` of `NotAdjudicated` | The engine took no vote because |
| :--- | :--- |
| `UnadjudicatedUnknownRequest` | no action is held under the intent id |
| `UnadjudicatedAlreadyDecided` | the action was decided before |
| `UnadjudicatedExpired` | its approval window of 300 seconds has closed |
| `UnadjudicatedApproval` | the checkers do not satisfy the approval rule |
| `UnadjudicatedHalted` | the engine is halted |
| `UnadjudicatedClockUnavailable` | the clock could not be read; the engine halts |
| `UnadjudicatedUnrecorded` | the vote could not be signed or stored; the hold ends undecided and the engine halts |
| `UnadjudicatedEngine` | the engine refused for a reason this list does not name |

## Stop the engine

`Halt` is the operator stop. It names the risk level the halt stands at, which
is the level its release is held to:

```go
err := engine.Halt(ctx, operatorHash, decision.LevelConsequential)
```

The second argument is the person who halts, as the keyed hash the host knows
that person by. The record of the halt names that person where the call engaged
the halt or made it stricter; a call that changes nothing about a halt writes
no record (`TestTheRecordOfAHaltNamesThePersonWhoHalted`).

The engine permits nothing after `Halt`, whatever it returns. `nil` says the
halt is a record of the chain; `decision.ErrHaltUnrecorded` says the engine is
halted and the record could not be signed or stored. `decision.ErrHaltUnnamed`
says the engine is halted and the person is no identity: a halt is not refused
for the person it is called with, and its record then names nobody
(`TestAHaltByNoIdentityHaltsAndNamesNobody`). A `Level` that is none of
the six, the zero value included, halts at the highest level, and a second
halt never lowers the level a halt stands at
(`TestAHaltAtNoLevelStandsAtTheHighest`, `TestASecondHaltNeverLowersTheLevel`).

The cases that must not permit are replayed in
`bindings/go/decision/adjudicate_test.go`: a vote for an action that is not
held (`TestAnAdjudicationForAnActionThatIsNotHeldIsNotTaken`), a vote that
cannot be signed or stored
(`TestAVoteThatCannotBeSignedOrStoredIsNoVoteAndHalts`) and a halt that cannot
be recorded (`TestAHaltThatCannotBeRecordedIsStillAHalt`). The byte layout of
an adjudication and the outcome code are in the documentation of
`crates/amussis-decision-wasm/src/lib.rs` and `src/wire.rs`.

## Limits and supported platforms

- Actions an earlier engine held are not carried over a continuation and stay
  unreleased: an adjudication for one finds no held action.
- A running engine has no call that lifts a halt. A halt set with `Halt` is
  released as every halt is, by a continuation of the stored chain with a
  `Release` (`TestAnOperatorHaltIsReleasedWithTheApprovalOfItsLevel`).
- The head record is checked for integrity, not for origin. The module verifies
  no signature, and it cannot know that the record is the last one stored. A
  continuation from another record leaves two records with one sequence number
  in the store, which a walk over the store shows
  (`TestAContinuationFromAnotherRecordThanTheHeadShowsInTheStore`); the module
  does not prevent it.
- The record of a halt names the person whose call engaged it or made it
  stricter, and nobody else. A person who calls `Halt` on an engine that is
  halted already at that level or a stricter one is in no record; a host that
  has to show every such call keeps that itself. See
  [Identities in the audit chain](#identities-in-the-audit-chain).
- A chain written before interface version 5 is not continued: its records
  carry no identities, and a head record in that layout is refused
  (`a_head_in_the_layout_without_the_names_is_refused` in
  `crates/amussis-decision/tests/record_principals.rs`).
- A halt whose record never reached the sink (a signer or a sink that failed) is
  not in the stored chain, so a continuation from the stored head starts without
  it. The halted engine writes the halt with the next record the sink stores.
- The person of a halt whose record never reached the sink is kept in the
  running engine only. The next call of `Halt` writes the record owed with that
  person, whoever calls (`a_named_halt_record_that_failed_is_written_with_its_person`
  in `crates/amussis-decision/tests/halt_record.rs`). An engine that ends before
  that call takes the name with it: no record of the stored chain names that
  person for the halt.
- The binding has run on the three CI hosts only: Linux amd64, macOS arm64 and
  Windows amd64, both modes on each. The Linux host also runs it as linux/386,
  where `Interpreted` passes every test and `New` refuses `Compiled`. No other
  operating system or architecture has run it.

## Rebuild the WebAssembly module

The committed module is the build of the source beside it: `tools/wasm_module.py
check` rebuilds it with the machine's paths rewritten. On a Linux x86_64 host
one differing byte fails the check; a Windows or macOS host is held to the
comparison described below. After a change to the engine or the export crate,
run `python3 tools/wasm_module.py update` and commit the module with the
change.
Renovate heads receive the regenerated files as artifact `regenerated-<sha>`
from `.github/workflows/regenerate.yml`.
The module is the build of a Linux x86_64 host, and only such a host is held
to its exact bytes. A Windows or macOS host can build the same functions in
another order, so when its bytes differ the check runs
`tools/module-compare` (package `amussis-module-compare`), which compares the
two modules up to function order. A difference in code or data fails on every
host, with no exception. `update` is refused on both hosts.

The build rewrites every source directory of the module's library closure to
its forward-slash name with `--remap-path-prefix`. `rustc` replaces only a
prefix, so without that the rest of an embedded source path keeps a Windows
host's backslashes and the data section differs (issue #2, run 38863474754).

## Identities in the audit chain

A record that is about a person names that person, and the store keeps those
bytes for as long as it keeps the chain. What a host passes in as the maker of
a proposal, as a checker or as the person who halts or releases a halt is
therefore what its audit log holds. Pass a keyed hash, never a name.

| Record | Names | Shown by |
| :--- | :--- | :--- |
| A decision: passed, blocked or held | the maker of the proposal | `TestTheRecordOfADecisionNamesTheMaker` |
| A vote: approved or rejected | the maker and the checkers who cast it | `TestTheRecordOfAVoteNamesTheCheckers` |
| The release of a halt | the releaser and the checkers who approved | `TestTheRecordOfAReleaseNamesTheReleaserAndTheApprovers` |
| A halt a person called with `Halt` | that person, at the level the halt stands at | `TestTheRecordOfAHaltNamesThePersonWhoHalted` |
| A halt the engine engaged itself on a fault, and a halt by no identity | nobody | `TestAHaltByNoIdentityHaltsAndNamesNobody` |

The library does not hash and does not read an identity. It takes 1 to 64
bytes of letters, digits and `. - _ : @ /`, writes them into the record as
they came, and treats two persons as one exactly when their bytes are equal
(`TestAMakerAmongTheCheckersIsNotRecorded`). It cannot tell a pseudonym from a
name, so the rule is the host's to keep:

1. **A keyed hash of your own identifier.** HMAC-SHA-256 over the identifier
   your system knows the person by, in lower-case hexadecimal, is 64
   characters: the longest identity the engine takes
   (`TestAnIdentityOfSixtyFourBytesIsRecordedByteForByte`).
2. **Never an unkeyed hash.** Identifiers are few and guessable; a plain
   SHA-256 of one is undone by hashing the list of candidates.
3. **Every role, one key, one spelling.** Hash the maker, the checkers and the
   releaser the same way. Only then is one person one string of bytes, and
   only then does the engine see a maker who votes on the own proposal. The
   same hash once in upper and once in lower case is two persons to the engine.
4. **One key per log period.** Keep the key outside the store. To show who a
   record names, compute the hash of the candidate again and compare. When the
   key is destroyed, the records of that period name persons nobody can
   recover, and the chain verifies as before, because no byte of it changes.

```go
func identity(key []byte, id string) string {
    mac := hmac.New(sha256.New, key)
    mac.Write([]byte(id))
    return hex.EncodeToString(mac.Sum(nil))
}
```

Each record that names a person also states the risk level its approval rule
was asked at. A reader of the store holds a record to that rule with the
record alone: a vote or a release with fewer checkers than its level demands,
with the maker among the checkers or with one checker named twice has no
canonical content, and is refused when it is appended and when the chain is
verified (`a_record_without_the_identities_it_needs_is_refused` and
`a_maker_among_the_checkers_is_refused_by_byte_equality` in
`crates/amussis-decision/tests/record_principals.rs`). The largest record, a
vote of two checkers with every identity at 64 bytes, has a content of 454
bytes of the 512 a record may have
(`the_largest_record_fits_the_preimage_bound`).
