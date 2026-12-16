# 10. Contract gas — v0.4.0

Caps and prices for contract work (ADR-142). Reference: `crates/vm/src/gas.rs`
(prices), `crates/governance/src/params.rs` (cap parameters). Node:
`StateDB::call_contract`, `StateDB::deploy_contract`,
`state::vm_exec::admit_call_gas`, mempool admission. Vectors:
`spec/tests/vm_gas.json`, replayed by `crates/node/tests/vm_gas_tests.rs`.

Gas is wasmtime fuel. It is not billed in coin: it bounds how long one call and
one block may run. A call that runs out of gas fails, and a failing
transaction makes its block invalid (STF-8), so a block producer leaves it out;
the gas the producer spent finding that out stays counted (GAS-2).

- **GAS-1** A contract call whose `gas_limit` is above `min(vm.max_tx_gas, vm.max_block_gas)` makes its block invalid (`GasAboveCap`) and is refused at mempool admission, before its signature is checked.
- **GAS-2** A block's contract gas starts at 0. A call whose `gas_limit` is above `vm.max_block_gas` minus the block's contract gas so far makes its block invalid (`BlockGasExhausted`); a call that applies adds its `gas_used` to it. A deployment is held to the same rule twice: on its length price `deploy_fuel(len) = 50,000 + 450 × len` before its shape is scanned, then on its whole `cold_call_fuel` (GAS-3) before its module is compiled; it adds `cold_call_fuel`. Revealed sealed actions count against a budget of their own, `sealed_gas_budget = vm.max_block_gas / 4`, which starts at 0 when the block's revealed actions start (after every plaintext transaction), which they share in envelope-key order, and which stands in for `vm.max_block_gas` in GAS-1 and in this rule while they run; a revealed call or deployment that fails is consumed and adds the gas it used: a deployment 0 when its `deploy_fuel(len)` is refused (no scan ran), `deploy_fuel(len)` when its shape was scanned and GAS-3's shape bounds, the block cap or this rule then refused it, and its whole `cold_call_fuel` when it was admitted and then failed validation; a call whose `gas_limit` is below its GAS-3 price `50,000 + len`, where `len` is its module's length, when the call is warm or its `gas_limit` is below `deploy_fuel(len)` (the code was read; a cold call below `deploy_fuel(len)` is refused before its shape is scanned, whatever the shape), and `deploy_fuel(len)` when it is cold and its `gas_limit` reaches that (the code was read and its shape scanned before the refusal, or before a shape bound refused stored code); a call that ran, its failure gas (below); and 0 a call refused by GAS-1, GAS-2 or for naming no contract. A call's failure gas is the fuel it ran, its upfront price included, plus `6,000` for every page of the most memory it held (GAS-7), not capped at `gas_limit`: a call that ran out of gas reports `gas_limit` plus its pages. A call that overflowed the native stack reports `gas_limit + 6,000 × min(256, (gas_limit − upfront) / 6,000)`, whatever ran before the overflow: where the stack overflows depends on frame sizes, so on the validator's binary (ISA, operating system, compiler and profile), and the figure must not. GAS-10 stops every recursion before the native stack does, so this figure is a backstop no measured shape reaches (the vector `golden-endless-recursion-stops-on-the-depth-bound` traps on GAS-10). Block selection counts the contract transactions it tries the same way (GAS-9). A block's contract gas in all, plaintext and revealed together, is therefore at most `vm.max_block_gas + sealed_gas_budget` (1.25 × `vm.max_block_gas`), which is what every validator re-executes.
- **GAS-3** A call pays before its first instruction, cold for the first call to that contract in the block and warm for later ones, decided by the order of the block's calls, never by a cache. Warm: `50,000 + len`. Cold: `cold_call_fuel = 50,000 + 450 × len + 125,000 × functions + 170 × locals + 30,000 × controls + 8,000 × calls + 2,500 × arity + 30,000 × loop_arity`, where `len` is the module's byte length, `functions` its imported and defined functions, `locals` the locals its functions declare, `controls` its `block`, `loop`, `if`, `else`, `br`, `br_if`, `br_table` and `return` operators, `calls` its `call` and `call_indirect` operators, `arity` the values carried, summed over every defined function's own type, every `block` and `if` (0 for an empty block type, 1 for a single value type, params plus results for a type index) and every call (params plus results of the callee's type), and `loop_arity` the values every `loop` carries, counted the same way. A `gas_limit` below the price is out of gas. A module is refused at deployment, before it is compiled, when a function type names more than 16 params and results together, when one function declares more than 1,024 locals, holds more than 2,000 control operators or more than 10,000 calls, when it holds more than 10,000 functions, or when its `cold_call_fuel` is above 235,979,600 (the cold price of a 524,288-byte module with no shape); a deployment over that price is refused at mempool admission too, after its signature.
- **GAS-4** Every `env` host function charges 600 before its body, except: `storage_read` charges `5,000 + key_len`, and 95,000 more when the read is cold, before the lookup, and `value_len` after it, where a read is cold when it is the block's first read of that committed key: not a key the block's applied calls or this call wrote or read before; `storage_write` charges `5,000 + 240 × (key_len + value_len)` before reading either; `emit_event` charges `600 + topic_len + data_len` before copying; `host_verify_zkml_proof` charges its own `verification_fuel` instead (`crates/vm/src/zkml.rs`). Lengths are the call's arguments (unsigned). A size over `MAX_KEY_BYTES` (128), `MAX_VALUE_BYTES` (4,096), `MAX_EVENT_BYTES` (4,096) or `MAX_EVENT_TOPIC_BYTES` (256), a 65th event, a pointer out of bounds or a missing memory export ends the call at once with that error, before that host call is charged; a charge larger than the fuel left traps out of gas.
- **GAS-5** `vm.max_tx_gas` (parameter tag 17) and `vm.max_block_gas` (tag 18) start at 250,000,000 and move only by a governance proposal, within `[239,979,600, 300,000,000]`, checked when proposed, when executed and again when promoted. Both are block-validity rules (CON-17): a passed change is held under `g:pending:<tag>` and binds from `E + MIN_UPGRADE_LEAD_BLOCKS`, where `E` is its proposal's execution height, never at `E + 1`; a waiting value outside the range at promotion is deleted and never applied. The floor is `235,979,600 + 4,000,000`: every module GAS-3 lets deploy stays callable by a plaintext call. A revealed sealed call is capped by `min(vm.max_tx_gas, sealed_gas_budget)` instead (GAS-2), so a cold sealed call to a module whose `cold_call_fuel` is above `sealed_gas_budget` (62,500,000 at the default) never applies: a `gas_limit` above the budget is `GasAboveCap`, one within it is below the price (`OutOfGas`), and the envelope is consumed either way. It can apply only warm, after a plaintext call compiled the module in the same block.
- **GAS-6** Nothing is refunded: unused gas is never charged, and an overwrite or an empty write pays like any other write. *(positive only: no input is rejected by this rule)*
- **GAS-7** A call may hold at most `min(256, (gas_limit − upfront) / 6,000)` pages of linear memory, its initial pages included, where `upfront` is its GAS-3 price; asking for more ends the call (`MemoryLimit`). Once it returns it pays 6,000 for every page of the most it held; if that takes it past `gas_limit`, it ran out of gas, and its failure gas (GAS-2) is the whole sum, past `gas_limit`. Growth past the module's own declared maximum is refused by the engine and is never held.
- **GAS-9** Block selection (CON-12, CON-13). Under DAG-BFT every validator derives the block from the committed order with this selection (`StateDB::select_applicable`), so it is consensus, and its two constants, `BUILDER_GAS_CAPS = 2` and `BUILDER_GAS_SLACK = 1,536,000` (256 pages × 6,000), change only by a hard fork. A contract call or deployment the selection tries and that fails is left out, and what it counted (GAS-2) moves from the block's contract gas to a failed count of the selection's own, so the block's contract gas is exactly what its kept transactions count. A contract transaction is tried only while the block's contract gas, the failed count and its bound together stay within `2 × vm.max_block_gas + 1,536,000`: a call's bound is its `gas_limit`, a deployment's is what the block has left (`vm.max_block_gas` minus the block's contract gas), so no deployment is scanned to be bounded. One not tried is passed over and the ones after it are still considered. Once a contract transaction from a sender has failed after counting contract work (any GAS-2 charge but 0), that sender's later contract transactions in the selection are passed over; one refused before any contract work (a stale nonce, a replay) does not count. So a selection runs at most `2 × vm.max_block_gas + 3,072,000` of failed and applied contract work (the last trial may pass the budget by its memory), and the block it derives spends no more than `vm.max_block_gas` on plaintext transactions (GAS-2). A PoW producer builds with the same selection; there the choice is the producer's, and GAS-1 and GAS-2 alone decide whether the block is valid. A contract transaction whose trial fails because this validator's engine could not get memory from the operating system, for an instance, its linear memory or compiled code (`VmError::LocalFault`), has not failed: that is a fault of the validator, as a database fault is, and selection stops with it rather than leave the transaction out; a block that applies such a transaction is refused by the validator that faulted, never applied as a failed call.
- **GAS-10** Every defined function is compiled with a call-depth bound. Its frame weighs `8 + params + locals + height + values + 9` slots, where `locals` are the locals it declares, `height` the most operand-stack values its body can hold at once, counted over its operators in order: each pops and pushes the values its type names (a block, loop or if pushes its params on entry and leaves its results at its end; `else` returns to the block's entry height plus its params; `unreachable`, `br`, `br_table` and `return` drop to the innermost block's entry height; a pop never goes below it), and `values` the sum over its operators of: the values it pushes (a call, its results; a block, loop or if, its params plus its results); 3 more for `call_indirect`, every operator from `0x28` to `0x40` (loads, stores, `memory.size`, `memory.grow`), integer `div` and `rem` (`0x6d`-`0x70`, `0x7f`-`0x82`), `0x8b`-`0xbf` (float arithmetic and conversions) and every `0xfc` operator; and, for `local.set` and `local.tee`, the number of blocks open around it, the function counted. An `f32` or `f64` counts 4 wherever this weight counts a value: a param, a declared local, a value an operator pushes (a `local.get` or `local.tee` by its local's type, a `global.get` by its global's), a call's result, a block's param or result, and each join value of a `local.set` or `local.tee` of a float local; `select` counts 4 whatever its operands' type; `height` counts every value once. `values` bounds what the compiled frame can hold whatever the compiler merges or spills; the 9 are the bound's own operators. The deployed bytes are validated as a module before the rewrite, so an index past the module's own globals or types is refused (`InvalidModule`) rather than resolved to what the rewrite adds. On entry, before its body, a function adds its weight, capped at `32,769`, to the call's count, which starts at 0; if the count is then above `32,768` the call traps (`Trap`). On return it subtracts its weight. A deployment any of whose defined functions weighs more than `32,768` slots is refused at validation (`SizeLimit`, "function frame slots"; GAS-2 charges it as a failed validation): that function's entry alone passes the budget, so it could never run. A block type's type index is read as the s33 it is, its sign in its last byte, so an index of 64 or more (`0xC0 0x00` is 64) is accepted as wasm accepts it. The bookkeeping is metered as wasm: each function call costs 12 units of fuel more, and a `return` one more. So a recursion stops at a depth the module alone decides, never at the native stack: the vectors' frame (30 slots, its `invoke` 21) recurses 1,090 levels and traps at 1,091 (vectors `golden-recursion-1089-deep-below-the-depth-bound`, `-1090-deep-at-`, `-1091-deep-past-`); the same frame returning `f64` weighs 48 slots (its `invoke` 28), recurses 681 levels and traps at 682 (`golden-f64-recursion-681-deep-at-the-depth-bound`, `golden-f64-recursion-682-deep-past-the-depth-bound`). Reference: `crates/vm/src/depth.rs`.

## Gaps

- The prices are calibrated on one machine (ADR-142); a slower validator
  validates the same block more slowly, it does not validate it differently.
- No fee is paid per unit of gas; the fee market prices bytes (FEE-5).
- The contracts layer of the state root (ROOT-5) is no longer re-read and
  re-hashed from the database every block: the node keeps every entry's leaf
  between blocks (ADR-142 amendment 5), so a block pays for the entries it
  writes plus one pass over all leaves, and nothing when it writes none. That
  pass, and the memory for the leaves, still grow with total contract state,
  and nothing bounds that growth but the write price: contract state is not
  billed in coin (FEE-5). A ceiling or a per-byte state price is an economics
  decision, open (ADR-142, BACKLOG.md G2).
- A failing plaintext call is never included, so it pays no fee; GAS-2 bounds
  what failed calls cost a block's builder, not who pays for them (STF-8).
  One such call naming the cap no longer leaves the calls after it out
  (failed work has its own builder count; checked in the producer and the
  DAG-BFT paths over two blocks, ADR-142 amendment 4), but two from two funded senders
  fill GAS-9's selection budget and leave every contract call after them in the
  sub-DAG untried, every block, for nothing: **a genesis blocker** (ADR-142,
  BACKLOG.md). Closing it needs failed calls included with their fee and a
  nonce bump, a change to STF-8 and an economics decision.
- An envelope does not state its inner call's `gas_limit`, so a seal is
  accepted without a gas check and reveals share `sealed_gas_budget` in
  envelope-key order: one failing reveal naming the whole budget leaves the
  later sealed calls at its height consumed (`BlockGasExhausted`). Recorded in
  ADR-142 as open.
- Recursion: GAS-10 bounds call depth by the wasm alone. The native stack
  check (`max_wasm_stack`, 512 KiB) stays as a backstop that GAS-10 keeps
  out of reach: measured on x86-64 Windows over twelve integer shapes
  (`crates/vm/tests/depth_limit_tests.rs`, ADR-142 amendment 8), a native
  frame used at most 1.71 bytes a slot, and the deepest chain GAS-10 admits
  used at most 56,160 bytes, 11% of the limit. No per-slot byte figure bounds
  the budget by argument: Cranelift spills a float into a 16-byte slot, so the
  test now also measures `f64` locals, operand values and merged terms, and
  call results held across the recursion, on Cranelift and Pulley, with the
  rewrite applied; it fails if any shape passes a third of the limit. CI on
  x86-64 Linux first measured them with floats weighed as integers: frames
  holding `f64` call results reached 48% and 51% of the limit, alike on
  aarch64 Linux: each such result took 16 bytes of native frame where an
  `i64` takes 8. Floats now count 4 (above); the figures for that rule are
  in ADR-142 amendment 8, revised 2026-12-01. Not measured: many params,
  multi-value results, deep block nesting, and real contract corpora (the
  repository's two contracts weigh at most 1,117 slots a function). GAS-2's
  overflow figure is kept for a native overflow should one ever fire, and is
  pinned by a crate-internal test that runs an unbounded rewrite.
- Which engine failures are a validator's own (GAS-9) is decided by type:
  an `io::Error` or wasmtime's `OutOfMemory` in the error chain, which is how
  wasmtime 48 reports the operating system refusing a mapping. A local
  failure reported any other way would still be taken as the call's. The
  rule cannot be "anything but a trap": wasmtime refuses some modules at
  instantiation with a plain error that every validator produces alike.
- A module that declares a table fails every call: the resource limiter
  refuses every table, its initial size included, so `call_indirect` never
  runs. Alike on every validator, so not a split; recorded for the contract
  ABI (ADR-142 amendment 7).
- Code generation: on x86-64 every engine compiles at the x86-64-v2 level
  (SSE3 to SSE4.2, POPCNT, CMPXCHG16B; `maya_vm::config::ISA_FLAGS`), not the
  bare baseline, where float rounding is a call into the host's C runtime and
  `popcnt` a sequence; a CPU without the level is refused when the engine is
  built. Gas does not depend on it. Measured in ADR-142 amendment 7.
- Golden gas values were produced on x86-64 Windows; CI job `vm-gas-aarch64`
  replayed them on aarch64 and they held (PR #687, before its rebuild).
- Prices are measured on shapes, not proved: ADR-142 lists the shapes that
  were measured and the ones that were not.
