//! The call-depth bound (re-freeze R-6, ADR-142 amendment 8).
//!
//! Before it, recursion stopped where wasmtime's native stack check fired,
//! and that point belongs to the validator's binary: a call recursing to
//! between two binaries' limits applied on one and failed on the other. These
//! tests pin that a call now stops at a depth computed from the wasm alone,
//! and that the native check never gets there first, for every frame shape
//! measured, on Cranelift and Pulley. CI runs them on x86-64 Linux (nextest)
//! and aarch64 Linux (`vm-gas-aarch64`), which is the cross-binary part of the
//! claim; no CI job runs them on Windows. The `f64` call-result shapes were
//! red on both CI jobs (48% and 51% of the limit) until floats counted
//! `FLOAT_VALUES` (ADR-142 amendment 8, revised 2026-12-01).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::Write as _;

use maya_vm::config::MAX_STACK_BYTES;
use maya_vm::depth::{DEPTH_LIMIT_SLOTS, frame_slots, instrument_unbounded};
use maya_vm::host::MemoryState;
use maya_vm::runtime::Vm;
use maya_vm::{Tier, VmError};

const CONTRACT: [u8; 32] = [9u8; 32];
const GAS: u64 = 200_000_000;

/// One frame shape for `$down`: what it holds live across its recursive
/// call, so a native frame has to keep it.
#[derive(Clone, Copy, Debug)]
struct Shape {
    /// Locals, each set from a load.
    locals: usize,
    /// Loaded values left on the operand stack.
    stack: usize,
    /// Terms on the param computed (and stored) before the call and again
    /// after it: the wasm holds them in neither a local nor the operand
    /// stack, but Cranelift merges the two computations and keeps the first
    /// live across the call.
    cse: usize,
    /// Single-result calls (`$g`) whose results stay on the operand stack
    /// across the call, consumed after it by a 16-param `$sink`: the
    /// cheapest live value the count can see (its push and its height).
    results: usize,
    /// `f64` values instead of `i64`. Cranelift spills a float into a
    /// 16-byte slot (a vector register's size) where an `i64` takes 8.
    float: bool,
}

const fn shape(locals: usize, stack: usize, cse: usize, results: usize, float: bool) -> Shape {
    Shape {
        locals,
        stack,
        cse,
        results,
        float,
    }
}

/// `$down` recursing `depth` deep from `invoke` (exported for the native
/// probe). Each live value is a load or a call result: the compiler may not
/// move either past a call (the callee can store), so it cannot recompute
/// the value after the call instead of keeping it, as it does with
/// arithmetic on the param. Functions are `$down`, `invoke`, then the
/// helpers `$g` and `$sink`.
fn recursion(s: Shape, depth: u64) -> Vec<u8> {
    assert_eq!(s.results % 16, 0, "results are consumed sixteen at a time");
    let val = if s.float { "f64" } else { "i64" };
    let term = |i: usize| {
        if s.float {
            format!(
                "local.get 0 f64.convert_i64_s f64.const {} f64.mul ",
                1_000_003 + i
            )
        } else {
            format!("local.get 0 i64.const {} i64.mul ", 1_000_003 + i)
        }
    };
    let mut body = String::new();
    for i in 0..s.locals {
        write!(
            body,
            "i32.const 0 {val}.load offset={} local.set {} ",
            8 * i,
            i + 1
        )
        .unwrap();
    }
    for i in 0..s.stack {
        write!(
            body,
            "i32.const 0 {val}.load offset={} ",
            8 * (i + s.locals)
        )
        .unwrap();
    }
    for i in 0..s.cse {
        write!(body, "i32.const {} {}{val}.store ", 8 * i, term(i)).unwrap();
    }
    body += &"call $g ".repeat(s.results);
    body += "local.get 0 i64.eqz if (result i64) i64.const 0 else \
             local.get 0 i64.const 1 i64.sub call $down end ";
    let scratch = s.locals + 1;
    if s.results > 0 {
        // The recursion's result out of the way of the call results.
        write!(body, "local.set {scratch} ").unwrap();
        body += &"call $sink ".repeat(s.results / 16);
        write!(body, "local.get {scratch} ").unwrap();
    }
    let add = format!("{val}.add ");
    if s.float {
        body += "f64.convert_i64_s ";
    }
    body += &add.repeat(s.stack);
    for i in 0..s.cse {
        body += &term(i);
        body += &add;
    }
    for i in 0..s.locals {
        write!(body, "local.get {} {add}", i + 1).unwrap();
    }
    if s.float {
        body += "i64.reinterpret_f64 ";
    }
    let mut decl = format!(" {val}").repeat(s.locals);
    if s.results > 0 {
        decl += " i64";
    }
    let decl = if decl.is_empty() {
        decl
    } else {
        format!("(local{decl})")
    };
    let sink = format!(" {val}").repeat(16);
    wat::parse_str(format!(
        r#"(module (memory (export "memory") 1)
          (func $down (export "down") (param i64) (result i64) {decl} {body})
          (func (export "invoke") (param i32) (result i64)
            (drop (call $down (i64.const {depth}))) (i64.const 0))
          (func $g (result {val}) (i32.const 0) ({val}.load))
          (func $sink (param{sink})))"#
    ))
    .unwrap()
}

/// Frame shapes measured: `i64` and `f64` variants of locals, live operand
/// values and merged terms, and call results held across the call.
const SHAPES: &[Shape] = &[
    shape(0, 0, 0, 0, false),
    shape(16, 0, 0, 0, false),
    shape(256, 0, 0, 0, false),
    shape(1_000, 0, 0, 0, false),
    shape(0, 16, 0, 0, false),
    shape(0, 256, 0, 0, false),
    shape(0, 1_000, 0, 0, false),
    shape(100, 100, 0, 0, false),
    shape(0, 0, 16, 0, false),
    shape(0, 0, 64, 0, false),
    shape(0, 0, 256, 0, false),
    shape(0, 0, 1_000, 0, false),
    shape(16, 0, 0, 0, true),
    shape(256, 0, 0, 0, true),
    shape(1_000, 0, 0, 0, true),
    shape(0, 16, 0, 0, true),
    shape(0, 256, 0, 0, true),
    shape(0, 1_000, 0, 0, true),
    shape(0, 0, 64, 0, true),
    shape(0, 0, 1_000, 0, true),
    shape(0, 0, 0, 16, false),
    shape(0, 0, 0, 256, false),
    shape(0, 0, 0, 1_024, false),
    shape(0, 0, 0, 16, true),
    shape(0, 0, 0, 256, true),
    shape(0, 0, 0, 1_024, true),
];

/// The deepest `depth` the bound admits for this shape: `invoke`'s frame,
/// one `down` frame per level plus the last one (depth 0), and the heavier
/// helper the last one calls. `None` when not even depth 0 fits: a frame
/// that heavy (a thousand merged `f64` terms, since floats count
/// `FLOAT_VALUES`) traps on its first call.
fn admitted(s: Shape) -> Option<u64> {
    let slots = frame_slots(&recursion(s, 0)).unwrap();
    let (down, invoke) = (u64::from(slots[0]), u64::from(slots[1]));
    let helper = if s.results > 0 {
        u64::from(slots[2].max(slots[3]))
    } else {
        0
    };
    u64::from(DEPTH_LIMIT_SLOTS)
        .checked_sub(invoke + helper)
        .map(|left| left / down)
        .and_then(|frames| frames.checked_sub(1))
}

fn call(vm: &Vm, code: &[u8]) -> Result<u64, VmError> {
    vm.execute(code, CONTRACT, &[], GAS, MemoryState::at_height(7))
        .outcome
        .map(|o| o.gas_used)
}

fn vms() -> [(&'static str, Vm); 2] {
    [
        ("cranelift", Vm::new().unwrap()),
        ("pulley", Vm::with_tier(Tier::Pulley).unwrap()),
    ]
}

#[test]
fn a_recursion_stops_at_the_depth_the_wasm_names_on_every_tier() {
    for (tier, vm) in vms() {
        for &s in SHAPES {
            let shape = format!("{tier} {s:?}");
            let Some(deepest) = admitted(s) else {
                let first = call(&vm, &recursion(s, 0));
                let Err(VmError::Trap(text)) = first else {
                    panic!("{shape}: admits no depth, so depth 0 must trap, got {first:?}");
                };
                assert!(text.contains("unreachable"), "{shape}: {text}");
                continue;
            };
            call(&vm, &recursion(s, deepest))
                .unwrap_or_else(|e| panic!("{shape}: depth {deepest} must complete: {e}"));
            let past = call(&vm, &recursion(s, deepest + 1));
            let Err(VmError::Trap(text)) = past else {
                panic!("{shape}: depth {} must trap, got {past:?}", deepest + 1);
            };
            // The bound's own `unreachable`, not the native stack check,
            // which wasmtime reports as `call stack exhausted` (the trap
            // text on Linux CI; "stack overflow" is kept for other hosts).
            assert!(
                text.contains("unreachable")
                    && !text.contains("call stack exhausted")
                    && !text.contains("stack overflow"),
                "{shape}: {text}"
            );
        }
    }
}

#[test]
fn the_minimal_frame_admits_a_useful_depth() {
    // Not a consensus fact by itself, a usability floor: Rust contracts
    // recurse, and a bound that stopped at a few dozen frames would refuse
    // ordinary code.
    let minimal = admitted(SHAPES[0]).unwrap();
    assert!(minimal >= 1_000, "{minimal}");
}

/// The deepest recursion of `down` the engine for `tier` runs with the
/// rewrite applied but no limit (`instrument_unbounded`): where the native
/// stack check fires on this binary for the frames the bound really runs,
/// prologue and epilogue included. Pulley's interpreter stack is sized by
/// the same `max_wasm_stack`.
fn native_depth(tier: Tier, s: Shape) -> u64 {
    let (engine, _) = maya_vm::tier::tier_engine(tier).unwrap();
    let unbounded = instrument_unbounded(&recursion(s, 0)).unwrap();
    let module = wasmtime::Module::new(&engine, unbounded).unwrap();
    let runs = |depth: u64| {
        let mut store = wasmtime::Store::new(&engine, ());
        store.set_fuel(u64::MAX / 4).unwrap();
        let instance = wasmtime::Instance::new(&mut store, &module, &[]).unwrap();
        let down = instance
            .get_typed_func::<i64, i64>(&mut store, "down")
            .unwrap();
        match down.call(&mut store, i64::try_from(depth).unwrap()) {
            Ok(_) => true,
            Err(e) => {
                let trap = e.downcast_ref::<wasmtime::Trap>();
                assert_eq!(trap, Some(&wasmtime::Trap::StackOverflow), "{e:?}");
                false
            }
        }
    };
    let (mut lo, mut hi) = (0u64, 1u64 << 20);
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        if runs(mid) { lo = mid } else { hi = mid }
    }
    lo
}

#[test]
fn the_native_stack_check_is_never_reached_inside_the_bound() {
    // For each shape and tier, the native stack one bounded frame uses (the
    // native boundary spread over its frames) times the frames the bound
    // admits, plus one for `invoke`. That must stay under a third of
    // `max_wasm_stack` on every binary CI builds, so a binary with frames up
    // to three times this one's still traps on the bound first.
    let mut report = Vec::new();
    for tier in [Tier::Cranelift, Tier::Pulley] {
        for &s in SHAPES {
            let Some(admitted) = admitted(s) else {
                println!("{tier:?} {s:?}: admits no depth (traps on its first call)");
                continue;
            };
            let native = native_depth(tier, s);
            let per_frame = MAX_STACK_BYTES as u64 / (native + 1);
            let used = per_frame * (admitted + 2);
            let slots = frame_slots(&recursion(s, 0)).unwrap()[0];
            println!(
                "{tier:?} {s:?}: native depth {native}, {per_frame} B/frame, \
                 {slots} slots/frame, {} B/slot, admitted {}, {used} B at the bound ({}%)",
                per_frame / u64::from(slots),
                admitted,
                used * 100 / MAX_STACK_BYTES as u64
            );
            if used > MAX_STACK_BYTES as u64 / 3 {
                report.push(format!("{tier:?} {s:?}: {used} B at the bound"));
            }
        }
    }
    assert!(report.is_empty(), "{report:#?}");
}

/// Modules whose indices are out of range as deployed but would land on what
/// the rewrite adds: its counter global, its wrapper block types.
const OUT_OF_RANGE: &[(&str, &str)] = &[
    (
        "a global.set onto the counter",
        r#"(module (memory (export "memory") 1)
          (func $f (export "invoke") (param i32) (result i64)
            (global.set 0 (i32.const 0))
            (drop (call $f (i32.const 0)))
            (i64.const 0)))"#,
    ),
    (
        "an export of the counter",
        r#"(module (memory (export "memory") 1) (export "count" (global 0))
          (func (export "invoke") (param i32) (result i64) (i64.const 0)))"#,
    ),
    (
        "a block type onto a wrapper type",
        r#"(module (memory (export "memory") 1)
          (func (result i32 i32) (i32.const 1) (i32.const 2))
          (func (export "invoke") (param i32) (result i64)
            (block (type 2) (i32.const 1) (i32.const 2)) (drop) (drop) (i64.const 0)))"#,
    ),
];

#[test]
fn an_index_the_rewrite_would_satisfy_is_refused_at_deploy() {
    for (tier, vm) in vms() {
        for &(what, text) in OUT_OF_RANGE {
            let code = wat::parse_str(text).unwrap();
            let deployed = vm.validate(&code);
            assert!(
                matches!(deployed, Err(VmError::InvalidModule(_))),
                "{tier}: {what}: {deployed:?}"
            );
            let ran = call(&vm, &code);
            assert!(
                matches!(ran, Err(VmError::InvalidModule(_))),
                "{tier}: {what}: {ran:?}"
            );
        }
    }
}

#[test]
fn a_block_typed_by_an_index_past_63_deploys_and_runs() {
    // A type index is an s33 whose sign is bit 6 of its *last* byte: index
    // 70 encodes as `0xC6 0x00`. Red before: the shape scan and the rewrite
    // read bit 6 of the first byte as the sign and refused a valid module
    // that wasmparser accepts.
    let types = "(type (func))".repeat(70);
    let code = wat::parse_str(format!(
        r#"(module {types} (type $two (func (result i32 i32)))
          (memory (export "memory") 1)
          (func (export "invoke") (param i32) (result i64)
            (block (type $two) (i32.const 1) (i32.const 2)) (drop) (drop) (i64.const 0)))"#
    ))
    .unwrap();
    assert!(
        code.windows(3).any(|w| w == [0x02, 0xc6, 0x00]),
        "the block type is the two-byte index 70"
    );
    for (tier, vm) in vms() {
        vm.validate(&code)
            .unwrap_or_else(|e| panic!("{tier}: deploys: {e}"));
        call(&vm, &code).unwrap_or_else(|e| panic!("{tier}: runs: {e}"));
    }
}

#[test]
fn a_function_heavier_than_the_whole_budget_is_refused_at_deploy() {
    // Its entry alone passes the budget, so it traps at any depth: a path
    // through it would fail on every call. Refused where one deploy pays.
    // Three values counted per term: 11,500 terms weigh past 32,768.
    let body = "(drop (i64.add (local.get 1) (i64.const 1)))".repeat(11_500);
    let code = wat::parse_str(format!(
        r#"(module (memory (export "memory") 1)
          (func (export "invoke") (param i32) (result i64) (local i64) {body} (i64.const 0)))"#
    ))
    .unwrap();
    assert!(frame_slots(&code).unwrap()[0] > DEPTH_LIMIT_SLOTS);
    for (tier, vm) in vms() {
        let deployed = vm.validate(&code);
        assert!(
            matches!(
                deployed,
                Err(VmError::SizeLimit {
                    what: "function frame slots",
                    ..
                })
            ),
            "{tier}: {deployed:?}"
        );
    }
}
