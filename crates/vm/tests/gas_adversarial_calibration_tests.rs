//! Compile and memory work in shapes built to be slow per byte, against
//! their price (ADR-142 review, 2026-11-14).
//!
//! `gas_price_calibration_tests.rs` measured three ordinary module shapes.
//! These are the adversarial ones: many tiny functions, many locals, deep
//! nesting, many branches, many imports, and fresh linear memory. Timing is
//! machine-dependent, so the timing test is `#[ignore]`d and prints; run it
//! with `cargo test -p maya-vm --test gas_adversarial_calibration_tests --
//! --ignored --nocapture --test-threads 1`. ADR-142 records the figures.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation
)]

use std::time::Instant;

use maya_vm::{MemoryState, Vm, gas};

const RUNS: usize = 3;

fn leb(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn section(id: u8, payload: &[u8], out: &mut Vec<u8>) {
    out.push(id);
    leb(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

/// A module of `functions` copies of one body (`locals` i64 locals, then
/// `body`, then `end`), optionally all exported, after `imports` imports of
/// `env.block_height`. Type 0 is `() -> ()`, type 1 `() -> i64`.
fn shape(imports: u32, functions: u32, locals: u32, body: &[u8], exported: bool) -> Vec<u8> {
    let mut out = b"\0asm\x01\0\0\0".to_vec();
    section(1, &[2, 0x60, 0, 0, 0x60, 0, 1, 0x7e], &mut out);
    if imports > 0 {
        let mut payload = Vec::new();
        leb(u64::from(imports), &mut payload);
        for _ in 0..imports {
            payload.extend([3, b'e', b'n', b'v', 12]);
            payload.extend(b"block_height");
            payload.extend([0, 1]);
        }
        section(2, &payload, &mut out);
    }
    let mut payload = Vec::new();
    leb(u64::from(functions), &mut payload);
    payload.extend(std::iter::repeat_n(0u8, functions as usize));
    section(3, &payload, &mut out);
    // One page of memory, so bodies with loads validate.
    section(5, &[1, 0x00, 0x01], &mut out);
    if exported {
        let mut payload = Vec::new();
        leb(u64::from(functions), &mut payload);
        for i in 0..functions {
            let name = format!("f{i}");
            leb(name.len() as u64, &mut payload);
            payload.extend(name.as_bytes());
            payload.push(0);
            leb(u64::from(imports + i), &mut payload);
        }
        section(7, &payload, &mut out);
    }
    let mut one = Vec::new();
    if locals == 0 {
        one.push(0);
    } else {
        one.push(1);
        leb(u64::from(locals), &mut one);
        one.push(0x7e);
    }
    one.extend_from_slice(body);
    one.push(0x0b);
    let mut payload = Vec::new();
    leb(u64::from(functions), &mut payload);
    for _ in 0..functions {
        leb(one.len() as u64, &mut payload);
        payload.extend(&one);
    }
    section(10, &payload, &mut out);
    out
}

fn nested_blocks(depth: usize) -> Vec<u8> {
    let mut body = [0x02, 0x40].repeat(depth);
    body.extend(std::iter::repeat_n(0x0b, depth));
    body
}

fn branches(count: usize) -> Vec<u8> {
    // i32.const 1; if; nop; end
    [0x41, 0x01, 0x04, 0x40, 0x01, 0x0b].repeat(count)
}

fn locals_in_a_loop(locals: u32, rounds: usize) -> Vec<u8> {
    let mut body = vec![0x03, 0x40];
    for _ in 0..rounds {
        for i in 0..locals {
            body.push(0x20);
            leb(u64::from(i), &mut body);
            body.push(0x21);
            leb(u64::from((i + 1) % locals), &mut body);
        }
    }
    body.push(0x0b);
    body
}

fn br_table(labels: usize) -> Vec<u8> {
    // block; i32.const 0; br_table 0 0 ... 0; end
    let mut body = vec![0x02, 0x40, 0x41, 0x00, 0x0e];
    leb(labels as u64, &mut body);
    body.extend(std::iter::repeat_n(0u8, labels + 1));
    body.push(0x0b);
    body
}

fn report_compile(label: &str, code: &[u8], functions: u64, locals: u64) {
    let mut best = f64::MAX;
    for _ in 0..RUNS {
        let vm = Vm::new().unwrap();
        let started = Instant::now();
        // Validation is the full compile; a refusal after it still paid it.
        let _ = vm.validate(code);
        best = best.min(started.elapsed().as_secs_f64());
    }
    let price = gas::call_fuel(code.len(), false);
    eprintln!(
        "ADV {label:<36} {:>8} B {functions:>6} fn {locals:>9} loc {:>10.3} ms {:>10.1} ns/B \
         price {price:>11} {:>8.3} ns/fuel {:>8.2} us/fn {:>7.2} ns/local",
        code.len(),
        best * 1e3,
        best * 1e9 / code.len() as f64,
        best * 1e9 / price as f64,
        best * 1e6 / functions.max(1) as f64,
        best * 1e9 / locals.max(1) as f64,
    );
}

#[test]
#[ignore = "timing; run with --ignored --nocapture and record the figures in ADR-142"]
fn calibrate_control_flow_scaling() {
    // How compile time grows with the control flow in one function, under
    // the deterministic configuration at two Cranelift optimisation levels.
    use wasmtime::{Engine, Module, OptLevel};
    let engines: Vec<(&str, Engine)> = [("speed", OptLevel::Speed), ("none", OptLevel::None)]
        .into_iter()
        .map(|(label, level)| {
            let mut config = maya_vm::config::deterministic_config().unwrap();
            config.cranelift_opt_level(level);
            (label, Engine::new(&config).unwrap())
        })
        .collect();
    let loops = |n: usize| [0x03, 0x40, 0x0b].repeat(n);
    let br_ifs = |n: usize| [0x02, 0x40, 0x41, 0x01, 0x0d, 0x00, 0x0b].repeat(n);
    // call 0 (the function itself; never executed, only compiled)
    let calls = |n: usize| [0x10, 0x00].repeat(n);
    // i32.const 0; i32.load; drop
    let loads = |n: usize| [0x41, 0x00, 0x28, 0x02, 0x00, 0x1a].repeat(n);
    let wide = std::env::var("ADV_WIDE").is_ok();
    let narrow: Vec<(&str, u32, Vec<u8>)> = vec![
        ("loops 1 x 100", 1, loops(100)),
        ("loops 1 x 250", 1, loops(250)),
        ("loops 1 x 500", 1, loops(500)),
        ("loops 1 x 1000", 1, loops(1_000)),
        ("loops 100 x 100", 100, loops(100)),
        ("loops 1000 x 10", 1_000, loops(10)),
        ("branches 1 x 250", 1, branches(250)),
        ("branches 1 x 500", 1, branches(500)),
        ("branches 1000 x 10", 1_000, branches(10)),
        ("br_if 1 x 500", 1, br_ifs(500)),
        ("br_if 100 x 100", 100, br_ifs(100)),
        ("calls 1 x 10000", 1, calls(10_000)),
        ("calls 100 x 1000", 100, calls(1_000)),
        ("loads 1 x 10000", 1, loads(10_000)),
    ];
    for (label, functions, body) in narrow {
        let code = shape(0, functions, 0, &body, false);
        let mut best = f64::MAX;
        for _ in 0..RUNS {
            let started = Instant::now();
            Module::new(&engines[0].1, &code).unwrap();
            best = best.min(started.elapsed().as_secs_f64());
        }
        eprintln!(
            "ADV per-fn {label:<24} {:>8} B {:>10.3} ms {:>10.1} ns/B",
            code.len(),
            best * 1e3,
            best * 1e9 / code.len() as f64,
        );
    }
    if !wide {
        return;
    }
    for (label, functions, body) in [
        ("branches 1 x 1000", 1u32, branches(1_000)),
        ("branches 1 x 2000", 1, branches(2_000)),
        ("branches 1 x 4000", 1, branches(4_000)),
        ("branches 1 x 8000", 1, branches(8_000)),
        ("branches 1 x 16000", 1, branches(16_000)),
        ("branches 16 x 1000", 16, branches(1_000)),
        ("branches 160 x 100", 160, branches(100)),
        ("br_if 1 x 8000", 1, br_ifs(8_000)),
        ("loops 1 x 8000", 1, loops(8_000)),
        ("nested blocks 1 x 1000", 1, nested_blocks(1_000)),
        ("nested blocks 1 x 4000", 1, nested_blocks(4_000)),
    ] {
        let code = shape(0, functions, 0, &body, false);
        for (level, engine) in &engines {
            let mut best = f64::MAX;
            for _ in 0..RUNS {
                let started = Instant::now();
                Module::new(engine, &code).unwrap();
                best = best.min(started.elapsed().as_secs_f64());
            }
            eprintln!(
                "ADV scaling {label:<24} opt {level:<5} {:>8} B {:>10.3} ms {:>10.1} ns/B",
                code.len(),
                best * 1e3,
                best * 1e9 / code.len() as f64,
            );
        }
    }
}

#[test]
#[ignore = "timing; run with --ignored --nocapture and record the figures in ADR-142"]
fn calibrate_adversarial_compile_shapes() {
    for (label, imports, functions, locals, body, exported) in [
        ("empty functions", 0, 20_000, 0, Vec::new(), false),
        ("empty functions, exported", 0, 10_000, 0, Vec::new(), true),
        ("imports", 10_000, 1, 0, Vec::new(), false),
        ("locals 2000 x 1024", 0, 2_000, 1_024, Vec::new(), false),
        ("locals 500 x 4096", 0, 500, 4_096, Vec::new(), false),
        ("locals 200 x 50000", 0, 200, 50_000, Vec::new(), false),
        (
            "1024 locals used in a loop",
            0,
            10,
            1_024,
            locals_in_a_loop(1_024, 4),
            false,
        ),
        (
            "nested blocks 1 x 10000",
            0,
            1,
            0,
            nested_blocks(10_000),
            false,
        ),
        (
            "nested blocks 100 x 2000",
            0,
            100,
            0,
            nested_blocks(2_000),
            false,
        ),
        ("branches 1 x 40000", 0, 1, 0, branches(40_000), false),
        ("br_table 1 x 200000", 0, 1, 0, br_table(200_000), false),
    ] {
        let code = shape(imports, functions, locals, &body, exported);
        report_compile(
            label,
            &code,
            u64::from(imports + functions),
            u64::from(functions) * u64::from(locals),
        );
    }
}

#[test]
#[ignore = "timing; run with --ignored --nocapture and record the figures in ADR-142"]
fn calibrate_fresh_memory_pages() {
    // Touch one byte in every 4 KiB of `pages` wasm pages: the page faults and
    // the zeroing the fuel meter does not see.
    let vm = Vm::new().unwrap();
    for (label, initial, grow) in [
        ("declared 256 pages", 256u32, 0u32),
        ("grown 1 -> 256", 1, 255),
    ] {
        let code = wat::parse_str(format!(
            r#"(module (memory (export "memory") {initial})
                (func (export "invoke") (param i32) (result i64)
                  (local $p i32)
                  (drop (memory.grow (i32.const {grow})))
                  (loop $l
                    (i32.store8 (local.get $p) (i32.const 1))
                    (local.set $p (i32.add (local.get $p) (i32.const 4096)))
                    (br_if $l (i32.lt_u (local.get $p) (i32.const 16777216))))
                  (i64.const 0)))"#
        ))
        .unwrap();
        let empty = wat::parse_str(format!(
            r#"(module (memory (export "memory") {initial})
                (func (export "invoke") (param i32) (result i64) (i64.const 0)))"#
        ))
        .unwrap();
        let mut best = (f64::MAX, f64::MAX);
        let mut used = (0, 0);
        for _ in 0..RUNS {
            for (slot, module) in [(0, &code), (1, &empty)] {
                let started = Instant::now();
                let outcome = vm
                    .execute(module, [1; 32], &[], 400_000_000, MemoryState::at_height(1))
                    .outcome
                    .expect("runs");
                let elapsed = started.elapsed().as_secs_f64();
                if slot == 0 {
                    best.0 = best.0.min(elapsed);
                    used.0 = outcome.gas_used;
                } else {
                    best.1 = best.1.min(elapsed);
                    used.1 = outcome.gas_used;
                }
            }
        }
        let pages = 256.0;
        eprintln!(
            "ADV memory {label:<20} touch {:>9.1} us gas {:>9}  empty {:>9.1} us gas {:>9}  \
             {:>8.2} us/page over empty, {:>7.2} ns/gas",
            best.0 * 1e6,
            used.0,
            best.1 * 1e6,
            used.1,
            (best.0 - best.1) * 1e6 / pages,
            best.0 * 1e9 / used.0.max(1) as f64,
        );
    }
}

/// `n` copies of `item`, space separated, for WAT.
fn times(item: &str, n: usize) -> String {
    vec![item; n].join(" ")
}

/// Modules at the multi-value limits, as WAT: `$tN` is
/// `[i32; N/2] -> [i32; N/2]` with `N` the most a type may name.
// One list of shapes, each next to its label; split up it stops being a list.
#[allow(clippy::too_many_lines)]
fn multi_value_shapes() -> Vec<(String, Vec<u8>)> {
    use maya_vm::shape::{MAX_CALLS_PER_FUNCTION, MAX_CONTROL_PER_FUNCTION, MAX_TYPE_ARITY};
    let half = MAX_TYPE_ARITY / 2;
    let types = format!(
        "(type $half (func (param {p}) (result {p}))) \
         (type $in (func (param {all}))) \
         (type $out (func (result {all})))",
        p = times("i32", half),
        all = times("i32", MAX_TYPE_ARITY),
    );
    let push = |n: usize| times("i32.const 1", n);
    let drop = |n: usize| times("drop", n);
    let most = MAX_CONTROL_PER_FUNCTION;
    let module = |functions: &str| {
        wat::parse_str(format!("(module {types} (memory 1) {functions})")).expect("valid WAT")
    };
    // Three copies of the function, or as many as one deployable module holds.
    let three = |body: String| {
        (1..=3)
            .rev()
            .map(|n| module(&times(&format!("(func {body})"), n)))
            .find(|code| gas::cold_call_fuel(code).is_ok_and(|p| p <= gas::MAX_COLD_CALL_FUEL))
            .unwrap_or_else(|| module(&format!("(func {body})")))
    };
    let mut out = vec![
        (
            format!("blocks [{half}]->[{half}] x {most}, 3 fns"),
            three(format!(
                "{} {} {}",
                push(half),
                times("block (type $half) end", most),
                drop(half)
            )),
        ),
        (
            format!("loops [{half}]->[{half}] x {most}, 3 fns"),
            three(format!(
                "{} {} {}",
                push(half),
                times("loop (type $half) end", most),
                drop(half)
            )),
        ),
        (
            format!("ifs [{half}]->[{half}] x {}, 3 fns", most / 2),
            three(format!(
                "{} {} {}",
                push(half),
                times("i32.const 1 if (type $half) else end", most / 2),
                drop(half)
            )),
        ),
        (
            format!("blocks []->[{MAX_TYPE_ARITY}] x {most}, 3 fns"),
            three(times(
                &format!(
                    "block (type $out) {} end {}",
                    push(MAX_TYPE_ARITY),
                    drop(MAX_TYPE_ARITY)
                ),
                most,
            )),
        ),
        // What the typed-results row above is made of: the same values pushed
        // and dropped with no block (priced by bytes alone), and half as many
        // results per block. Attribution for ADR-142 amendment 3.
        (
            format!("{MAX_TYPE_ARITY} pushed, dropped x {most}, no block"),
            three(times(
                &format!("{} {}", push(MAX_TYPE_ARITY), drop(MAX_TYPE_ARITY)),
                most,
            )),
        ),
        (
            format!("blocks []->[{half}] x {most}, 3 fns"),
            three(times(
                &format!(
                    "block (result {}) {} end {}",
                    times("i32", half),
                    push(half),
                    drop(half)
                ),
                most,
            )),
        ),
        (
            format!("br_if carrying {half} x {}, 3 fns", most - 1),
            three(format!(
                "{} block (type $half) {} end {}",
                push(half),
                times("i32.const 1 br_if 0", most - 1),
                drop(half)
            )),
        ),
    ];
    // Calls carrying the most values: as many as one module can pay for,
    // up to the per-function bound, in as many functions as that takes.
    let carried = gas::CALL_OP_FUEL + MAX_TYPE_ARITY as u64 * gas::ARITY_FUEL;
    let affordable = usize::try_from(gas::MAX_COLD_CALL_FUEL * 9 / 10 / carried)
        .unwrap()
        .min(MAX_CALLS_PER_FUNCTION);
    let body = (0..half)
        .map(|i| format!("local.get {i}"))
        .collect::<Vec<_>>()
        .join(" ");
    // Typed loops: as many as one module can pay for at the loop price, up
    // to the per-function bound. Their compile time per value grows with
    // the loops in the function (ADR-142, "Multi-value").
    let per_loop = gas::CONTROL_FUEL + MAX_TYPE_ARITY as u64 * gas::LOOP_ARITY_FUEL;
    let loops = usize::try_from(gas::MAX_COLD_CALL_FUEL * 9 / 10 / per_loop)
        .unwrap()
        .min(most);
    let back_edged =
        usize::try_from(gas::MAX_COLD_CALL_FUEL * 9 / 10 / (per_loop + gas::CONTROL_FUEL))
            .unwrap()
            .min(most / 2);
    out.extend([
        (
            format!("loops [1]->[1] x {most}, 3 fns"),
            three(format!(
                "i32.const 1 {} drop",
                times("loop (param i32) (result i32) end", most)
            )),
        ),
        (
            format!("loops [{half}]->[{half}] x {loops}"),
            module(&format!(
                "(func {} {} {})",
                push(half),
                times("loop (type $half) end", loops),
                drop(half)
            )),
        ),
        (
            format!("loops [{half}]->[{half}] with a back edge x {back_edged}"),
            module(&format!(
                "(func {} {} {})",
                push(half),
                times("loop (type $half) i32.const 0 br_if 0 end", back_edged),
                drop(half)
            )),
        ),
        (
            format!("nested loops [{half}]->[{half}] x {loops}"),
            module(&format!(
                "(func {} {} {} {})",
                push(half),
                times("loop (type $half)", loops),
                times("end", loops),
                drop(half)
            )),
        ),
    ]);
    out.extend([
        (
            format!("calls [{half}]->[{half}] x {affordable}"),
            module(&format!(
                "(func $f (type $half) {body}) (func {} {} {})",
                push(half),
                times("call $f", affordable),
                drop(half)
            )),
        ),
        (
            format!("calls [{MAX_TYPE_ARITY}]->[] x {}", affordable * 3 / 4),
            module(&format!(
                "(func $f (type $in)) (func {})",
                times(
                    &format!("{} call $f", push(MAX_TYPE_ARITY)),
                    affordable * 3 / 4
                )
            )),
        ),
        (
            "br_table over 16 typed labels x 10000".to_string(),
            three(format!(
                "{} {} i32.const 0 br_table {} {}",
                push(half),
                times("block (type $half)", 16),
                (0..10_000)
                    .map(|i| (i % 16).to_string())
                    .collect::<Vec<_>>()
                    .join(" "),
                times("end", 16) + " " + &drop(half)
            )),
        ),
    ]);
    // Values held live across controls and calls: no type bounds how many
    // an operand stack holds.
    for live in [256usize, 2_048] {
        let hold = times("local.get 0", live);
        let release = drop(live);
        out.push((
            format!("{live} live across {MAX_CALLS_PER_FUNCTION} calls"),
            module(&format!(
                "(func $g) (func (local i64) {hold} {} {release})",
                times("call $g", MAX_CALLS_PER_FUNCTION)
            )),
        ));
        out.push((
            format!("{live} live across {} br_if", most / 2),
            module(&format!(
                "(func (local i64) {hold} {} {release})",
                times("block i32.const 1 br_if 0 end", most / 2)
            )),
        ));
    }
    out
}

/// Instantiation is priced by length on a warm call (`WARM_CODE_BYTE_FUEL`):
/// shapes whose instantiation scales with entries rather than bytes (PR #549
/// review, LOW). Prints warm-call time against its price.
#[test]
#[ignore = "timing; run in release with --ignored --nocapture and record the figures in ADR-142"]
fn calibrate_instantiation_shapes() {
    let invoke = r#"(memory (export "memory") 1) (func (export "invoke") (param i32) (result i64) (i64.const 0))"#;
    for (label, extra) in [
        ("empty", String::new()),
        (
            "100k immutable globals",
            times("(global i32 (i32.const 0))", 100_000),
        ),
        (
            "80k mutable globals",
            times("(global (mut i64) (i64.const 0))", 80_000),
        ),
        (
            "70k one-byte data segments",
            times("(data (i32.const 0) \"a\")", 70_000),
        ),
        (
            "1k passive 400 B data segments",
            times(&format!("(data \"{}\")", "a".repeat(400)), 1_000),
        ),
    ] {
        let code = wat::parse_str(format!("(module {invoke} {extra})")).expect("valid WAT");
        let vm = Vm::new().unwrap();
        let compiled = match vm.compile(&code) {
            Ok(compiled) => compiled,
            Err(error) => {
                eprintln!(
                    "ADV instantiate {label:<32} {:>8} B refused: {error}",
                    code.len()
                );
                continue;
            }
        };
        let price = compiled.call_fuel(true);
        let mut best = f64::MAX;
        for _ in 0..RUNS * 3 {
            let started = Instant::now();
            let execution = vm.execute_compiled(
                &compiled,
                true,
                [1; 32],
                &[],
                gas::MAX_COLD_CALL_FUEL,
                MemoryState::at_height(1),
            );
            best = best.min(started.elapsed().as_secs_f64());
            assert!(
                execution.outcome.is_ok(),
                "{label}: {:?}",
                execution.outcome
            );
        }
        eprintln!(
            "ADV instantiate {label:<32} {:>8} B {:>10.3} ms warm price {price:>10} {:>7.3} ns/fuel",
            code.len(),
            best * 1e3,
            best * 1e9 / price as f64,
        );
    }
}

/// The bound the timing test below holds every shape at the limits to:
/// nanoseconds of compile per unit of its price. The rule is about one; a
/// shared, loaded machine gets half again.
const MAX_NS_PER_FUEL: f64 = 1.5;

#[test]
#[ignore = "timing; run in release with --ignored --nocapture and record the figures in ADR-142"]
fn shapes_at_the_limits_compile_inside_their_price() {
    use maya_vm::shape::{MAX_CONTROL_PER_FUNCTION, MAX_LOCALS_PER_FUNCTION};
    let most = MAX_CONTROL_PER_FUNCTION;
    // As many exported functions as a deployable module can hold: each costs
    // its function price and about twenty bytes of export, type and body.
    let functions_affordable =
        u32::try_from(gas::MAX_COLD_CALL_FUEL / (gas::FUNCTION_FUEL + 20 * gas::CODE_BYTE_FUEL))
            .unwrap();
    let loops = |n: usize| [0x03, 0x40, 0x0b].repeat(n);
    let br_ifs = |n: usize| [0x02, 0x40, 0x41, 0x01, 0x0d, 0x00, 0x0b].repeat(n);
    let calls = |n: usize| [0x10, 0x00].repeat(n);
    let locals = u32::try_from(MAX_LOCALS_PER_FUNCTION).unwrap();
    let mut worst: f64 = 0.0;
    let mut time = |label: &str, code: &[u8]| {
        let price = gas::cold_call_fuel(code).expect("within the shape bounds");
        if price > gas::MAX_COLD_CALL_FUEL {
            // Refused at deployment before any compile: nothing to time.
            eprintln!("ADV at-limit {label:<40} price {price:>11} over the deploy price, refused");
            return;
        }
        let mut best = f64::MAX;
        for _ in 0..RUNS {
            let vm = Vm::new().unwrap();
            let started = Instant::now();
            // A refusal after the compile still paid for it; time it either way.
            let _ = vm.validate(code);
            best = best.min(started.elapsed().as_secs_f64());
        }
        let ns_per_fuel = best * 1e9 / price as f64;
        worst = worst.max(ns_per_fuel);
        eprintln!(
            "ADV at-limit {label:<40} {:>8} B {:>10.3} ms price {price:>11} {ns_per_fuel:>7.3} ns/fuel",
            code.len(),
            best * 1e3,
        );
    };
    // Multi-value (PR #549 review, CRITICAL): typed blocks and calls carrying
    // the most values a type may name, and values held live across controls
    // and calls, which no type bounds.
    for (label, code) in multi_value_shapes() {
        time(&label, &code);
    }
    for (label, functions, local_count, body, exported) in [
        (
            "empty functions, exported",
            functions_affordable,
            0,
            Vec::new(),
            true,
        ),
        ("max locals", 200, locals, Vec::new(), false),
        (
            "max locals, used in a loop",
            20,
            locals,
            locals_in_a_loop(locals, 1),
            false,
        ),
        ("ifs at the per-function cap", 3, 0, branches(most), false),
        ("loops at the per-function cap", 3, 0, loops(most), false),
        (
            "br_if at the per-function cap",
            3,
            0,
            br_ifs(most / 2),
            false,
        ),
        ("nested blocks at the cap", 3, 0, nested_blocks(most), false),
        (
            "calls at the per-function cap",
            1,
            0,
            calls(maya_vm::shape::MAX_CALLS_PER_FUNCTION),
            false,
        ),
        ("br_table", 1, 0, br_table(10_000), false),
        // The call-depth bound (re-freeze R-6) rewrites each `return` to a
        // `br` and adds a prologue and an epilogue to every function: the
        // shapes where the rewrite adds the most code per unit of price.
        (
            "returns at the per-function cap",
            3,
            0,
            [0x0f].repeat(most),
            false,
        ),
    ] {
        time(label, &shape(0, functions, local_count, &body, exported));
    }
    eprintln!("ADV at-limit worst {worst:.3} ns/fuel (bound {MAX_NS_PER_FUEL})");
    // Real compiled contracts, for scale: what their cold calls now cost
    // against what compiling them takes. `ADV_CONTRACTS` names a directory
    // of `.wasm` files (the repo's `target-contracts/.../release`).
    if let Ok(dir) = std::env::var("ADV_CONTRACTS") {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|e| e != "wasm") {
                continue;
            }
            let code = std::fs::read(&path).unwrap();
            let price = gas::cold_call_fuel(&code).unwrap();
            let mut best = f64::MAX;
            for _ in 0..RUNS {
                let vm = Vm::new().unwrap();
                let started = Instant::now();
                let _ = vm.validate(&code);
                best = best.min(started.elapsed().as_secs_f64());
            }
            eprintln!(
                "ADV contract {:<20} {:>8} B {:>10.3} ms price {price:>11} (length only {:>10}) {:>7.3} ns/fuel",
                path.file_name().unwrap().to_string_lossy(),
                code.len(),
                best * 1e3,
                gas::call_fuel(code.len(), false),
                best * 1e9 / price as f64,
            );
        }
    }
    // The dev profile keeps debug assertions on in Cranelift, which multiply
    // its compile time; validators run release builds, so only those assert.
    if !cfg!(debug_assertions) {
        assert!(worst <= MAX_NS_PER_FUEL, "worst {worst:.3} ns/fuel");
    }
}

/// A module of `functions` bodies, each declaring `locals` locals as one
/// entry apiece (the most local-declaration bytes a body can hold).
fn one_entry_per_local(functions: u32, locals: u32) -> Vec<u8> {
    let mut decls = Vec::new();
    leb(u64::from(locals), &mut decls);
    for _ in 0..locals {
        decls.extend([1, 0x7e]);
    }
    let mut out = b"\0asm\x01\0\0\0".to_vec();
    section(1, &[1, 0x60, 0, 0], &mut out);
    let mut payload = Vec::new();
    leb(u64::from(functions), &mut payload);
    payload.extend(std::iter::repeat_n(0u8, functions as usize));
    section(3, &payload, &mut out);
    let mut payload = Vec::new();
    leb(u64::from(functions), &mut payload);
    for _ in 0..functions {
        leb(decls.len() as u64 + 1, &mut payload);
        payload.extend(&decls);
        payload.push(0x0b);
    }
    section(10, &payload, &mut out);
    out
}

#[test]
#[ignore = "timing; run in release with --ignored --nocapture and record the figures in ADR-142"]
fn calibrate_the_shape_scan_of_a_refused_cold_call() {
    // 09 R-5: a cold call whose `gas_limit` reaches `deploy_fuel(len)` but not
    // its whole price is refused after the shape scan. This times the scan
    // alone on near-maximum modules built to be slow per byte, against
    // `deploy_fuel(len)` (what such a refusal counts) and against
    // `CALL_BASE_FUEL + len` (what it counted before).
    let room = maya_vm::config::MAX_MODULE_BYTES - 64;
    let shapes: Vec<(&str, Vec<u8>)> = vec![
        ("one body of nop", shape(0, 1, 0, &vec![0x01; room], false)),
        (
            "one body of i32.const 0; drop",
            shape(0, 1, 0, &[0x41, 0x00, 0x1a].repeat(room / 3), false),
        ),
        (
            "one br_table, all labels",
            shape(0, 1, 0, &br_table(room - 16), false),
        ),
        ("one local entry per local", one_entry_per_local(250, 1_024)),
        ("10,000 empty functions", shape(0, 10_000, 0, &[], false)),
    ];
    let mut worst: f64 = 0.0;
    for (label, code) in &shapes {
        assert!(code.len() <= maya_vm::config::MAX_MODULE_BYTES, "{label}");
        let expected = maya_vm::shape::scan(code).expect("within the shape bounds");
        let mut best = f64::MAX;
        for _ in 0..RUNS * 10 {
            let started = Instant::now();
            let scanned = maya_vm::shape::scan(code).unwrap();
            best = best.min(started.elapsed().as_secs_f64());
            assert_eq!(scanned, expected);
        }
        let before = gas::priced(gas::CALL_BASE_FUEL, 1, code.len() as u64);
        let length = gas::deploy_fuel(code.len());
        let per_length = best * 1e9 / length as f64;
        worst = worst.max(per_length);
        eprintln!(
            "SCAN {label:<32} {:>7} B {:>9.3} us {:>6.3} ns/B {:>6.3} ns per unit of 50,000 + len \
             {per_length:>7.4} ns per unit of deploy_fuel",
            code.len(),
            best * 1e6,
            best * 1e9 / code.len() as f64,
            best * 1e9 / before as f64,
        );
    }
    eprintln!("SCAN worst {worst:.4} ns per unit of deploy_fuel(len)");
    if !cfg!(debug_assertions) {
        assert!(worst <= MAX_NS_PER_FUEL, "worst {worst:.4} ns/fuel");
    }
}
