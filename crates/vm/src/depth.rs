//! A call-depth bound that is the same on every validator (re-freeze R-6).
//!
//! Without it, the only thing that stops recursion is wasmtime's native
//! stack check (`max_wasm_stack`). Where that fires is a byte count over
//! native frames, and frame sizes belong to the binary: its target triple,
//! its ABI and the host frames between guest frames. Measured on one CPU, the
//! deepest completing recursion of one shape was 10,915 in a Windows release
//! build and 10,919 in a Linux one (ADR-142 amendment 6), so a call recursing
//! to a depth between the two applied on one validator and failed on the
//! other: two state roots for one block.
//!
//! So every module is rewritten before it compiles, as the stack limiter in
//! parity's `wasm-instrument` does for Substrate's contracts pallet: a
//! mutable `i32` global counts the *slots* every live guest frame may hold,
//! and a function whose entry would pass [`DEPTH_LIMIT_SLOTS`] traps with
//! `unreachable` before its body runs. The count is a function of the wasm
//! alone, so every binary traps at the same call.
//!
//! A frame's slots are an upper bound on the values its native frame can
//! hold, counted from the wasm: [`FRAME_SLOTS`], its params, its declared
//! locals, the most operand-stack values its body can hold at once, and
//! every value its operators produce. The last term is what makes it a bound
//! on the compiled code rather than on the wasm: Cranelift merges equal pure
//! computations (one before a call and one after it become a single value
//! kept live across the call), and its register allocator may give every
//! value its own spill slot, so a frame can hold any value the body ever
//! computes, whether or not the wasm names it. The count adds
//! [`INTERNAL_VALUES`] for each operator lowered to more than one value
//! (address and bounds computations, divide checks, NaN canonicalisation),
//! one per open block for each `local.set`/`local.tee` (the block parameters
//! SSA construction may add at the joins it reaches), and
//! [`REWRITE_VALUES`] for the bound's own operators. The budget is chosen so
//! that the deepest chain of frames it admits stays far inside
//! `max_wasm_stack` for every frame shape measured
//! (`tests/depth_limit_tests.rs`, ADR-142 amendment 8, revised 2026-11-24).
//!
//! The deployed bytes are validated before the rewrite ([`compile`]): the
//! rewrite adds a global and block types, so an index one past the module's
//! own would otherwise become valid and point at them.
//!
//! What the rewrite does to each defined function:
//!
//! ```text
//! <locals>                      unchanged
//! depth += slots(f)             global.get, i32.const, i32.add, global.set
//! if depth > LIMIT: trap        global.get, i32.const, i32.gt_u, if, unreachable, end
//! block (result f's results)    so a branch to the function label lands here
//!   <body>                      `return` becomes `br` to this block
//! end
//! depth -= slots(f)             global.get, i32.const, i32.sub, global.set
//! end
//! ```
//!
//! A trap leaves the count wrong, which does not matter: a trapped call's
//! instance is never entered again. The added operators are metered like any
//! other, so every call pays 12 units of fuel for its own bookkeeping
//! (ADR-142 amendment 8 records the gas vectors this moved).

use crate::error::{Result, VmError};

/// Slots every guest frame may hold at once, over the whole call chain.
///
/// A slot stands for one counted value. Not every value is 8 bytes when
/// spilled: Cranelift (0.135) spills a float into a 16-byte slot, a vector
/// register's size, on x86-64 and aarch64, so no per-slot byte figure bounds
/// the budget by itself. What bounds it is measurement: the deepest chain the
/// budget admits, for each frame shape in `tests/depth_limit_tests.rs`
/// (integer and float values, call results, merged terms) on Cranelift and
/// Pulley, with the rewrite applied, must stay under a third of
/// `max_wasm_stack`; most counted values are never spilled. The figures are
/// in ADR-142 amendment 8.
pub const DEPTH_LIMIT_SLOTS: u32 = 32_768;

/// Slots charged to every frame before its params, locals and operand
/// stack: the return address, the saved frame pointer, callee-saved
/// registers and the frame's fixed spill area.
pub const FRAME_SLOTS: u32 = 8;

/// Values an operator lowered to more than one value may add beyond its
/// result: an address extension, an address sum and a bounds or divisor
/// check, or NaN canonicalisation's compare, constant and select.
pub const INTERNAL_VALUES: u64 = 3;

/// What an `f32` or `f64` value counts where an integer value counts one: as
/// a param, a declared local, a value an operator pushes, a call's result, a
/// block's param or result, and a `local.set`'s join value. Measured
/// (ADR-142 amendment 8, revised 2026-12-01), Cranelift kept each `f64` call
/// result held across the recursion in 16 bytes of native frame on x86-64
/// Linux, aarch64 Linux and x86-64 Windows, where an `i64` one takes 8 bytes
/// for its 2 counted slots (operand height and value); counted 4, a float's
/// bytes a slot stay below the integer's. `select` is untyped in the walk and
/// always counts as a float.
pub const FLOAT_VALUES: u64 = 4;

/// Values the bound's own operators produce: three in each of the two
/// prologue sums and three in the epilogue.
pub const REWRITE_VALUES: u64 = 9;

/// Fuel the bound's own operators cost each function call: eight in the
/// prologue (the `if` counts, `unreachable` never runs) and four in the
/// epilogue; `block` and `end` are free. A `return` rewritten to `br` costs
/// one unit more than it did.
pub const BOOKKEEPING_FUEL: u64 = 12;

/// Bumped whenever the rewrite changes, so a cached module compiled under an
/// older rewrite is never served (`crate::config::config_digest`).
pub const REWRITE_VERSION: &[u8] = b"maya-depth-v3";

/// `wasm` compiled as it runs: validated as deployed, then rewritten with the
/// bound. Every path that deploys or runs a contract compiles through here.
///
/// # Errors
///
/// As `Module::new` ([`VmError::from_compile`]), or [`instrument`]'s.
pub(crate) fn compile(engine: &wasmtime::Engine, wasm: &[u8]) -> Result<wasmtime::Module> {
    // Before the rewrite, not after: an index past the module's own globals
    // or types names the counter or a wrapper type once they are added.
    wasmtime::Module::validate(engine, wasm).map_err(|e| VmError::from_compile(&e))?;
    let bounded = instrument(wasm)?;
    wasmtime::Module::new(engine, &bounded).map_err(|e| VmError::from_compile(&e))
}

/// `wasm` with the depth bound applied to every defined function.
///
/// # Errors
///
/// [`VmError::InvalidModule`] for bytes that are not a module this VM's
/// features can express (the shape scan refuses the same modules first).
pub fn instrument(wasm: &[u8]) -> Result<Vec<u8>> {
    instrument_mapped(wasm).map(|(bounded, _)| bounded)
}

/// [`instrument`], with where each copied code byte came from. A wasm
/// backtrace of the rewritten module reports offsets into the *rewritten*
/// bytes (each body gains a prologue, sections grow), while a debugger maps
/// offsets through the *deployed* bytes' DWARF; [`OffsetMap::deployed`]
/// translates one into the other. Used by `Vm::execute_traced` only.
///
/// # Errors
///
/// As [`instrument`].
pub fn instrument_mapped(wasm: &[u8]) -> Result<(Vec<u8>, OffsetMap)> {
    rewrite(wasm, DEPTH_LIMIT_SLOTS)
}

/// [`instrument`] with a limit no chain reaches: the rewritten module's
/// frames, prologue and all, with nothing stopping a recursion but the
/// native stack check. For the calibration tests, which measure what the
/// bounded frames cost natively (`tests/depth_limit_tests.rs`); never a
/// module any VM path compiles.
///
/// # Errors
///
/// As [`instrument`].
#[doc(hidden)]
pub fn instrument_unbounded(wasm: &[u8]) -> Result<Vec<u8>> {
    rewrite(wasm, u32::MAX).map(|(bounded, _)| bounded)
}

fn rewrite(wasm: &[u8], limit: u32) -> Result<(Vec<u8>, OffsetMap)> {
    let module = Module::read(wasm)?;
    let Some(code) = module.code else {
        return Ok((wasm.to_vec(), OffsetMap::identity(wasm.len())));
    };
    let counter = module.imported_globals + module.defined_globals;
    let mut wrappers = WrapperTypes::new(module.types.len());
    let mut code_out = Vec::with_capacity(code.len() + code.len() / 4);
    // Code-section-relative until the section's place in the output is known.
    let mut runs = OffsetMap::default();
    let mut reader = Reader::new(code);
    let bodies = reader.u32()?;
    uleb(&mut code_out, u64::from(bodies));
    for index in 0..bodies {
        let ty = module.defined_type(index)?;
        let size = reader.u32()? as usize;
        let deployed_at = reader.at;
        let body = reader.take(size)?;
        let rewritten = rewrite_body(body, &module, ty, counter, limit, &mut wrappers)?;
        uleb(&mut code_out, rewritten.bytes.len() as u64);
        for &(at, from, len) in &rewritten.runs {
            runs.push(code_out.len() + at, deployed_at + from, len);
        }
        code_out.extend_from_slice(&rewritten.bytes);
    }
    let (bounded, code_at) = module.emit(wasm, &code_out, &wrappers);
    Ok((bounded, runs.shifted(code_at, module.code_at)))
}

/// Runs of bytes the rewrite copied unchanged, as `(rewritten, deployed,
/// len)` module offsets, ascending. Only function-body bytes are recorded:
/// what the rewrite inserted has no deployed offset, and a backtrace offset
/// is always one of a body's operators.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OffsetMap {
    runs: Vec<(usize, usize, usize)>,
}

impl OffsetMap {
    /// A module the rewrite returned unchanged.
    fn identity(len: usize) -> Self {
        Self {
            runs: vec![(0, 0, len)],
        }
    }

    /// The deployed module offset of a rewritten one, if that byte was
    /// copied from the deployed module.
    #[must_use]
    pub fn deployed(&self, rewritten: usize) -> Option<usize> {
        let after = self.runs.partition_point(|run| run.0 <= rewritten);
        let (at, from, len) = *self.runs.get(after.checked_sub(1)?)?;
        (rewritten - at < len).then(|| from + (rewritten - at))
    }

    fn push(&mut self, at: usize, from: usize, len: usize) {
        if len == 0 {
            return;
        }
        if let Some(last) = self.runs.last_mut()
            && last.0 + last.2 == at
            && last.1 + last.2 == from
        {
            last.2 += len;
            return;
        }
        self.runs.push((at, from, len));
    }

    fn shifted(self, at: usize, from: usize) -> Self {
        Self {
            runs: self
                .runs
                .into_iter()
                .map(|(a, f, len)| (a + at, f + from, len))
                .collect(),
        }
    }
}

/// Each defined function's frame slots, in order: what a call into it adds
/// to the count. Public for the calibration tests.
///
/// # Errors
///
/// As [`instrument`].
pub fn frame_slots(wasm: &[u8]) -> Result<Vec<u32>> {
    let module = Module::read(wasm)?;
    let Some(code) = module.code else {
        return Ok(Vec::new());
    };
    let mut reader = Reader::new(code);
    let mut out = Vec::new();
    for index in 0..reader.u32()? {
        let ty = module.defined_type(index)?;
        let size = reader.u32()? as usize;
        let mut body = Reader::new(reader.take(size)?);
        let func = &module.types[ty as usize];
        let locals = read_locals(&mut body, func)?;
        let counted = walk(&mut body, &module, ty, &locals, None)?;
        out.push(slots(func, &locals, counted));
    }
    Ok(out)
}

/// A function type: its param count, its param types and its result types.
struct FuncType {
    params: u32,
    param_types: Vec<u8>,
    results: Vec<u8>,
}

/// What the rewrite needs from a module, and where its sections are.
struct Module<'a> {
    types: Vec<FuncType>,
    /// The type of each function, imported then defined.
    functions: Vec<u32>,
    imported_functions: u32,
    imported_globals: u32,
    defined_globals: u32,
    /// The value type of each global, imported then defined.
    globals: Vec<u8>,
    /// Each section's id and bytes, in order.
    sections: Vec<(u8, &'a [u8])>,
    code: Option<&'a [u8]>,
    /// The code section payload's offset in the deployed module.
    code_at: usize,
}

impl<'a> Module<'a> {
    fn read(wasm: &'a [u8]) -> Result<Self> {
        let mut reader = Reader::new(wasm);
        if reader.take(8)? != b"\0asm\x01\0\0\0" {
            return Err(invalid("not a version 1 wasm module"));
        }
        let mut module = Module {
            types: Vec::new(),
            functions: Vec::new(),
            imported_functions: 0,
            imported_globals: 0,
            defined_globals: 0,
            globals: Vec::new(),
            sections: Vec::new(),
            code: None,
            code_at: 0,
        };
        while !reader.done() {
            let id = reader.byte()?;
            let size = reader.u32()? as usize;
            let at = reader.at;
            let payload = reader.take(size)?;
            module.sections.push((id, payload));
            let mut section = Reader::new(payload);
            match id {
                1 => module.types = read_types(&mut section)?,
                2 => module.read_imports(&mut section)?,
                3 => {
                    for _ in 0..section.u32()? {
                        module.functions.push(section.u32()?);
                    }
                }
                6 => module.read_globals(&mut section)?,
                10 => {
                    module.code = Some(payload);
                    module.code_at = at;
                }
                _ => {}
            }
        }
        Ok(module)
    }

    fn read_imports(&mut self, section: &mut Reader<'_>) -> Result<()> {
        for _ in 0..section.u32()? {
            section.name()?;
            section.name()?;
            match section.byte()? {
                0 => {
                    self.functions.push(section.u32()?);
                    self.imported_functions += 1;
                }
                1 => {
                    section.byte()?;
                    section.limits()?;
                }
                2 => section.limits()?,
                3 => {
                    self.globals.push(section.byte()?);
                    section.byte()?;
                    self.imported_globals += 1;
                }
                _ => return Err(invalid("unknown import kind")),
            }
        }
        Ok(())
    }

    /// Each defined global's value type. Its initialiser is a constant
    /// expression: with extended constants and reference types off, one
    /// `*.const` or `global.get`, then `end`.
    fn read_globals(&mut self, section: &mut Reader<'_>) -> Result<()> {
        self.defined_globals = section.u32()?;
        for _ in 0..self.defined_globals {
            self.globals.push(section.byte()?);
            section.byte()?;
            loop {
                match section.byte()? {
                    0x0b => break,
                    0x41 | 0x42 => section.leb()?,
                    0x43 => {
                        section.take(4)?;
                    }
                    0x44 => {
                        section.take(8)?;
                    }
                    0x23 => {
                        section.u32()?;
                    }
                    _ => return Err(invalid("constant outside the enabled proposals")),
                }
            }
        }
        Ok(())
    }

    /// Whether global `index` holds a float. An index out of range does
    /// not, and is refused when the module is validated.
    fn float_global(&self, index: u32) -> bool {
        self.globals
            .get(index as usize)
            .copied()
            .is_some_and(is_float)
    }

    fn defined_type(&self, index: u32) -> Result<u32> {
        let ty = index
            .checked_add(self.imported_functions)
            .and_then(|i| self.functions.get(i as usize))
            .copied()
            .ok_or_else(|| invalid("function index out of range"))?;
        self.func_type(ty).map(|_| ty)
    }

    fn func_type(&self, ty: u32) -> Result<&FuncType> {
        self.types
            .get(ty as usize)
            .ok_or_else(|| invalid("type index out of range"))
    }

    fn callee(&self, function: u32) -> Result<&FuncType> {
        let ty = *self
            .functions
            .get(function as usize)
            .ok_or_else(|| invalid("function index out of range"))?;
        self.func_type(ty)
    }

    /// The module again, with the wrapper types appended to the type
    /// section, the counter appended to (or a section for it inserted
    /// before) the globals, and the rewritten code; and where the code
    /// section's payload landed in it.
    fn emit(&self, wasm: &[u8], code: &[u8], wrappers: &WrapperTypes) -> (Vec<u8>, usize) {
        let mut code_at = 0;
        let mut out = Vec::with_capacity(wasm.len() + code.len());
        out.extend_from_slice(&wasm[..8]);
        let mut globals_written = false;
        for (id, payload) in &self.sections {
            if !globals_written && *id != 0 && order(*id) > order(6) {
                if self.defined_globals == 0 {
                    section(&mut out, 6, &counter_global(None));
                }
                globals_written = true;
            }
            match id {
                1 => section(&mut out, 1, &wrappers.append_to(payload)),
                6 => {
                    section(&mut out, 6, &counter_global(Some(payload)));
                    globals_written = true;
                }
                10 => {
                    section(&mut out, 10, code);
                    code_at = out.len() - code.len();
                }
                _ => section(&mut out, *id, payload),
            }
        }
        (out, code_at)
    }
}

/// Where a section sits in a module (the binary format fixes the order):
/// data count (12) comes after elements and before code.
fn order(id: u8) -> u8 {
    match id {
        12 => 10,
        10 | 11 => id + 1,
        _ => id,
    }
}

/// The global section with the counter (`mut i32 = 0`) appended.
fn counter_global(existing: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    let (count, rest) = match existing {
        Some(payload) => {
            let mut reader = Reader::new(payload);
            // Read by `Module::read` already, so it parses.
            let count = reader.u32().unwrap_or(0);
            (count, &payload[reader.at..])
        }
        None => (0, &[][..]),
    };
    uleb(&mut out, u64::from(count) + 1);
    out.extend_from_slice(rest);
    out.extend_from_slice(&[0x7f, 0x01, 0x41, 0x00, 0x0b]);
    out
}

/// Types `[] -> results` for wrapper blocks of functions with more than one
/// result, appended after the module's own types.
struct WrapperTypes {
    first: usize,
    added: Vec<Vec<u8>>,
}

impl WrapperTypes {
    fn new(first: usize) -> Self {
        Self {
            first,
            added: Vec::new(),
        }
    }

    /// The block type a wrapper returning `results` uses.
    fn block_type(&mut self, results: &[u8], out: &mut Vec<u8>) {
        match results {
            [] => out.push(0x40),
            [one] => out.push(*one),
            many => {
                let at = self
                    .added
                    .iter()
                    .position(|r| r == many)
                    .unwrap_or_else(|| {
                        self.added.push(many.to_vec());
                        self.added.len() - 1
                    });
                // A type index is an s33; non-negative, so its LEB is the
                // unsigned one as long as bit 6 of the last byte is clear,
                // which `sleb` guarantees.
                sleb(out, i64::try_from(self.first + at).unwrap_or(i64::MAX));
            }
        }
    }

    fn append_to(&self, payload: &[u8]) -> Vec<u8> {
        let mut reader = Reader::new(payload);
        let count = reader.u32().unwrap_or(0);
        let mut out = Vec::new();
        uleb(&mut out, u64::from(count) + self.added.len() as u64);
        out.extend_from_slice(&payload[reader.at..]);
        for results in &self.added {
            out.extend_from_slice(&[0x60, 0x00]);
            uleb(&mut out, results.len() as u64);
            out.extend_from_slice(results);
        }
        out
    }
}

fn read_types(section: &mut Reader<'_>) -> Result<Vec<FuncType>> {
    let mut types = Vec::new();
    for _ in 0..section.u32()? {
        if section.byte()? != 0x60 {
            return Err(invalid("type outside the enabled proposals"));
        }
        let params = section.u32()?;
        let param_types = section.take(params as usize)?.to_vec();
        let results = section.u32()? as usize;
        types.push(FuncType {
            params,
            param_types,
            results: section.take(results)?.to_vec(),
        });
    }
    Ok(types)
}

/// `f32` or `f64`.
fn is_float(ty: u8) -> bool {
    matches!(ty, 0x7c | 0x7d)
}

/// What a value of type `ty` counts ([`FLOAT_VALUES`]).
fn weight(ty: u8) -> u64 {
    if is_float(ty) { FLOAT_VALUES } else { 1 }
}

/// What the values of `types` count together.
fn weight_of(types: &[u8]) -> u64 {
    types
        .iter()
        .map(|&ty| weight(ty))
        .fold(0, u64::saturating_add)
}

/// A function's locals, params first, as runs of one type.
struct Locals {
    /// The index one past each run, ascending.
    ends: Vec<u64>,
    types: Vec<u8>,
    /// What the declared locals (not the params) count.
    declared: u64,
}

impl Locals {
    /// Whether local `index` holds a float. An index out of range does
    /// not, and is refused when the module is validated.
    fn float(&self, index: u32) -> bool {
        let run = self.ends.partition_point(|&end| end <= u64::from(index));
        self.types.get(run).copied().is_some_and(is_float)
    }
}

/// A function's locals, leaving `body` at the first operator.
fn read_locals(body: &mut Reader<'_>, func: &FuncType) -> Result<Locals> {
    let mut locals = Locals {
        ends: Vec::new(),
        types: Vec::new(),
        declared: 0,
    };
    let mut end = 0u64;
    for &ty in &func.param_types {
        end += 1;
        locals.ends.push(end);
        locals.types.push(ty);
    }
    for _ in 0..body.u32()? {
        let count = u64::from(body.u32()?);
        let ty = body.byte()?;
        end = end.saturating_add(count);
        locals.ends.push(end);
        locals.types.push(ty);
        locals.declared = locals
            .declared
            .saturating_add(count.saturating_mul(weight(ty)));
    }
    Ok(locals)
}

fn slots(ty: &FuncType, locals: &Locals, counted: Counted) -> u32 {
    let total = u64::from(FRAME_SLOTS)
        .saturating_add(weight_of(&ty.param_types))
        .saturating_add(locals.declared)
        .saturating_add(counted.height)
        .saturating_add(counted.values)
        .saturating_add(REWRITE_VALUES);
    u32::try_from(total).unwrap_or(u32::MAX)
}

/// A rewritten body, and the runs of it copied from the deployed body as
/// `(rewritten, deployed, len)` body-relative offsets.
struct Emitted {
    bytes: Vec<u8>,
    runs: Vec<(usize, usize, usize)>,
}

impl Emitted {
    fn copy(&mut self, from: &[u8], at: usize, end: usize) {
        self.runs.push((self.bytes.len(), at, end - at));
        self.bytes.extend_from_slice(&from[at..end]);
    }
}

fn rewrite_body(
    body: &[u8],
    module: &Module<'_>,
    ty: u32,
    counter: u32,
    limit: u32,
    wrappers: &mut WrapperTypes,
) -> Result<Emitted> {
    let mut reader = Reader::new(body);
    let func = module.func_type(ty)?;
    let locals = read_locals(&mut reader, func)?;
    let operators_at = reader.at;
    let counted = walk(&mut reader.clone(), module, ty, &locals, None)?;
    // Past the limit the entry traps anyway; capped so the immediate and
    // the counter stay far inside i32.
    let weight = slots(func, &locals, counted).min(DEPTH_LIMIT_SLOTS + 1);

    let mut emitted = Emitted {
        bytes: Vec::with_capacity(body.len() + 48),
        runs: Vec::new(),
    };
    emitted.copy(body, 0, operators_at);
    let out = &mut emitted.bytes;
    adjust(out, counter, weight, 0x6a);
    out.push(0x23);
    uleb(out, u64::from(counter));
    out.push(0x41);
    // An i32 immediate the check compares unsigned: for the consensus limit
    // the same bytes as `sleb(DEPTH_LIMIT_SLOTS)`; `u32::MAX` (-1) only for
    // `instrument_unbounded`.
    sleb(out, i64::from(limit.cast_signed()));
    // i32.gt_u; if (empty) unreachable end
    out.extend_from_slice(&[0x4b, 0x04, 0x40, 0x00, 0x0b]);
    out.push(0x02);
    wrappers.block_type(&func.results, out);
    walk(&mut reader, module, ty, &locals, Some(&mut emitted))?;
    // `walk` wrote the body up to and without its final `end`: close the
    // wrapper, give the slots back, end the function.
    let out = &mut emitted.bytes;
    out.push(0x0b);
    adjust(out, counter, weight, 0x6b);
    out.push(0x0b);
    Ok(emitted)
}

/// `global.get counter; i32.const weight; <op>; global.set counter`.
fn adjust(out: &mut Vec<u8>, counter: u32, weight: u32, op: u8) {
    out.push(0x23);
    uleb(out, u64::from(counter));
    out.push(0x41);
    sleb(out, i64::from(weight));
    out.push(op);
    out.push(0x24);
    uleb(out, u64::from(counter));
}

/// One open `block`, `loop`, `if` or the function itself.
struct Frame {
    base: u64,
    params: u64,
    results: u64,
}

/// What [`walk`] counts over one body.
#[derive(Clone, Copy)]
struct Counted {
    /// The most operand-stack values it can hold at once (an upper bound:
    /// unreachable code is counted from its block's base).
    height: u64,
    /// Every value its operators can produce, as the module doc counts them,
    /// a float counted [`FLOAT_VALUES`].
    values: u64,
}

/// Operators Cranelift lowers to more than one value: memory and table
/// access, `call_indirect`, integer division, and float arithmetic and
/// conversions (NaN canonicalisation, range checks).
fn lowers_wide(op: u8) -> bool {
    matches!(op, 0x11 | 0x28..=0x40 | 0x6d..=0x70 | 0x7f..=0x82 | 0x8b..=0xbf | 0xfc)
}

/// Walks one body's operators and counts it ([`Counted`]). With `out`, also
/// copies the operators there, `return` rewritten to a branch to the wrapper
/// and the final `end` left out.
fn walk(
    body: &mut Reader<'_>,
    module: &Module<'_>,
    ty: u32,
    locals: &Locals,
    mut out: Option<&mut Emitted>,
) -> Result<Counted> {
    let own = module.func_type(ty)?;
    let mut frames = vec![Frame {
        base: 0,
        params: 0,
        results: own.results.len() as u64,
    }];
    let (mut height, mut max, mut values) = (0u64, 0u64, 0u64);
    while !body.done() {
        let start = body.at;
        let op = body.byte()?;
        let base = frames.last().map_or(0, |f| f.base);
        let pop = |height: &mut u64, n: u64| *height = height.saturating_sub(n).max(base);
        if lowers_wide(op) {
            values = values.saturating_add(INTERNAL_VALUES);
        }
        match op {
            0x02..=0x04 => {
                let (params, results, weighed) = block_arity(body, module)?;
                // Its params and results become block parameters at the
                // entry and the join.
                values = values.saturating_add(weighed);
                if op == 0x04 {
                    pop(&mut height, 1);
                }
                pop(&mut height, params);
                frames.push(Frame {
                    base: height,
                    params,
                    results,
                });
                height += params;
            }
            0x05 => {
                let top = frames.last().ok_or_else(|| invalid("else outside if"))?;
                height = top.base + top.params;
            }
            0x0b => {
                let frame = frames.pop().ok_or_else(|| invalid("unbalanced end"))?;
                height = frame.base + frame.results;
                if frames.is_empty() {
                    if !body.done() {
                        return Err(invalid("operators after the function's end"));
                    }
                    return Ok(Counted {
                        height: max,
                        values,
                    });
                }
            }
            0x00 | 0x0c | 0x0f => {
                if op == 0x0c {
                    body.u32()?;
                }
                height = base;
            }
            0x0d => {
                body.u32()?;
                pop(&mut height, 1);
            }
            0x0e => {
                for _ in 0..=body.u32()? {
                    body.u32()?;
                }
                height = base;
            }
            0x10 => {
                let callee = module.callee(body.u32()?)?;
                pop(&mut height, u64::from(callee.params));
                height += callee.results.len() as u64;
                values = values.saturating_add(weight_of(&callee.results));
            }
            0x11 => {
                let callee = module.func_type(body.u32()?)?;
                body.u32()?;
                pop(&mut height, u64::from(callee.params) + 1);
                height += callee.results.len() as u64;
                values = values.saturating_add(weight_of(&callee.results));
            }
            _ => {
                let (pops, pushes, index) = effect(op, body)?;
                pop(&mut height, pops);
                height += pushes;
                let float = match op {
                    0x20..=0x22 => locals.float(index),
                    0x23 => module.float_global(index),
                    _ => pushes_float(op),
                };
                let each = if float { FLOAT_VALUES } else { 1 };
                values = values.saturating_add(pushes * each);
                if matches!(op, 0x21 | 0x22) {
                    // A new version of a local: a block parameter at the
                    // join of every block it is set inside.
                    values = values.saturating_add(frames.len() as u64 * each);
                }
            }
        }
        max = max.max(height);
        if let Some(out) = out.as_deref_mut() {
            if op == 0x0f {
                // Branch to the wrapper: one label per open block above it.
                out.bytes.push(0x0c);
                uleb(&mut out.bytes, (frames.len() - 1) as u64);
            } else {
                out.copy(body.bytes, start, body.at);
            }
        }
    }
    Err(invalid("function body without its end"))
}

/// Params and results of a `block`, `loop` or `if` type, and what they
/// count together as values.
fn block_arity(body: &mut Reader<'_>, module: &Module<'_>) -> Result<(u64, u64, u64)> {
    match body.bytes.get(body.at) {
        Some(0x40) => body.byte().map(|_| (0, 0, 0)),
        Some(0x6f..=0x7f) => body.byte().map(|ty| (0, 1, weight(ty))),
        // A type index (a non-negative s33): a single byte with bit 6
        // clear, or any multi-byte LEB128 (`Reader::type_index`).
        Some(byte) if byte & 0x40 == 0 || byte & 0x80 != 0 => {
            let ty = module.func_type(body.type_index()?)?;
            Ok((
                u64::from(ty.params),
                ty.results.len() as u64,
                weight_of(&ty.param_types).saturating_add(weight_of(&ty.results)),
            ))
        }
        Some(_) => Err(invalid("block type outside the enabled proposals")),
        None => Err(invalid("truncated")),
    }
}

/// Whether an operator other than a local or global access pushes a float
/// (`f32`/`f64` loads, constants, arithmetic and conversions), or is
/// `select`, whose type the walk does not track.
fn pushes_float(op: u8) -> bool {
    matches!(
        op,
        0x1b | 0x2a | 0x2b | 0x43 | 0x44 | 0x8b..=0xa6 | 0xb2..=0xbb | 0xbe | 0xbf
    )
}

/// Values popped and pushed by an operator with no control effect, and its
/// index immediate for a local or global access (0 otherwise), its other
/// immediates skipped.
fn effect(op: u8, body: &mut Reader<'_>) -> Result<(u64, u64, u32)> {
    let (pops, pushes) = match op {
        0x20..=0x24 | 0x3f | 0x40 => {
            let index = body.u32()?;
            let (pops, pushes) = match op {
                0x20 | 0x23 | 0x3f => (0, 1),
                0x21 | 0x24 => (1, 0),
                _ => (1, 1),
            };
            return Ok((pops, pushes, index));
        }
        0x01 => (0, 0),
        0x1a => (1, 0),
        0x1b => (3, 1),
        0x28..=0x35 => {
            body.mem_arg()?;
            (1, 1)
        }
        0x36..=0x3e => {
            body.mem_arg()?;
            (2, 0)
        }
        0x41 | 0x42 => {
            body.leb()?;
            (0, 1)
        }
        0x43 => {
            body.take(4)?;
            (0, 1)
        }
        0x44 => {
            body.take(8)?;
            (0, 1)
        }
        // Unary: eqz, clz/ctz/popcnt, float unary ops, conversions, sign
        // extension.
        0x45 | 0x50 | 0x67..=0x69 | 0x79..=0x7b | 0x8b..=0x91 | 0x99..=0x9f | 0xa7..=0xc4 => (1, 1),
        // Binary: comparisons and arithmetic.
        0x46..=0x4f | 0x51..=0x66 | 0x6a..=0x78 | 0x7c..=0x8a | 0x92..=0x98 | 0xa0..=0xa6 => (2, 1),
        0xfc => match body.u32()? {
            0..=7 => (1, 1),
            8 | 10 | 12 | 14 => {
                body.u32()?;
                body.u32()?;
                (3, 0)
            }
            11 => {
                body.u32()?;
                (3, 0)
            }
            9 | 13 => {
                body.u32()?;
                (0, 0)
            }
            _ => return Err(invalid("operator outside the enabled proposals")),
        },
        _ => return Err(invalid("operator outside the enabled proposals")),
    };
    Ok((pops, pushes, 0))
}

fn section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    uleb(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

fn uleb(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f).to_le_bytes()[0];
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn sleb(out: &mut Vec<u8>, mut value: i64) {
    loop {
        let byte = (value & 0x7f).to_le_bytes()[0];
        value >>= 7;
        let done = (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0);
        if done {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn invalid(what: &str) -> VmError {
    VmError::InvalidModule(format!("depth bound: {what}"))
}

/// A bounds-checked cursor over module bytes.
#[derive(Clone)]
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn done(&self) -> bool {
        self.at >= self.bytes.len()
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(len)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| invalid("truncated"))?;
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn leb(&mut self) -> Result<()> {
        for _ in 0..10 {
            if self.byte()? & 0x80 == 0 {
                return Ok(());
            }
        }
        Err(invalid("LEB128 integer too long"))
    }

    fn u32(&mut self) -> Result<u32> {
        let mut value: u64 = 0;
        for shift in (0..35).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return u32::try_from(value).map_err(|_| invalid("u32 out of range"));
            }
        }
        Err(invalid("u32 LEB128 too long"))
    }

    fn name(&mut self) -> Result<()> {
        let len = self.u32()? as usize;
        self.take(len).map(|_| ())
    }

    fn limits(&mut self) -> Result<()> {
        let flags = self.byte()?;
        self.u32()?;
        if flags & 1 == 1 {
            self.u32()?;
        }
        Ok(())
    }

    fn mem_arg(&mut self) -> Result<()> {
        let align = self.u32()?;
        if align & 0x40 != 0 {
            self.u32()?;
        }
        self.leb()
    }
    /// A block type's type index: an s33 LEB128 that must be non-negative.
    /// Its sign is bit 6 of the *last* byte, so a first byte with bit 6 set
    /// is a positive index when more bytes follow (64 is `0xC0 0x00`), as
    /// wasmparser reads it.
    fn type_index(&mut self) -> Result<u32> {
        let (mut value, mut shift) = (0i64, 0u32);
        loop {
            let byte = self.byte()?;
            value |= i64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                if byte & 0x40 != 0 {
                    value |= -1i64 << shift;
                }
                break;
            }
            if shift >= 35 {
                return Err(invalid("s33 LEB128 too long"));
            }
        }
        u32::try_from(value).map_err(|_| invalid("block type outside the enabled proposals"))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn wasm(text: &str) -> Vec<u8> {
        wat::parse_str(text).unwrap()
    }

    #[test]
    fn frame_slots_count_params_locals_and_the_deepest_stack() {
        let code = wasm(
            "(module
              (func (param i64 i64) (result i64) (local i32 i32 i32)
                (i64.add (i64.add (local.get 0) (local.get 1)) (i64.const 1))))",
        );
        // 8 + 2 params + 3 locals + a stack of 2 + 5 values produced (two
        // gets, two adds, a const) + 9 for the bound's own operators.
        assert_eq!(frame_slots(&code).unwrap(), vec![29]);
    }

    #[test]
    fn the_rewrite_validates_with_and_without_a_global_section() {
        for text in [
            r#"(module (memory 1) (func (export "f") (result i32) (i32.const 1) (return)))"#,
            r#"(module (global (mut i64) (i64.const 0)) (data "x") (memory 1)
               (func (result i32 i64) (i32.const 1) (i64.const 2) (br 0)))"#,
            r#"(module (import "env" "g" (global i32)) (import "env" "h" (func))
               (func (call 0) (block (br_if 1 (i32.const 0)))))"#,
        ] {
            let rewritten = instrument(&wasm(text)).unwrap();
            let engine = crate::config::deterministic_engine().unwrap();
            wasmtime::Module::validate(&engine, &rewritten).unwrap();
        }
    }

    #[test]
    fn values_merged_across_a_call_are_counted() {
        // Each `param * c` term is computed again after the call; Cranelift
        // keeps the first live instead, so the frame must count it.
        let term = "(i64.mul (local.get 0) (i64.const 1000003))";
        let code = |terms: usize| {
            let before = format!("(i64.store (i32.const 0) {term})").repeat(terms);
            let after = format!("(drop {term})").repeat(terms);
            wasm(&format!(
                "(module (memory 1) (func $f (param i64) {before} (call $f (local.get 0)) {after}))"
            ))
        };
        let (small, large) = (
            frame_slots(&code(1)).unwrap()[0],
            frame_slots(&code(64)).unwrap()[0],
        );
        // Per term: four values and three for the store's address before
        // the call, three values after it.
        assert_eq!(large - small, 63 * 10, "{small} {large}");
    }

    #[test]
    fn a_module_naming_what_the_rewrite_adds_does_not_compile() {
        let engine = crate::config::deterministic_engine().unwrap();
        let code = wasm("(module (func $f (global.set 0 (i32.const 0)) (call $f)))");
        // The rewrite alone would make it valid; `compile` validates first.
        wasmtime::Module::validate(&engine, &instrument(&code).unwrap()).unwrap();
        assert!(matches!(
            compile(&engine, &code),
            Err(VmError::InvalidModule(_))
        ));
    }

    #[test]
    fn truncated_bytes_are_refused_not_a_panic() {
        let code = wasm("(module (func (result i32) (i32.const 7)))");
        for len in 0..code.len() {
            // Some prefixes end on a section boundary and are modules; the
            // rest must come back as errors. Neither may panic.
            let _ = instrument(&code[..len]);
        }
        assert!(instrument(&code[..code.len() - 1]).is_err());
    }

    #[test]
    fn a_float_value_counts_four_where_an_integer_counts_one() {
        // Red before: an `f64` weighed what an `i64` does, and on x86-64 and
        // aarch64 Linux, where no float register survives a call, the
        // deepest chain of frames holding `f64` call results reached half of
        // `max_wasm_stack` (CI on #687, `depth_limit_tests`).
        let module = |t: &str| {
            wasm(&format!(
                "(module (global $c {t} ({t}.const 0))
                  (func $g (result {t}) ({t}.const 0))
                  (func $f (param {t}) (result {t}) (local {t})
                    (local.set 1 (local.get 0))
                    (drop (block (result {t}) (global.get $c)))
                    (call $g)))"
            ))
        };
        let (int, float) = (
            frame_slots(&module("i64")).unwrap(),
            frame_slots(&module("f64")).unwrap(),
        );
        // `$g`: its constant. `$f`: its param, its local, the `local.get`,
        // the `local.set`'s join value, the block's result, the
        // `global.get` and the call's result.
        let extra = u32::try_from(FLOAT_VALUES - 1).unwrap();
        assert_eq!(
            [float[0] - int[0], float[1] - int[1]],
            [extra, 7 * extra],
            "{int:?} {float:?}"
        );
        // `select`'s type is not tracked, so it always counts as a float:
        // 8 + a stack of 3 + three constants + the select + 9.
        let select =
            wasm("(module (func (result i64) (select (i64.const 1) (i64.const 2) (i32.const 0))))");
        assert_eq!(
            frame_slots(&select).unwrap(),
            vec![8 + 3 + 3 + extra + 1 + 9]
        );
    }
}
