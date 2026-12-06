//! Contract execution.
//!
//! ## ABI
//!
//! A contract exports:
//!
//! ```text
//! memory
//! input_ptr()    -> i32   address of its static input buffer
//! input_cap()    -> i32   capacity of that buffer
//! invoke(len:i32)-> i64   (out_ptr << 32) | out_len ; negative means failure
//! ```
//!
//! The host writes the call input into the contract's own buffer and passes the
//! length. There is no allocator in the ABI: a `#![no_std]` contract has no heap
//! by default, and requiring one would exclude the smallest contracts for no
//! benefit.
//!
//! ## Gas
//!
//! Gas maps one-to-one onto wasmtime fuel. Gas is a **halting bound** and, in
//! the node, a per-block bound — running out traps, the call fails, and every
//! staged write is discarded. Nothing is billed to the caller in coin. Native
//! work the fuel meter cannot see (the module compile, each host call, storage
//! and event bytes) is charged in fuel before it is done; see [`crate::gas`].
//!
//! ## Reverting
//!
//! Host writes go into the [`HostState`] the caller supplies. Because execution
//! either returns a result or an error, and the node applies state only on
//! success, a trap partway through leaves nothing behind. The
//! `gas_exhaustion_reverts_all_writes` test pins that.

use wasmtime::{
    CallHook, Caller, Engine, Extern, FrameInfo, Instance, Linker, Memory, Module, Store,
    WasmBacktrace,
};

use crate::cache::ModuleCache;
use crate::config::{
    MAX_MEMORY_PAGES, MAX_MODULE_BYTES, PAGE_SIZE, config_digest, deterministic_engine,
};
use crate::error::{Result, VmError};
use crate::gas;
use crate::host::{
    Address, ContractId, Event, HostState, MAX_EVENT_BYTES, MAX_EVENT_TOPIC_BYTES, MAX_EVENTS,
    MAX_KEY_BYTES, MAX_VALUE_BYTES, RANDOMNESS_LEN, check_size,
};
use crate::trace::{CallSite, Traced};

/// A completed execution: the host state, plus what happened.
///
/// The state comes back either way. A caller that gets an error is expected to
/// discard it; one that succeeds commits it. Making that an explicit choice is
/// what keeps a trapped call from leaving partial writes behind.
pub struct Execution<S> {
    /// The host state after execution.
    pub state: S,
    /// What the call produced, or why it failed.
    pub outcome: Result<Outcome>,
    /// Gas the call used, whether it succeeded or not: on success the same
    /// as [`Outcome::gas_used`], on failure what ran before it failed plus
    /// the memory it held, which can pass the limit (by at most 256 pages)
    /// when it ran out; when it overflowed the native stack, its limit plus
    /// every page its gas could have paid for. A caller that keeps going
    /// after a failed call charges this, not the limit the call named
    /// (ADR-142, GAS-2, GAS-7).
    pub gas_used: u64,
}

/// Result of a completed contract call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Bytes the contract returned.
    pub output: Vec<u8>,
    /// Gas consumed.
    pub gas_used: u64,
    /// Events emitted, in order.
    pub events: Vec<Event>,
}

/// A module compiled by [`Vm::compile`], bound to that VM's engine.
///
/// Cheap to clone (wasmtime shares the code). Running it on another `Vm` is an
/// instantiation error, not a wrong answer.
#[derive(Clone)]
pub struct Compiled {
    module: Module,
    /// Length of the bytes it was compiled from, which is what its calls pay
    /// for (`crate::gas::call_fuel`).
    code_len: usize,
    /// What a cold call of it pays up front (`crate::gas::cold_call_fuel`):
    /// its length and its shape.
    cold_fuel: u64,
}

impl Compiled {
    /// Length of the module's bytes.
    #[must_use]
    pub fn code_len(&self) -> usize {
        self.code_len
    }

    /// What a call of it pays before its first instruction (GAS-3): the
    /// whole compile when `warm` is false, instantiation only when true.
    #[must_use]
    pub fn call_fuel(&self, warm: bool) -> u64 {
        if warm {
            gas::call_fuel(self.code_len, true)
        } else {
            self.cold_fuel
        }
    }
}

impl core::fmt::Debug for Compiled {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Compiled")
            .field("code_len", &self.code_len)
            .finish_non_exhaustive()
    }
}

/// Where a call's module comes from, and so what it pays up front.
enum Source<'a> {
    /// Bytes compiled (through the cache) for this call: a cold call.
    Wasm(&'a [u8]),
    /// A module already compiled, and whether the call is warm.
    Compiled(&'a Compiled, bool),
}

/// Per-call state threaded through host functions.
///
/// Owns the [`HostState`] rather than borrowing it: `Store<T>` requires
/// `T: 'static`, so a borrow cannot live here. [`Vm::execute`] takes the state
/// by value and returns it, which also makes it impossible to observe a
/// half-updated state after a trap — the caller decides whether to keep it.
pub(crate) struct CallContext<S: HostState> {
    pub(crate) state: S,
    contract: ContractId,
    events: Vec<Event>,
    /// First host-side failure. The error is recorded here and the host
    /// function returns a trap ([`refuse`]), so the guest stops at once and
    /// the caller sees this error rather than the generic trap.
    failure: Option<VmError>,
    /// Ceiling enforced by the resource limiter: `MAX_MEMORY_PAGES`, or fewer
    /// when the call's gas cannot pay for that many (GAS-4).
    max_pages: usize,
    /// The most pages of linear memory the call has held, initial ones
    /// included. Charged `MEMORY_PAGE_FUEL` each once the call returns.
    peak_pages: usize,
    /// The guest overflowed the native stack. Where that happens depends on
    /// frame sizes, so on the ISA and the compiler's flags, not on fuel; a
    /// call that did reports a figure that does not depend on it (GAS-2).
    overflowed: bool,
}

impl<S: HostState> CallContext<S> {
    /// Records a host-side failure, keeping the first.
    pub(crate) fn fail(&mut self, error: VmError) {
        if self.failure.is_none() {
            self.failure = Some(error);
        }
    }
}

impl<S: HostState + Send + 'static> wasmtime::ResourceLimiter for CallContext<S> {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let limit = self.max_pages * PAGE_SIZE;
        if desired > limit {
            self.fail(VmError::MemoryLimit {
                requested: desired / PAGE_SIZE,
                limit: self.max_pages,
            });
            // A trap, not -1: the call has failed either way, and a guest
            // left running could call the limiter again and again for one
            // unit of fuel each (PR #549 review).
            return Err(wasmtime::Error::msg("memory limit"));
        }
        // Past the module's own maximum, wasmtime refuses the growth after
        // this returns, so those pages are never held and never charged.
        if maximum.is_none_or(|maximum| desired <= maximum) {
            self.peak_pages = self.peak_pages.max(desired / PAGE_SIZE);
        }
        Ok(true)
    }

    fn memory_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
        // Growth past the module's own maximum fails alike on every node and
        // is wasm's -1. The operating system refusing pages the call was
        // entitled to is this node's fault: an error, so the call stops as
        // `VmError::LocalFault`, rather than a -1 the contract could act on.
        if crate::error::is_local_fault(&error) {
            return Err(error);
        }
        Ok(())
    }

    fn table_growing(
        &mut self,
        _current: usize,
        _desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        // Reference types are disabled, so tables should never grow.
        Ok(false)
    }
}

/// Records `error` and returns the trap that stops the guest (PR #549 review).
///
/// A host function that only recorded a failure and returned let the guest
/// keep running, so a loop of refused calls bought host work at one unit of
/// fuel a call; and the call was going to fail anyway.
pub(crate) fn refuse<S: HostState>(
    caller: &mut Caller<'_, CallContext<S>>,
    error: VmError,
) -> wasmtime::Error {
    caller.data_mut().fail(error);
    wasmtime::Error::msg("host call refused")
}

/// Reads a guest slice, refusing out-of-bounds offsets.
pub(crate) fn read_guest(
    memory: &Memory,
    store: &impl wasmtime::AsContext,
    ptr: u32,
    len: u32,
) -> Result<Vec<u8>> {
    let data = memory.data(store);
    let start = ptr as usize;
    let end = start
        .checked_add(len as usize)
        .ok_or(VmError::MemoryOutOfBounds {
            offset: ptr,
            length: len,
        })?;
    if end > data.len() {
        return Err(VmError::MemoryOutOfBounds {
            offset: ptr,
            length: len,
        });
    }
    Ok(data[start..end].to_vec())
}

/// Writes into guest memory, refusing out-of-bounds offsets.
fn write_guest(
    memory: &Memory,
    store: &mut impl wasmtime::AsContextMut,
    ptr: u32,
    bytes: &[u8],
) -> Result<()> {
    let data = memory.data_mut(store);
    let start = ptr as usize;
    let end = start
        .checked_add(bytes.len())
        .ok_or(VmError::MemoryOutOfBounds {
            offset: ptr,
            length: bytes.len() as u32,
        })?;
    if end > data.len() {
        return Err(VmError::MemoryOutOfBounds {
            offset: ptr,
            length: bytes.len() as u32,
        });
    }
    data[start..end].copy_from_slice(bytes);
    Ok(())
}

/// Shared body of `oracle_read` (8-byte price) and `oracle_read_u256`
/// (32-byte price). Returns the byte count written, -1 for an unknown feed or a
/// bad pointer, -2 for a stale feed, -3 when the 8-byte call cannot hold the
/// price.
fn read_oracle<S: HostState + Send + 'static>(
    caller: &mut Caller<'_, CallContext<S>>,
    feed_ptr: i32,
    max_age_blocks: i64,
    out_ptr: i32,
    wide: bool,
) -> wasmtime::Result<i32> {
    let Some(memory) = caller_memory(caller) else {
        return Err(refuse(caller, VmError::MissingExport("memory".into())));
    };
    let feed_id = match read_guest(&memory, caller, feed_ptr as u32, 32) {
        Ok(bytes) => {
            let mut id = [0u8; 32];
            id.copy_from_slice(&bytes);
            id
        }
        Err(error) => return Err(refuse(caller, error)),
    };

    let Some(feed) = caller.data().state.oracle_feed(&feed_id) else {
        return Ok(-1);
    };

    // Saturating, so a feed somehow ahead of the chain -- a reorg in flight --
    // reads as fresh rather than as a wrapped, enormous age that would pass any
    // bound.
    let age = caller
        .data()
        .state
        .block_height()
        .saturating_sub(feed.updated_height);
    // A negative bound is not "no bound": it is a caller who got their
    // arithmetic wrong, and answering it would be answering a question nobody
    // asked.
    if max_age_blocks < 0 || age > max_age_blocks as u64 {
        return Ok(-2);
    }

    let (bytes, written): (Vec<u8>, i32) = if wide {
        (feed.value.to_le_bytes().to_vec(), 32)
    } else {
        // Refused, not clamped: a contract pricing collateral at a saturated
        // u64::MAX would liquidate against a number nobody reported.
        let Some(narrow) = feed.value.to_u64() else {
            return Ok(-3);
        };
        (narrow.to_le_bytes().to_vec(), 8)
    };
    if let Err(error) = write_guest(&memory, caller, out_ptr as u32, &bytes) {
        return Err(refuse(caller, error));
    }
    Ok(written)
}

/// Fetches the guest's exported memory.
pub(crate) fn caller_memory<S: HostState + Send + 'static>(
    caller: &mut Caller<'_, CallContext<S>>,
) -> Option<Memory> {
    match caller.get_export("memory") {
        Some(Extern::Memory(memory)) => Some(memory),
        _ => None,
    }
}

/// Registers imports beyond the consensus surface.
pub(crate) type Registrar<S> = fn(&mut Linker<CallContext<S>>) -> Result<()>;

/// A configured, reusable VM.
///
/// The [`Engine`] holds compiled-code caches and is comparatively expensive to
/// build, so a node constructs one and reuses it across calls.
pub struct Vm {
    engine: Engine,
    /// Compiled modules, so a contract is optimised once rather than per call.
    ///
    /// The engine's own caches do not cover this: `Module::new` runs Cranelift
    /// every time it is called, whatever the engine has seen before. See
    /// [`crate::cache`].
    cache: ModuleCache,
    /// Default gas ceiling when a caller does not specify one.
    default_gas: u64,
}

impl Vm {
    /// Builds a VM with the deterministic configuration.
    ///
    /// # Errors
    ///
    /// Returns [`VmError::EngineConfig`] if the engine cannot be built.
    pub fn new() -> Result<Self> {
        Ok(Self {
            engine: deterministic_engine()?,
            cache: ModuleCache::new(config_digest()),
            default_gas: 10_000_000,
        })
    }

    /// Builds a VM compiling to `tier`. Gas is identical in every tier —
    /// see [`crate::tier`] — so this is a node-local performance choice.
    ///
    /// # Errors
    ///
    /// Returns [`VmError::EngineConfig`] if the engine cannot be built.
    pub fn with_tier(tier: crate::tier::Tier) -> Result<Self> {
        let (engine, digest) = crate::tier::tier_engine(tier)?;
        Ok(Self {
            engine,
            cache: ModuleCache::new(digest),
            default_gas: 10_000_000,
        })
    }

    /// The underlying engine.
    #[must_use]
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// The module cache, for benchmarks and for an operator's telemetry.
    ///
    /// Nothing that decides anything reads it: a hit and a miss produce the same
    /// code, charge the same fuel and return the same result.
    #[must_use]
    pub fn cache(&self) -> &ModuleCache {
        &self.cache
    }

    /// Validates and compiles a module without running it.
    ///
    /// Deployment calls this so a malformed or disallowed module is rejected at
    /// deploy time, when exactly one transaction pays for the failure, rather
    /// than at every later call.
    ///
    /// # Errors
    ///
    /// Returns [`VmError::InvalidModule`] if the bytes are not valid wasm, use a
    /// disabled proposal, or exceed [`MAX_MODULE_BYTES`], and
    /// [`VmError::UnresolvedImport`] for an import the host does not provide.
    pub fn validate(&self, wasm: &[u8]) -> Result<()> {
        if wasm.len() > MAX_MODULE_BYTES {
            return Err(VmError::SizeLimit {
                what: "module",
                actual: wasm.len(),
                limit: MAX_MODULE_BYTES,
            });
        }
        // The shape before the compile (ADR-142, PR #549 review): a linear
        // scan refuses a function past the per-function bounds, and a module
        // whose cold call would cost more than the largest module's length
        // price, before Cranelift sees either. The second keeps every deployed
        // contract callable under the lowest cap governance may set.
        let price = gas::cold_call_fuel(wasm)?;
        if price > gas::MAX_COLD_CALL_FUEL {
            return Err(VmError::SizeLimit {
                what: "module compile price",
                actual: usize::try_from(price).unwrap_or(usize::MAX),
                limit: usize::try_from(gas::MAX_COLD_CALL_FUEL).unwrap_or(usize::MAX),
            });
        }
        // Compiled as it will run: validated, then with the call-depth bound
        // (`crate::depth::compile`).
        let module = crate::depth::compile(&self.engine, wasm)?;
        // A function whose own frame weighs more than the whole call-depth
        // budget traps on entry at any depth (GAS-10): it can never run, so
        // the module is refused here, where one deploy pays, instead of being
        // stored with a path that fails on every call and locks what it guards.
        let budget = crate::depth::DEPTH_LIMIT_SLOTS;
        if let Some(&heaviest) = crate::depth::frame_slots(wasm)?
            .iter()
            .filter(|&&slots| slots > budget)
            .max()
        {
            return Err(VmError::SizeLimit {
                what: "function frame slots",
                actual: heaviest as usize,
                limit: budget as usize,
            });
        }

        // Names only. The linker checks the *types* at instantiation, and it
        // has to: a signature mismatch is a different failure with a different
        // message. What is decided here is whether the name exists at all,
        // which is the question a deployer can answer and a caller cannot.
        for import in module.imports() {
            if import.module() != HOST_MODULE || !HOST_FUNCTIONS.contains(&import.name()) {
                return Err(VmError::UnresolvedImport(format!(
                    "{}::{}",
                    import.module(),
                    import.name()
                )));
            }
        }
        Ok(())
    }

    /// Default gas ceiling.
    #[must_use]
    pub fn default_gas(&self) -> u64 {
        self.default_gas
    }

    /// Executes `wasm`'s `invoke` entry point.
    ///
    /// Takes the host state by value and returns it inside [`Execution`],
    /// because `Store<T>` requires `T: 'static` and so cannot hold a borrow.
    /// The shape is useful in its own right: on failure the caller still gets
    /// the state back and decides explicitly whether to keep or discard the
    /// writes, rather than finding a shared state already half-modified.
    ///
    /// # Errors
    ///
    /// The returned [`Execution::outcome`] is [`VmError::OutOfGas`] when gas is
    /// exhausted, [`VmError::Trap`] for any other guest fault, or a load error
    /// if the module is invalid or missing required exports.
    #[must_use]
    pub fn execute<S: HostState + Send + 'static>(
        &self,
        wasm: &[u8],
        contract: ContractId,
        input: &[u8],
        gas_limit: u64,
        state: S,
    ) -> Execution<S> {
        execution(self.run_prepared(
            Source::Wasm(wasm),
            contract,
            input,
            gas_limit,
            state,
            |_| Ok(()),
            |_| {},
        ))
    }

    /// [`Vm::execute`] for the debugger: the same call, recording each host
    /// call's **call site** — the wasm module offset of the calling
    /// instruction — into the [`Traced`] state's timeline, so a debugger can
    /// map steps to source lines. The site is captured by a store call hook
    /// installed only here; it charges no fuel, so gas is identical to
    /// [`Vm::execute`] (`a_traced_call_burns_identical_gas`). Never on a
    /// consensus path.
    #[must_use]
    pub fn execute_traced<S: HostState + Send + 'static>(
        &self,
        wasm: &[u8],
        contract: ContractId,
        input: &[u8],
        gas_limit: u64,
        state: Traced<S>,
    ) -> Execution<Traced<S>> {
        let cell = state.site_cell();
        // The backtrace reports offsets into the module that runs, which is
        // the depth-bounded rewrite; a debugger reads the deployed bytes'
        // DWARF, so each offset is translated back. Bytes the rewrite
        // refuses never run, and then no site is recorded at all.
        let offsets = crate::depth::instrument_mapped(wasm)
            .map(|(_, map)| map)
            .unwrap_or_default();
        let prepare = move |store: &mut Store<CallContext<Traced<S>>>| {
            store.call_hook(move |ctx, hook| {
                if matches!(hook, CallHook::CallingHost) {
                    let site = CallSite {
                        offset: WasmBacktrace::capture(&ctx)
                            .frames()
                            .first()
                            .and_then(FrameInfo::module_offset)
                            .and_then(|at| offsets.deployed(at)),
                        fuel_left: ctx.get_fuel().ok(),
                    };
                    *cell
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = site;
                }
                Ok(())
            });
        };
        let run = self.run_prepared(
            Source::Wasm(wasm),
            contract,
            input,
            gas_limit,
            state,
            |_| Ok(()),
            prepare,
        );
        execution(run)
    }

    /// Inner execution, returning the state alongside either result.
    ///
    /// `extra` registers imports beyond the consensus surface; [`Vm::execute`]
    /// passes none, `crate::resources` passes the `maya_res` module.
    #[allow(clippy::type_complexity)]
    pub(crate) fn run<S: HostState + Send + 'static>(
        &self,
        wasm: &[u8],
        contract: ContractId,
        input: &[u8],
        gas_limit: u64,
        state: S,
        extra: Registrar<S>,
    ) -> core::result::Result<(S, Outcome), (S, VmError, u64)> {
        self.run_prepared(
            Source::Wasm(wasm),
            contract,
            input,
            gas_limit,
            state,
            extra,
            |_| {},
        )
    }

    /// Compiles a module through the cache without running it, for a caller
    /// that will run it more than once (the node, within one block).
    ///
    /// # Errors
    ///
    /// [`VmError::InvalidModule`] for bytes wasmtime will not compile.
    pub fn compile(&self, wasm: &[u8]) -> Result<Compiled> {
        let cold_fuel = gas::cold_call_fuel(wasm)?;
        Ok(Compiled {
            module: self.cache.compile(&self.engine, wasm)?,
            code_len: wasm.len(),
            cold_fuel,
        })
    }

    /// [`Vm::execute`] for a module already compiled by [`Vm::compile`].
    ///
    /// `warm` says which price the call pays (`crate::gas::call_fuel`): a cold
    /// call pays for compiling every byte of the module, a warm one only for
    /// instantiating it. Which applies is the caller's deterministic rule, not
    /// a fact about any cache: the node calls the first call to a contract in a
    /// block cold and the rest warm, and holds the compiled module for the
    /// block so the rule matches the work done. [`Vm::execute`] is always cold.
    #[must_use]
    pub fn execute_compiled<S: HostState + Send + 'static>(
        &self,
        compiled: &Compiled,
        warm: bool,
        contract: ContractId,
        input: &[u8],
        gas_limit: u64,
        state: S,
    ) -> Execution<S> {
        let run = self.run_prepared(
            Source::Compiled(compiled, warm),
            contract,
            input,
            gas_limit,
            state,
            |_| Ok(()),
            |_| {},
        );
        execution(run)
    }

    /// [`Vm::run`], with `prepare` applied to the store before instantiation
    /// (the debugger's call hook; nothing on a consensus path passes one).
    // `run`'s own arguments plus the one hook; a struct for a private helper
    // with two callers would only move the same eight names elsewhere.
    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    fn run_prepared<S: HostState + Send + 'static>(
        &self,
        source: Source<'_>,
        contract: ContractId,
        input: &[u8],
        gas_limit: u64,
        state: S,
        extra: Registrar<S>,
        prepare: impl FnOnce(&mut Store<CallContext<S>>),
    ) -> core::result::Result<(S, Outcome), (S, VmError, u64)> {
        // The call's own price first (ADR-142), before anything is compiled or
        // instantiated: a call that cannot pay for its module costs the node
        // this comparison and, for raw bytes, one linear scan of their shape.
        let upfront = match &source {
            Source::Wasm(wasm) => match gas::cold_call_fuel(wasm) {
                Ok(fuel) => fuel,
                Err(error) => return Err((state, error, 0)),
            },
            Source::Compiled(compiled, warm) => compiled.call_fuel(*warm),
        };
        if gas_limit < upfront {
            return Err((state, VmError::OutOfGas { limit: gas_limit }, 0));
        }

        // Compile before building the store, so a bad module never reaches it.
        //
        // Through the cache: the same bytes under the same configuration
        // compile to the same code and charge the same fuel, so this is the one
        // place a contract's cost can fall without anything observable changing.
        // `a_cached_call_burns_identical_fuel` is what says so.
        let module = match source {
            Source::Wasm(wasm) => match self.cache.compile(&self.engine, wasm) {
                Ok(module) => module,
                // The compile ran: it is what the upfront price paid for.
                Err(error) => return Err((state, error, upfront)),
            },
            Source::Compiled(compiled, _) => compiled.module.clone(),
        };

        // Linear memory is paid from the same gas (GAS-4): a call may hold at
        // most the pages its gas after the upfront price could pay for, and
        // pays for the most it held once it returns. Touching a fresh page is
        // a page fault and a zeroing the fuel meter never sees.
        let fuel = gas_limit - upfront;
        let affordable = usize::try_from(fuel / gas::MEMORY_PAGE_FUEL).unwrap_or(usize::MAX);
        let context = CallContext {
            state,
            contract,
            events: Vec::new(),
            failure: None,
            max_pages: MAX_MEMORY_PAGES.min(affordable),
            peak_pages: 0,
            overflowed: false,
        };

        let mut store = Store::new(&self.engine, context);
        store.limiter(|ctx| ctx);
        prepare(&mut store);
        if let Err(e) = store.set_fuel(fuel) {
            return Err((
                store.into_data().state,
                VmError::EngineConfig(e.to_string()),
                0,
            ));
        }

        let mut linker: Linker<CallContext<S>> = Linker::new(&self.engine);
        if let Err(error) = register_host_functions(&mut linker).and_then(|()| extra(&mut linker)) {
            return Err((store.into_data().state, error, 0));
        }

        let invoked = match linker.instantiate(&mut store, &module) {
            Ok(instance) => self.invoke(&mut store, &instance, input, gas_limit),
            Err(e) => Err(fault(&mut store, &e, gas_limit)),
        };

        // A host function that refused traps the guest, but the useful error
        // is the one the host recorded, not the generic trap it produced.
        let recorded = store.data_mut().failure.take();

        // What ran, measured against `gas_limit` (so the upfront price is in
        // it), plus the memory the call held. Past the limit it ran out.
        //
        // Not capped at the limit: memory is charged after the compute, so a
        // call that ran out of gas did up to its limit of compute *and* held
        // its pages, and a caller that keeps going after it counts both
        // (PR #549 review). A call that overflowed the native stack reports
        // its limit and every page its gas could have paid for: the most any
        // failure of this call can report, and a function of its gas alone,
        // where the fuel left at the overflow is not (GAS-2).
        let remaining = store.get_fuel().unwrap_or(0);
        let memory = gas::MEMORY_PAGE_FUEL.saturating_mul(store.data().peak_pages as u64);
        let used = gas_limit.saturating_sub(remaining).saturating_add(memory);
        let failed = if store.data().overflowed {
            gas_limit
                .saturating_add(gas::MEMORY_PAGE_FUEL.saturating_mul(store.data().max_pages as u64))
        } else {
            used
        };
        let events = std::mem::take(&mut store.data_mut().events);
        let data = store.into_data();

        match (recorded, invoked) {
            (Some(failure), _) => Err((data.state, failure, failed)),
            (None, Err(error)) => Err((data.state, error, failed)),
            (None, Ok(_)) if used > gas_limit => {
                Err((data.state, VmError::OutOfGas { limit: gas_limit }, used))
            }
            (None, Ok(output)) => Ok((
                data.state,
                Outcome {
                    output,
                    gas_used: used,
                    events,
                },
            )),
        }
    }

    /// Writes the input into the guest's buffer and calls `invoke`.
    fn invoke<S: HostState + Send + 'static>(
        &self,
        store: &mut Store<CallContext<S>>,
        instance: &Instance,
        input: &[u8],
        gas_limit: u64,
    ) -> Result<Vec<u8>> {
        let memory = instance
            .get_memory(&mut *store, "memory")
            .ok_or_else(|| VmError::MissingExport("memory".to_string()))?;

        // Contracts that take no input need not export a buffer.
        if !input.is_empty() {
            let input_ptr = instance
                .get_typed_func::<(), i32>(&mut *store, "input_ptr")
                .map_err(|_| VmError::MissingExport("input_ptr".to_string()))?
                .call(&mut *store, ())
                .map_err(|e| fault(store, &e, gas_limit))?;
            let capacity = instance
                .get_typed_func::<(), i32>(&mut *store, "input_cap")
                .map_err(|_| VmError::MissingExport("input_cap".to_string()))?
                .call(&mut *store, ())
                .map_err(|e| fault(store, &e, gas_limit))?;

            if input.len() > capacity.max(0) as usize {
                return Err(VmError::InvalidHostCall(format!(
                    "input of {} bytes exceeds the contract's buffer of {capacity}",
                    input.len()
                )));
            }

            write_guest(&memory, &mut *store, input_ptr as u32, input)?;
        }

        let invoke = instance
            .get_typed_func::<i32, i64>(&mut *store, "invoke")
            .map_err(|_| VmError::MissingExport("invoke".to_string()))?;

        let packed = invoke
            .call(&mut *store, input.len() as i32)
            .map_err(|e| fault(store, &e, gas_limit))?;

        if packed < 0 {
            return Err(VmError::Trap(format!(
                "contract reported failure code {packed}"
            )));
        }

        // (ptr << 32) | len
        let out_ptr = ((packed as u64) >> 32) as u32;
        let out_len = (packed as u64 & 0xFFFF_FFFF) as u32;
        if out_len == 0 {
            return Ok(Vec::new());
        }

        read_guest(&memory, &*store, out_ptr, out_len)
    }
}

/// What a run's result becomes for the caller: the state, the outcome, and
/// the gas the call used either way.
pub(crate) fn execution<S>(
    run: core::result::Result<(S, Outcome), (S, VmError, u64)>,
) -> Execution<S> {
    match run {
        Ok((state, outcome)) => Execution {
            state,
            gas_used: outcome.gas_used,
            outcome: Ok(outcome),
        },
        Err((state, error, gas_used)) => Execution {
            state,
            outcome: Err(error),
            gas_used,
        },
    }
}

/// Maps a wasmtime error onto a VM error, separating gas exhaustion from
/// guest faults, and both from a fault of this node's engine.
fn classify(error: &wasmtime::Error, gas_limit: u64) -> VmError {
    if crate::error::is_local_fault(error) {
        return VmError::LocalFault(format!("{error:#}"));
    }
    if let Some(trap) = error.downcast_ref::<wasmtime::Trap>()
        && *trap == wasmtime::Trap::OutOfFuel
    {
        return VmError::OutOfGas { limit: gas_limit };
    }
    // The typed trap is the reliable signal; the string check is a fallback for
    // wrapped errors that lose the concrete type.
    let text = format!("{error:?}");
    if text.contains("all fuel consumed") || text.contains("OutOfFuel") {
        return VmError::OutOfGas { limit: gas_limit };
    }
    VmError::Trap(text)
}

/// [`classify`], recording on the call a stack overflow, whose firing point
/// is not a function of fuel (see `CallContext::overflowed`).
fn fault<S: HostState>(
    store: &mut Store<CallContext<S>>,
    error: &wasmtime::Error,
    gas_limit: u64,
) -> VmError {
    if error.downcast_ref::<wasmtime::Trap>() == Some(&wasmtime::Trap::StackOverflow) {
        store.data_mut().overflowed = true;
    }
    classify(error, gas_limit)
}

/// The one module name a contract may import from.
pub const HOST_MODULE: &str = "env";

/// Every host function name `register_host_functions` registers, and so the
/// whole of what a contract may import.
///
/// Written out so [`Vm::validate`] can refuse an unresolvable import at
/// *deploy* rather than at first call. Without it a module importing
/// `env.call` — the import a re-entrancy attack needs — is stored on chain and
/// only fails when somebody invokes it, which turns a deployer's mistake into
/// every caller's. `crates/vm/tests/host_surface_tests.rs` checks the list against
/// what the linker actually registers, so the two cannot drift.
pub const HOST_FUNCTIONS: &[&str] = &[
    "block_height",
    // ADR-026: who signed the transaction. Live from genesis — no module
    // could import it before it existed, so no deployed contract changes.
    "caller",
    "get_balance",
    // ADR-046: the full 256-bit balance, written to guest memory. Added
    // pre-genesis with the 256-bit re-genesis; `get_balance` keeps its i64.
    "get_balance_u256",
    "storage_read",
    "storage_write",
    "block_randomness",
    "oracle_read",
    // ADR-066: the exact 256-bit price; `oracle_read` clamps past u64::MAX.
    "oracle_read_u256",
    "oracle_feed_age",
    "emit_event",
    // Registered by `crate::zkml::register`, unconditionally and with no
    // feature gate, so it belongs here even though `ZKML_ACTIVATION_HEIGHT`
    // leaves it dark: a name the linker resolves and this list omits is a
    // contract that validates on no node at all.
    "host_verify_zkml_proof",
];

/// Registers every host function a contract may import.
///
/// The set is deliberately small and closed. Anything not listed here is
/// unreachable from a contract, which is what makes the sandbox a sandbox.
fn register_host_functions<S: HostState + Send + 'static>(
    linker: &mut Linker<CallContext<S>>,
) -> Result<()> {
    let wrap = |e: wasmtime::Error| VmError::UnresolvedImport(e.to_string());

    // Every function below charges its price first (ADR-142, `crate::gas`):
    // `HOST_CALL_FUEL`, plus a per-byte price where the call moves bytes. A
    // charge it cannot pay traps out of fuel before any of the work is done.

    // block_height() -> i64
    linker
        .func_wrap(
            "env",
            "block_height",
            |mut caller: Caller<'_, CallContext<S>>| -> wasmtime::Result<i64> {
                gas::charge(&mut caller, gas::HOST_CALL_FUEL)?;
                Ok(caller.data().state.block_height() as i64)
            },
        )
        .map_err(wrap)?;

    // caller(out_ptr: i32) -> i32
    // Writes the signer's 32-byte address and returns 0, or returns -1 where
    // no transaction exists (a dry run). ADR-026.
    linker
        .func_wrap(
            "env",
            "caller",
            |mut caller: Caller<'_, CallContext<S>>, out_ptr: i32| -> wasmtime::Result<i32> {
                gas::charge(&mut caller, gas::HOST_CALL_FUEL)?;
                let Some(address) = caller.data().state.caller() else {
                    return Ok(-1);
                };
                let Some(memory) = caller_memory(&mut caller) else {
                    return Err(refuse(&mut caller, VmError::MissingExport("memory".into())));
                };
                match write_guest(&memory, &mut caller, out_ptr as u32, &address) {
                    Ok(()) => Ok(0),
                    Err(error) => Err(refuse(&mut caller, error)),
                }
            },
        )
        .map_err(wrap)?;

    // get_balance(addr_ptr: i32) -> i64
    linker
        .func_wrap(
            "env",
            "get_balance",
            |mut caller: Caller<'_, CallContext<S>>, addr_ptr: i32| -> wasmtime::Result<i64> {
                gas::charge(&mut caller, gas::HOST_CALL_FUEL)?;
                let Some(memory) = caller_memory(&mut caller) else {
                    return Err(refuse(&mut caller, VmError::MissingExport("memory".into())));
                };
                match read_guest(&memory, &caller, addr_ptr as u32, 32) {
                    Ok(bytes) => {
                        let mut address: Address = [0u8; 32];
                        address.copy_from_slice(&bytes);
                        // The original i64 ABI: the same bits as before for a
                        // balance that fits a u64; anything larger saturates
                        // to u64::MAX (read as -1). `get_balance_u256` gives
                        // the exact value.
                        Ok(caller.data().state.balance_of(&address).saturating_to_u64() as i64)
                    }
                    Err(error) => Err(refuse(&mut caller, error)),
                }
            },
        )
        .map_err(wrap)?;

    // get_balance_u256(addr_ptr: i32, out_ptr: i32) -> i32
    // Writes the 32-byte little-endian balance (ADR-046) and returns 0, or -1
    // after recording the fault when either pointer is out of bounds.
    linker
        .func_wrap(
            "env",
            "get_balance_u256",
            |mut caller: Caller<'_, CallContext<S>>,
             addr_ptr: i32,
             out_ptr: i32|
             -> wasmtime::Result<i32> {
                gas::charge(&mut caller, gas::HOST_CALL_FUEL)?;
                let Some(memory) = caller_memory(&mut caller) else {
                    return Err(refuse(&mut caller, VmError::MissingExport("memory".into())));
                };
                let address = match read_guest(&memory, &caller, addr_ptr as u32, 32) {
                    Ok(bytes) => {
                        let mut address: Address = [0u8; 32];
                        address.copy_from_slice(&bytes);
                        address
                    }
                    Err(error) => return Err(refuse(&mut caller, error)),
                };
                let balance = caller.data().state.balance_of(&address).to_le_bytes();
                if let Err(error) = write_guest(&memory, &mut caller, out_ptr as u32, &balance) {
                    return Err(refuse(&mut caller, error));
                }
                Ok(0)
            },
        )
        .map_err(wrap)?;

    // storage_read(key_ptr, key_len, out_ptr, out_cap) -> i32
    // Returns the value length, or -1 when the key is absent. A caller that
    // supplies too small a buffer gets the required length back and can retry.
    //
    // Two charges: the lookup and the key before the lookup, the value's bytes
    // once the host has returned it. A too-small buffer still pays for the
    // value, because the lookup that produced its length has been done.
    linker
        .func_wrap(
            "env",
            "storage_read",
            |mut caller: Caller<'_, CallContext<S>>,
             key_ptr: i32,
             key_len: i32,
             out_ptr: i32,
             out_cap: i32|
             -> wasmtime::Result<i32> {
                // The length is the argument, so an oversized key is refused
                // before it is charged for or copied.
                let key_bytes = key_len as u32 as usize;
                if let Err(error) = check_size("storage key", key_bytes, MAX_KEY_BYTES) {
                    return Err(refuse(&mut caller, error));
                }
                gas::charge(
                    &mut caller,
                    gas::priced(
                        gas::STORAGE_READ_BASE_FUEL,
                        gas::STORAGE_READ_BYTE_FUEL,
                        key_bytes as u64,
                    ),
                )?;
                let Some(memory) = caller_memory(&mut caller) else {
                    return Err(refuse(&mut caller, VmError::MissingExport("memory".into())));
                };
                let key = match read_guest(&memory, &caller, key_ptr as u32, key_len as u32) {
                    Ok(key) => key,
                    Err(error) => return Err(refuse(&mut caller, error)),
                };

                let contract = caller.data().contract;
                // The block's first read of a committed key may go to disk:
                // charged more, before the lookup (GAS-4).
                if caller.data_mut().state.touch_storage(&contract, &key) {
                    gas::charge(&mut caller, gas::STORAGE_COLD_READ_FUEL)?;
                }
                let Some(value) = caller.data().state.storage_get(&contract, &key) else {
                    return Ok(-1);
                };
                gas::charge(
                    &mut caller,
                    gas::priced(0, gas::STORAGE_READ_BYTE_FUEL, value.len() as u64),
                )?;

                let length = value.len() as i32;
                if length > out_cap {
                    // Not an error: report the size so the guest can retry.
                    return Ok(length);
                }
                if let Err(error) = write_guest(&memory, &mut caller, out_ptr as u32, &value) {
                    return Err(refuse(&mut caller, error));
                }
                Ok(length)
            },
        )
        .map_err(wrap)?;

    // storage_write(key_ptr, key_len, val_ptr, val_len)
    //
    // Sizes first, from the arguments; then the charge; then the copy. Nothing
    // is read from the guest that has not been paid for.
    linker
        .func_wrap(
            "env",
            "storage_write",
            |mut caller: Caller<'_, CallContext<S>>,
             key_ptr: i32,
             key_len: i32,
             val_ptr: i32,
             val_len: i32|
             -> wasmtime::Result<()> {
                let (key_bytes, value_bytes) = (key_len as u32 as usize, val_len as u32 as usize);
                if let Err(error) = check_size("storage key", key_bytes, MAX_KEY_BYTES) {
                    return Err(refuse(&mut caller, error));
                }
                if let Err(error) = check_size("storage value", value_bytes, MAX_VALUE_BYTES) {
                    return Err(refuse(&mut caller, error));
                }
                gas::charge(
                    &mut caller,
                    gas::priced(
                        gas::STORAGE_WRITE_BASE_FUEL,
                        gas::STORAGE_WRITE_BYTE_FUEL,
                        (key_bytes + value_bytes) as u64,
                    ),
                )?;
                let Some(memory) = caller_memory(&mut caller) else {
                    return Err(refuse(&mut caller, VmError::MissingExport("memory".into())));
                };
                let key = match read_guest(&memory, &caller, key_ptr as u32, key_len as u32) {
                    Ok(key) => key,
                    Err(error) => return Err(refuse(&mut caller, error)),
                };
                let value = match read_guest(&memory, &caller, val_ptr as u32, val_len as u32) {
                    Ok(value) => value,
                    Err(error) => return Err(refuse(&mut caller, error)),
                };

                let contract = caller.data().contract;
                caller.data_mut().state.storage_set(&contract, key, value);
                Ok(())
            },
        )
        .map_err(wrap)?;

    // block_randomness(out_ptr) -> i32
    // Writes 32 bytes and returns 0, or returns -1 when the chain has no
    // beacon. Nothing is written on failure, so a contract that ignores the
    // return value reads whatever was already in its buffer rather than a value
    // that looks like randomness.
    linker
        .func_wrap(
            "env",
            "block_randomness",
            |mut caller: Caller<'_, CallContext<S>>, out_ptr: i32| -> wasmtime::Result<i32> {
                gas::charge(&mut caller, gas::HOST_CALL_FUEL)?;
                let Some(memory) = caller_memory(&mut caller) else {
                    return Err(refuse(&mut caller, VmError::MissingExport("memory".into())));
                };
                let Some(randomness) = caller.data().state.block_randomness() else {
                    return Ok(-1);
                };
                if let Err(error) = write_guest(&memory, &mut caller, out_ptr as u32, &randomness) {
                    return Err(refuse(&mut caller, error));
                }
                Ok(RANDOMNESS_LEN as i32)
            },
        )
        .map_err(wrap)?;

    // oracle_read(feed_ptr, max_age_blocks, out_ptr) -> i32
    //
    // `max_age_blocks` is a *parameter*, not a field of the result, and that is
    // the whole design. A contract cannot read a price without stating how
    // stale a price it will accept, so the failure mode where an author forgets
    // to check the age is unreachable rather than merely discouraged.
    //
    // Returns 8 on success, -1 for an unknown feed, and -2 for a stale one. The
    // two failures are distinguished because they call for different handling:
    // an unknown feed is a bug in the contract, a stale one is a fact about the
    // world that may resolve on its own.
    linker
        .func_wrap(
            "env",
            "oracle_read",
            |mut caller: Caller<'_, CallContext<S>>,
             feed_ptr: i32,
             max_age_blocks: i64,
             out_ptr: i32|
             -> wasmtime::Result<i32> {
                gas::charge(&mut caller, gas::HOST_CALL_FUEL)?;
                read_oracle(&mut caller, feed_ptr, max_age_blocks, out_ptr, false)
            },
        )
        .map_err(wrap)?;

    // oracle_read_u256(feed_ptr, max_age_blocks, out_ptr) -> i32
    //
    // `oracle_read` with the exact 256-bit price (ADR-066): writes 32
    // little-endian bytes and returns 32, with the same -1 / -2 failures. The
    // 8-byte `oracle_read` stays for contracts already deployed; it clamps a
    // price past u64::MAX to u64::MAX, which is why this exists.
    linker
        .func_wrap(
            "env",
            "oracle_read_u256",
            |mut caller: Caller<'_, CallContext<S>>,
             feed_ptr: i32,
             max_age_blocks: i64,
             out_ptr: i32|
             -> wasmtime::Result<i32> {
                gas::charge(&mut caller, gas::HOST_CALL_FUEL)?;
                read_oracle(&mut caller, feed_ptr, max_age_blocks, out_ptr, true)
            },
        )
        .map_err(wrap)?;

    // oracle_feed_age(feed_ptr) -> i64
    // Blocks since the feed last moved, or -1 if it does not exist. For a
    // contract that wants to log or branch on staleness rather than simply be
    // refused by `oracle_read`.
    linker
        .func_wrap(
            "env",
            "oracle_feed_age",
            |mut caller: Caller<'_, CallContext<S>>, feed_ptr: i32| -> wasmtime::Result<i64> {
                gas::charge(&mut caller, gas::HOST_CALL_FUEL)?;
                let Some(memory) = caller_memory(&mut caller) else {
                    return Err(refuse(&mut caller, VmError::MissingExport("memory".into())));
                };
                let feed_id = match read_guest(&memory, &caller, feed_ptr as u32, 32) {
                    Ok(bytes) => {
                        let mut id = [0u8; 32];
                        id.copy_from_slice(&bytes);
                        id
                    }
                    Err(error) => return Err(refuse(&mut caller, error)),
                };

                Ok(match caller.data().state.oracle_feed(&feed_id) {
                    Some(feed) => caller
                        .data()
                        .state
                        .block_height()
                        .saturating_sub(feed.updated_height)
                        as i64,
                    None => -1,
                })
            },
        )
        .map_err(wrap)?;

    // emit_event(topic_ptr, topic_len, data_ptr, data_len)
    linker
        .func_wrap(
            "env",
            "emit_event",
            |mut caller: Caller<'_, CallContext<S>>,
             topic_ptr: i32,
             topic_len: i32,
             data_ptr: i32,
             data_len: i32|
             -> wasmtime::Result<()> {
                // Size and count first, from the arguments; then the charge;
                // then the copy.
                let (topic_bytes, data_bytes) =
                    (topic_len as u32 as usize, data_len as u32 as usize);
                // The topic had no bound: a call could hold its whole memory
                // as one topic, twice over in the host (PR #549 review).
                if let Err(error) = check_size("event topic", topic_bytes, MAX_EVENT_TOPIC_BYTES) {
                    return Err(refuse(&mut caller, error));
                }
                if let Err(error) = check_size("event payload", data_bytes, MAX_EVENT_BYTES) {
                    return Err(refuse(&mut caller, error));
                }
                let emitted = caller.data().events.len();
                if emitted >= MAX_EVENTS {
                    // Events are output every node must store, so the count is
                    // capped independently of gas.
                    return Err(refuse(
                        &mut caller,
                        VmError::SizeLimit {
                            what: "event count",
                            actual: emitted + 1,
                            limit: MAX_EVENTS,
                        },
                    ));
                }
                gas::charge(
                    &mut caller,
                    gas::priced(
                        gas::HOST_CALL_FUEL,
                        gas::EVENT_BYTE_FUEL,
                        (topic_bytes as u64).saturating_add(data_bytes as u64),
                    ),
                )?;
                let Some(memory) = caller_memory(&mut caller) else {
                    return Err(refuse(&mut caller, VmError::MissingExport("memory".into())));
                };
                let topic = match read_guest(&memory, &caller, topic_ptr as u32, topic_len as u32) {
                    Ok(topic) => topic,
                    Err(error) => return Err(refuse(&mut caller, error)),
                };
                let data = match read_guest(&memory, &caller, data_ptr as u32, data_len as u32) {
                    Ok(data) => data,
                    Err(error) => return Err(refuse(&mut caller, error)),
                };

                let contract = caller.data().contract;
                let event = Event {
                    contract,
                    topic,
                    data,
                };
                caller.data_mut().events.push(event.clone());
                caller.data_mut().state.emit(event);
                Ok(())
            },
        )
        .map_err(wrap)?;

    // host_verify_zkml_proof(...) -> i32. In its own module, with its price.
    crate::zkml::register(linker)?;

    Ok(())
}

#[cfg(test)]
#[path = "runtime_local_fault_tests.rs"]
mod local_fault_tests;
