//! Trading engine throughput.
//!
//! Three numbers decide whether a native DEX belongs in a block at all:
//!
//! 1. **Matching cost per fill.** Every node redoes the block's matching pass.
//!    `MAX_FILLS_PER_BLOCK` is 1024, so a fill that costs a microsecond is a
//!    millisecond of block validation and a fill that costs a hundred is a
//!    tenth of a second — the difference between a bound that is generous and a
//!    bound that is the block time.
//! 2. **Batch clearing cost.** The clearing loop drops intents that miss their
//!    slippage bound and re-prices, which is quadratic in the worst case. The
//!    worst case is one removal per round, and it is attacker-reachable: fill
//!    a batch with bounds that fail in cascade. Measured here directly.
//! 3. **Book reconstruction.** A book is rebuilt from storage each time it is
//!    crossed. The order keys are laid out so no sort is needed; this measures
//!    what is left.
//!
//! What is *not* measured here is storage. These are the pure-arithmetic costs,
//! which is the half that is a property of the design rather than of RocksDB's
//! mood. Whole-block execution is covered by `tests/dex_concurrency_tests.rs`
//! at realistic widths.
//!
//! Run with:
//! ```text
//! cargo bench --bench dex_matching
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use maya_dex::amm::Pool;
use maya_dex::batch::{
    MAX_BATCH_INTENTS, MAX_CLEARING_INTENTS, SwapIntent, clear_batch, clear_batch_within,
    round_cost,
};
use maya_dex::book::{Book, Order, Side};
use maya_dex::clearing::{
    MAX_BLOCK_ROUTES, MAX_ROUTE_CLEARING_WORK, RouteHop, RouteIntent, clear_block,
};
use maya_dex::fees::FeeSchedule;
use maya_dex::matching::{MatchLimits, match_book};
use maya_dex::types::{Direction, PRICE_SCALE};
use std::collections::BTreeMap;
use std::hint::black_box;

/// A pool deep enough that no benchmark trade exhausts it.
fn deep_pool() -> Pool {
    Pool::empty(FeeSchedule::standard())
        .add_liquidity(
            maya_ledger_math::Amount::from_u64(1_000_000_000),
            maya_ledger_math::Amount::from_u64(1_000_000_000),
        )
        .expect("seed")
        .pool
}

/// A book of `depth` orders per side, crossing in the middle.
///
/// Prices fan out from the midpoint so the pass walks the queue rather than
/// filling everything against one level, which is the shape that actually costs
/// something.
fn crossed_book(depth: u32) -> Book {
    let mid = PRICE_SCALE.to_u128().expect("1e24");
    let mut book = Book::new();

    for index in 0..depth {
        let mut id = [0u8; 32];
        id[0..4].copy_from_slice(&index.to_le_bytes());
        id[31] = 1;
        book.insert(Order {
            id,
            owner: [1u8; 32],
            side: Side::Ask,
            price: maya_ledger_math::Amount::from_u128(mid - u128::from(index)),
            amount: maya_ledger_math::Amount::from_u64(1_000),
            remaining: maya_ledger_math::Amount::from_u64(1_000),
            sequence: u64::from(index) * 2,
            expiry: 0,
        })
        .expect("ask");

        let mut id = [0u8; 32];
        id[0..4].copy_from_slice(&index.to_le_bytes());
        id[31] = 2;
        book.insert(Order {
            id,
            owner: [2u8; 32],
            side: Side::Bid,
            price: maya_ledger_math::Amount::from_u128(mid + u128::from(index)),
            amount: maya_ledger_math::Amount::from_u64(1_000),
            remaining: maya_ledger_math::Amount::from_u64(1_000),
            sequence: u64::from(index) * 2 + 1,
            expiry: 0,
        })
        .expect("bid");
    }

    book
}

fn bench_matching(c: &mut Criterion) {
    let fees = FeeSchedule::standard();
    let mut group = c.benchmark_group("matching");

    for depth in [16u32, 128, 512] {
        let book = crossed_book(depth);
        group.bench_function(format!("cross_{depth}_per_side"), |b| {
            b.iter(|| {
                let outcome = match_book(
                    black_box(&book),
                    fees,
                    MatchLimits {
                        max_fills: u32::MAX,
                        height: 1,
                    },
                )
                .expect("match");
                black_box(outcome.fills.len())
            });
        });
    }

    // Reconstruction, separated from crossing: the claim is that the storage
    // key ordering makes this a series of inserts into an already-sorted map
    // rather than a sort.
    let orders = crossed_book(512).orders();
    group.bench_function("rebuild_1024", |b| {
        b.iter_batched(
            Book::new,
            |mut book| {
                for order in &orders {
                    book.insert(*order).expect("insert");
                }
                black_box(book.len())
            },
            BatchSize::SmallInput,
        );
    });

    group.finish();
}

fn bench_batch(c: &mut Criterion) {
    let pool = deep_pool();
    let mut group = c.benchmark_group("batch");

    // The ordinary case: every intent clears on the first pass.
    for count in [8usize, 64, MAX_BATCH_INTENTS] {
        let intents: Vec<SwapIntent> = (0..count)
            .map(|index| SwapIntent {
                id: [index as u8; 32],
                trader: [index as u8; 32],
                direction: if index % 2 == 0 {
                    Direction::BaseToQuote
                } else {
                    Direction::QuoteToBase
                },
                amount_in: maya_ledger_math::Amount::from_u64(100_000 + index as u64 * 977),
                min_out: maya_ledger_math::Amount::from_u64(0),
            })
            .collect();

        group.bench_function(format!("clear_{count}"), |b| {
            b.iter(|| {
                let outcome = clear_batch(black_box(&pool), black_box(&intents)).expect("clear");
                black_box(outcome.price)
            });
        });
    }

    // Every intent's bound fails at once, so the loop removes all of them in
    // its first round: one pricing round, not a cascade. Kept for comparison
    // with the figure recorded before the cascades below existed.
    let hostile: Vec<SwapIntent> = (0..MAX_BATCH_INTENTS)
        .map(|index| SwapIntent {
            id: [index as u8; 32],
            trader: [index as u8; 32],
            direction: Direction::BaseToQuote,
            amount_in: maya_ledger_math::Amount::from_u64(100_000 + index as u64),
            min_out: maya_ledger_math::Amount::from_u64(u64::MAX),
        })
        .collect();

    group.bench_function("clear_full_cascade", |b| {
        b.iter(|| {
            let outcome = clear_batch(black_box(&pool), black_box(&hostile)).expect("clear");
            black_box(outcome.skipped.len())
        });
    });

    // The real cascades: one intent dropped per round, for the whole batch.
    for count in [MAX_BATCH_INTENTS, MAX_CLEARING_INTENTS] {
        let edge = edge_sellers(count);
        let edge_pool = edge_pool();
        report_work(&format!("edge_cascade_{count}"), &edge_pool, &edge);
        group.bench_function(format!("edge_cascade_{count}"), |b| {
            b.iter(|| {
                let outcome = clear_batch(black_box(&edge_pool), black_box(&edge)).expect("clear");
                black_box(outcome.skipped.len())
            });
        });

        let alternating = alternating_bounds(count);
        report_work(&format!("alternating_cascade_{count}"), &pool, &alternating);
        group.bench_function(format!("alternating_cascade_{count}"), |b| {
            b.iter(|| {
                let outcome =
                    clear_batch(black_box(&pool), black_box(&alternating)).expect("clear");
                black_box(outcome.skipped.len())
            });
        });
    }

    group.finish();
}

/// A pool at the lowest usable spot price: one quote unit per `PRICE_SCALE`
/// base units. `ensure_priced` accepts it, and every base-to-quote batch
/// against it prices to zero, so the loop drops one seller per round.
fn edge_pool() -> Pool {
    Pool::empty(FeeSchedule::standard())
        .add_liquidity(
            maya_ledger_math::Amount::from_u128(10u128.pow(27)),
            maya_ledger_math::Amount::from_u64(1_000),
        )
        .expect("seed")
        .pool
}

fn intent_id(tag: u8, index: usize) -> [u8; 32] {
    let mut id = [tag; 32];
    id[..8].copy_from_slice(&(index as u64).to_le_bytes());
    id
}

/// `count` sellers into [`edge_pool`].
fn edge_sellers(count: usize) -> Vec<SwapIntent> {
    (0..count)
        .map(|index| SwapIntent {
            id: intent_id(0xEE, index),
            trader: intent_id(0xEE, index),
            direction: Direction::BaseToQuote,
            amount_in: maya_ledger_math::Amount::from_u64(10u64.pow(18) + index as u64),
            min_out: maya_ledger_math::Amount::from_u64(1),
        })
        .collect()
}

/// `count` intents on [`deep_pool`] whose bounds make every round price the
/// whole batch and then drop exactly one: sellers and buyers alternate in the
/// drop order, each larger than the last, and each bound is one unit above
/// what its intent is paid in the round it is meant to fall in. The payout
/// loop then runs over every survivor every round, the most expensive round
/// the loop has. `report_work` prints whether the construction held.
fn alternating_bounds(count: usize) -> Vec<SwapIntent> {
    let pool = deep_pool();
    let mut intents: Vec<SwapIntent> = (0..count)
        .map(|index| SwapIntent {
            id: intent_id(0xA1, index),
            trader: intent_id(0xA1, index),
            direction: if index % 2 == 0 {
                Direction::BaseToQuote
            } else {
                Direction::QuoteToBase
            },
            amount_in: maya_ledger_math::Amount::from_u64(1_000_000 + index as u64 * 10_000),
            min_out: maya_ledger_math::Amount::ZERO,
        })
        .collect();
    // Intent `m` is the `m`-th to fall. Its payout at every earlier round is
    // the most its bound may ask; its payout at round `m`, plus one, is the
    // least that makes it fall there.
    let mut floor = vec![maya_ledger_math::Amount::MAX; count];
    let mut at_turn = vec![maya_ledger_math::Amount::ZERO; count];
    for round in 0..count {
        let outcome = clear_batch(&pool, &intents[round..]).expect("price");
        for trade in &outcome.cleared {
            let index = intents
                .iter()
                .position(|intent| intent.id == trade.id)
                .expect("known");
            if index == round {
                at_turn[index] = trade.amount_out;
            } else {
                floor[index] = floor[index].min(trade.amount_out);
            }
        }
    }
    for (index, intent) in intents.iter_mut().enumerate() {
        let bound = at_turn[index].checked_add(maya_ledger_math::Amount::from_u64(1));
        intent.min_out = bound
            .filter(|bound| *bound <= floor[index])
            .unwrap_or(floor[index]);
    }
    intents
}

/// Prints the work a batch takes, in `round_cost` units, beside a full
/// cascade of its size, so the output says whether the case really cascades.
fn report_work(name: &str, pool: &Pool, intents: &[SwapIntent]) {
    let mut budget = u64::MAX;
    let outcome = clear_batch_within(pool, intents, &mut budget).expect("clear");
    let full: u64 = (1..=intents.len()).map(round_cost).sum();
    eprintln!(
        "{name}: {} work units (a full cascade of {} is {full}); {} cleared",
        u64::MAX - budget,
        intents.len(),
        outcome.cleared.len()
    );
}

type Flood = (
    BTreeMap<[u8; 32], Pool>,
    BTreeMap<[u8; 32], Vec<SwapIntent>>,
    Vec<RouteIntent>,
);

/// The route-pass attack at the block's route ceiling: a full batch of
/// `swaps` on one pool, and `MAX_BLOCK_ROUTES` routes through it whose final
/// bound nothing meets, so none joins and each pass re-clears that pool.
fn route_flood(pool: Pool, swaps: Vec<SwapIntent>) -> Flood {
    let hub = [0xE0; 32];
    let exit = [0xE1; 32];
    let pools = BTreeMap::from([(hub, pool), (exit, deep_pool())]);
    let swaps = BTreeMap::from([(hub, swaps)]);
    let routes = (0..MAX_BLOCK_ROUTES)
        .map(|index| RouteIntent {
            id: intent_id(0xC0, index),
            trader: intent_id(0xC0, index),
            hops: vec![
                RouteHop {
                    pair: hub,
                    direction: Direction::BaseToQuote,
                },
                RouteHop {
                    pair: exit,
                    direction: Direction::BaseToQuote,
                },
            ],
            amount_in: maya_ledger_math::Amount::from_u64(1_000),
            min_out: maya_ledger_math::Amount::MAX,
            weight: maya_ledger_math::Amount::from_u64(index as u64),
        })
        .collect();
    (pools, swaps, routes)
}

fn bench_block(c: &mut Criterion) {
    let mut group = c.benchmark_group("block");
    let cases = [
        (
            "edge",
            route_flood(edge_pool(), edge_sellers(MAX_BATCH_INTENTS)),
        ),
        (
            "alternating",
            route_flood(deep_pool(), alternating_bounds(MAX_BATCH_INTENTS)),
        ),
    ];
    for (name, (pools, swaps, routes)) in &cases {
        let clearing = clear_block(pools, swaps, routes).expect("clear");
        let joined = clearing
            .routes
            .iter()
            .filter(|route| route.amount_out.is_some())
            .count();
        eprintln!(
            "{name}_flood_{MAX_BLOCK_ROUTES}_routes: route work {} of {MAX_ROUTE_CLEARING_WORK}; {joined} routes joined",
            clearing.route_work
        );
        group.bench_function(format!("{name}_flood_{MAX_BLOCK_ROUTES}_routes"), |b| {
            b.iter(|| {
                let clearing = clear_block(black_box(pools), black_box(swaps), black_box(routes))
                    .expect("clear");
                black_box(clearing.route_work)
            });
        });
    }
    group.finish();
}

fn bench_curve(c: &mut Criterion) {
    // The single swap, for scale. Everything above is some number of these plus
    // bookkeeping, so a reader who wants to know where the time goes needs this
    // one first.
    let pool = deep_pool();
    c.bench_function("swap_exact_in", |b| {
        b.iter(|| {
            let outcome = pool
                .swap_exact_in(
                    black_box(Direction::BaseToQuote),
                    black_box(maya_ledger_math::Amount::from_u64(1_000_000)),
                )
                .expect("swap");
            black_box(outcome.amount_out)
        });
    });
}

criterion_group!(
    benches,
    bench_curve,
    bench_matching,
    bench_batch,
    bench_block
);
criterion_main!(benches);
