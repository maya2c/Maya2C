//! One validator as a sans-IO state machine: messages in, messages out.
//!
//! The protocol is Narwhal's certified DAG: propose a vertex, collect a quorum of
//! votes, broadcast the certificate, advance once a quorum of certificates of the
//! round are held. Lost messages are recovered by re-broadcast on
//! [`Validator::tick`] and by fetching missing parents from whoever sent the
//! child, so the engine is live over a lossy, reordering network.
//!
//! Every proposal, vote and certificate is checked through the
//! [`Authenticator`], so the transport's idea of who sent a message is never
//! trusted for anything but where to send a `Fetch` reply.
//!
//! Time is whatever the caller passes in milliseconds; the engine never
//! reads a clock, so a simulator can drive it deterministically.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::auth::{Authenticator, Equivocation, SignContext, SignKind, Unauthenticated};
use crate::commit::{Committer, SubDag};
use crate::dag::Dag;
use crate::vertex::{Certificate, Committee, Digest, Payload, ValidatorId, Vertex, VertexHeader};

/// Rounds kept behind the last committed anchor before garbage collection.
pub const GC_DEPTH: u64 = 50;

/// How far above the rounds it holds a node buffers certificates still
/// waiting for parents. With one certificate per slot that bounds the buffer
/// to about `committee × (BUFFER_ROUNDS + held rounds)`; without it, each
/// certificate a peer sent ahead was kept, and each drain scans the buffer.
pub const BUFFER_ROUNDS: u64 = 2 * GC_DEPTH;

/// What validators say to each other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// An uncertified vertex, asking for votes, signed by its author.
    Propose {
        /// The vertex.
        vertex: Vertex,
        /// Its author's signature over the vertex digest.
        signature: Vec<u8>,
    },
    /// A vote for `digest`, sent to the vertex's author.
    Vote {
        /// Vertex voted for.
        digest: Digest,
        /// Its round.
        round: u64,
        /// The voter.
        voter: ValidatorId,
        /// The voter's signature over `digest`.
        signature: Vec<u8>,
    },
    /// A certified vertex.
    Cert(Certificate),
    /// A request for a certificate the sender is missing.
    Fetch(Digest),
}

/// Where a message goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dest {
    /// Every other validator.
    All,
    /// One validator.
    To(ValidatorId),
}

/// What one step produced.
#[derive(Clone, Debug, Default)]
pub struct Output {
    /// Messages to deliver.
    pub sends: Vec<(Dest, Message)>,
    /// Certificates newly ordered, in commit order: `sub_dags` flattened.
    pub committed: Vec<Certificate>,
    /// The same certificates grouped by the anchor that ordered them.
    pub sub_dags: Vec<SubDag>,
    /// Conflicting signed proposals seen, for the staking module.
    pub equivocations: Vec<Equivocation>,
    /// Certificates this step verified and inserted into the DAG, own ones
    /// included: the only certificates a node may persist. A certificate
    /// that arrives is not one of these until its signatures check and its
    /// parents are held, which may be several steps later. Carried whole,
    /// not by digest: the same step may commit and collect it below the
    /// horizon before the caller could look it up.
    pub inserted: Vec<Certificate>,
}

/// Largest single payload a vertex may carry on its own, past `max_batch_bytes`.
/// It equals the transaction cap, so a lone payload the byte bound cannot fit
/// is still proposed rather than starved.
pub const LONE_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Takes the next batch off `queue`: whole payloads in order while both the
/// count and the byte bound allow. A payload over the byte bound is sent alone
/// rather than dropped or left to stall the queue; it is the only payload of
/// its vertex, which `within_batch_bound` checks on receipt.
fn take_batch(queue: &mut VecDeque<Payload>, batch_size: usize, max_bytes: usize) -> Vec<Payload> {
    let mut batch = Vec::new();
    let mut bytes = 0usize;
    while batch.len() < batch_size {
        let Some(next) = queue.front() else {
            break;
        };
        if bytes + next.len() > max_bytes {
            if batch.is_empty() {
                batch.extend(queue.pop_front());
            }
            break;
        }
        bytes += next.len();
        batch.extend(queue.pop_front());
    }
    batch
}

/// Starts a new `(start, sent)` window once `interval` has passed, and says
/// whether it still has room under `budget`.
fn window_open(window: &mut (u64, u32), now_ms: u64, interval: u64, budget: u32) -> bool {
    if now_ms.saturating_sub(window.0) >= interval {
        *window = (now_ms, 0);
    }
    window.1 < budget
}

/// Whether a vertex's payloads fit the receive bound: within `max_bytes`, or a
/// single payload no larger than `LONE_PAYLOAD_BYTES` (see `take_batch`).
fn within_batch_bound(v: &Vertex, max_bytes: usize) -> bool {
    let bytes = v.payload_bytes();
    bytes <= max_bytes || (v.batch.len() == 1 && bytes <= LONE_PAYLOAD_BYTES)
}

/// Engine parameters.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    /// Most transactions per vertex.
    pub batch_size: usize,
    /// Most payload bytes per vertex. A vertex over it is not voted for, so
    /// one author cannot make every validator hold an unbounded proposal.
    pub max_batch_bytes: usize,
    /// How long to wait for an anchor before advancing without it.
    pub anchor_timeout_ms: u64,
    /// The committee epoch this engine instance runs; bound into every digest.
    pub epoch: u64,
    /// Least time between two of this validator's proposals, unless a full
    /// batch is waiting. Zero (the simulator's value) advances as fast as
    /// certificates arrive, which on an idle network is a stream of empty
    /// vertices; a node paces itself so an idle chain costs little.
    pub min_round_interval_ms: u64,
    /// Least time between two re-broadcasts of this validator's pending
    /// proposal or latest certificate. A re-broadcast only recovers a lost
    /// message; sending a full vertex — megabytes when its batch is full — on
    /// every tick made each peer decode and discard it every tick. Zero (the
    /// simulator's value) re-broadcasts on every tick, as before.
    pub resend_interval_ms: u64,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            batch_size: 500,
            max_batch_bytes: 4 * 1024 * 1024,
            anchor_timeout_ms: 1_000,
            epoch: 0,
            min_round_interval_ms: 0,
            resend_interval_ms: 0,
        }
    }
}

/// A validator. Without a type argument it is the simulator's
/// [`Unauthenticated`] validator.
#[derive(Debug)]
pub struct Validator<A = Unauthenticated> {
    id: ValidatorId,
    committee: Committee,
    params: Params,
    auth: A,
    /// Whether this instance proposes and votes. An observer (a full node
    /// without a validator key) runs the same DAG and commit rule on
    /// certificates alone and derives the same blocks.
    voting: bool,
    dag: Dag,
    committer: Committer,
    /// Round of the vertex most recently proposed.
    round: u64,
    /// Own vertex awaiting votes, and the signed votes so far.
    pending: Option<(Vertex, BTreeMap<ValidatorId, Vec<u8>>)>,
    /// `pending`'s digest, kept beside it: a vertex digest hashes the whole
    /// payload, and every vote and certificate would otherwise rehash it.
    pending_digest: Option<Digest>,
    /// One vote per (round, author): the rule that makes equivocation
    /// uncertifiable.
    voted: BTreeMap<(u64, ValidatorId), Digest>,
    /// The first signed proposal seen per (round, author), kept to prove an
    /// equivocation when a second one arrives.
    seen: BTreeMap<(u64, ValidatorId), (VertexHeader, Vec<u8>, Digest)>,
    /// Certificates waiting for parents.
    buffer: BTreeMap<Digest, Certificate>,
    mempool: VecDeque<Payload>,
    /// When the node first had a quorum for `round` without the anchor.
    waiting_since: Option<(u64, u64)>,
    /// When this validator last proposed, for `min_round_interval_ms`.
    last_proposed_ms: u64,
    /// When `tick` last re-broadcast, for `resend_interval_ms`.
    last_resend_ms: u64,
    /// When a re-delivered buffered certificate last re-requested its
    /// ancestors, for `resend_interval_ms`: a peer replaying one certificate
    /// gets at most one round of fetches per interval out of this node.
    last_refetch_ms: u64,
    /// Fetch replies sent to each member in the current `resend_interval_ms`
    /// window: (window start, replies). A reply can be a whole certificate,
    /// so an unanswered budget is an amplifier for anyone who can send a
    /// 33-byte `Fetch`.
    fetch_replies: BTreeMap<ValidatorId, (u64, u32)>,
    /// Fetch replies sent to anyone in the current window: (window start,
    /// replies). `from` is the sender a frame claims, not one the transport
    /// authenticated, so a per-member budget alone multiplies by every id a
    /// requester is willing to claim.
    fetch_replies_total: (u64, u32),
    /// The horizon moved since the buffer was last drained. Parents at or
    /// below it count as held, so a buffered certificate may be ready
    /// although nothing it waited for arrived; without a drain it stayed
    /// buffered for good, and an engine resumed past its gap never advanced.
    drain_due: bool,
    /// A certificate was inserted, or the node resumed, since the commit
    /// rule last ran. The rule is a pure function of the DAG and of what was
    /// committed, so without either it would find nothing; running it on
    /// every message made each message cost a scan of every uncommitted
    /// round while commits stall.
    commit_due: bool,
}

impl Validator<Unauthenticated> {
    /// SIM: validator `id` with the shared genesis and no signatures.
    pub fn new(id: ValidatorId, committee: Committee, params: Params) -> Self {
        Self::with_auth(id, committee, params, Unauthenticated)
    }
}

impl<A: Authenticator> Validator<A> {
    /// Validator `id`, signing and verifying through `auth`.
    pub fn with_auth(id: ValidatorId, committee: Committee, params: Params, auth: A) -> Self {
        let genesis = Certificate::genesis_in(params.epoch, &committee);
        Self {
            id,
            committee,
            params,
            auth,
            voting: true,
            dag: Dag::new(genesis),
            committer: Committer::new(),
            round: 0,
            pending: None,
            pending_digest: None,
            voted: BTreeMap::new(),
            seen: BTreeMap::new(),
            buffer: BTreeMap::new(),
            mempool: VecDeque::new(),
            waiting_since: None,
            last_proposed_ms: 0,
            last_resend_ms: 0,
            last_refetch_ms: 0,
            fetch_replies: BTreeMap::new(),
            fetch_replies_total: (0, 0),
            drain_due: false,
            commit_due: false,
        }
    }

    /// A non-voting observer: follows certificates, commits, never signs.
    pub fn observer(committee: Committee, params: Params, auth: A) -> Self {
        let mut v = Self::with_auth(ValidatorId::MAX, committee, params, auth);
        v.voting = false;
        v
    }

    /// Queues a transaction for a future vertex.
    pub fn submit(&mut self, tx: impl Into<Payload>) {
        self.mempool.push_back(tx.into());
    }

    /// Transactions not yet proposed.
    pub fn mempool_len(&self) -> usize {
        self.mempool.len()
    }

    /// The local DAG.
    pub fn dag(&self) -> &Dag {
        &self.dag
    }

    /// Committed anchors, in order.
    pub fn anchors(&self) -> &[Digest] {
        self.committer.anchors()
    }

    /// Round most recently proposed.
    pub fn round(&self) -> u64 {
        self.round
    }

    /// Round of the last committed anchor.
    pub fn last_committed_round(&self) -> u64 {
        self.committer.last_committed_round()
    }

    /// The committee epoch.
    pub fn epoch(&self) -> u64 {
        self.params.epoch
    }

    /// Restores a vote this validator cast before a restart, so it cannot
    /// vote for a different vertex in the same slot afterwards.
    pub fn restore_vote(&mut self, round: u64, author: ValidatorId, digest: Digest) {
        self.voted.entry((round, author)).or_insert(digest);
    }

    /// Restores one of this validator's own signed proposals from before a
    /// restart. The newest becomes pending again and sets the round, so the
    /// validator re-broadcasts it rather than signing a second vertex for a
    /// round it already proposed in — which would be an equivocation.
    ///
    /// Call for every recorded proposal, oldest first, *before* replaying
    /// certificates, and before [`Validator::start`].
    pub fn restore_proposal(&mut self, vertex: Vertex, signature: Vec<u8>) {
        if vertex.author != self.id || vertex.epoch != self.params.epoch {
            return;
        }
        let digest = vertex.digest();
        self.voted.insert((vertex.round, self.id), digest);
        self.seen.insert(
            (vertex.round, self.id),
            (vertex.header(), signature.clone(), digest),
        );
        if vertex.round >= self.round {
            self.round = vertex.round;
            self.last_proposed_ms = vertex.timestamp_ms;
            let mut votes = BTreeMap::new();
            votes.insert(self.id, signature);
            self.pending = Some((vertex, votes));
            self.pending_digest = Some(digest);
        }
    }

    /// Resumes after a gap the DAG cannot fill (ADR-038): the node imported
    /// blocks up to the anchor at `round` instead of deriving them, so it
    /// treats that anchor as committed, forgets everything below the new
    /// garbage-collection horizon, and stops waiting on a proposal for a
    /// round the network left long ago. It never moves anything backwards,
    /// so it can only sign rounds above every round it signed before.
    pub fn resume_after(&mut self, round: u64) {
        if round <= self.committer.last_committed_round() {
            return;
        }
        self.committer.resume_at(round);
        // The horizon goes to `round` itself, not `GC_DEPTH` below it: a
        // certificate at or below the horizon is inserted without its
        // parents, so the engine joins the current rounds after fetching at
        // most one round, instead of ~50 rounds of history over a gossip
        // fetch path that loses replies under load (measured in the
        // 2026-10-04 rehearsals). Nothing at or below it is ever proposed
        // or voted on again, so dropping those records cannot let this
        // validator sign a slot twice.
        let horizon = round;
        self.dag.collect_below(horizon);
        self.committer.collect_below(horizon);
        self.voted = self.voted.split_off(&(horizon, 0));
        self.seen = self.seen.split_off(&(horizon, 0));
        self.buffer.retain(|_, c| c.vertex.round >= horizon);
        // Inserted on the next step, which has an `Output` to report them in.
        self.drain_due = true;
        self.commit_due = true;
        if self.round < round {
            self.round = round;
            self.pending = None;
            self.pending_digest = None;
            self.waiting_since = None;
        }
    }

    /// Proposes round 1.
    pub fn start(&mut self, now_ms: u64) -> Output {
        let mut out = Output::default();
        if self.voting {
            self.try_advance(now_ms, &mut out);
        }
        out
    }

    /// Handles one message from `from`.
    pub fn handle(&mut self, now_ms: u64, from: ValidatorId, msg: Message) -> Output {
        let mut out = Output::default();
        match msg {
            Message::Propose { vertex, signature } => {
                self.on_propose(from, vertex, &signature, &mut out);
            }
            Message::Vote {
                digest,
                round,
                voter,
                signature,
            } => self.on_vote(digest, round, voter, signature, &mut out),
            Message::Cert(c) => self.on_cert(now_ms, from, c, &mut out),
            Message::Fetch(d) => self.on_fetch(now_ms, from, d, &mut out),
        }
        self.progress(now_ms, &mut out);
        out
    }

    /// Answers a fetch, at most [`Self::fetch_budget`] times per member per
    /// `resend_interval_ms`. An honest node asks for at most twice the
    /// committee per gap it finds (`fetch_missing`), so twice that again is
    /// room for a retry; past it the fetch is dropped and asked again later.
    /// All members together get twice one member's budget: room for two
    /// nodes catching up at once, and a ceiling no claimed `from` can raise.
    /// The price: anyone who can publish on the BFT topic can spend that
    /// ceiling (about 8n frames per interval) and starve every member's
    /// replies here until it resets; a starved node falls back on attested
    /// catch-up (ADR-150 item 4).
    fn on_fetch(&mut self, now_ms: u64, from: ValidatorId, d: Digest, out: &mut Output) {
        if from >= self.committee.size() {
            return;
        }
        let Some(c) = self.dag.by_digest(&d).or_else(|| self.buffer.get(&d)) else {
            return;
        };
        let budget = self.fetch_budget();
        let interval = self.params.resend_interval_ms;
        let member = self.fetch_replies.entry(from).or_insert((now_ms, 0));
        if !window_open(member, now_ms, interval, budget)
            || !window_open(
                &mut self.fetch_replies_total,
                now_ms,
                interval,
                budget.saturating_mul(2),
            )
        {
            return;
        }
        member.1 += 1;
        self.fetch_replies_total.1 += 1;
        out.sends.push((Dest::To(from), Message::Cert(c.clone())));
    }

    fn fetch_budget(&self) -> u32 {
        4 * u32::from(self.committee.size())
    }

    /// Periodic work: re-broadcast what may have been lost, and advance past
    /// an anchor that timed out.
    pub fn tick(&mut self, now_ms: u64) -> Output {
        let mut out = Output::default();
        let due = now_ms.saturating_sub(self.last_resend_ms) >= self.params.resend_interval_ms;
        if due {
            self.last_resend_ms = now_ms;
            if let Some((v, votes)) = &self.pending {
                // Always there: `pending` is only ever set with this
                // validator's own signature in it. Were it not, nothing is
                // sent, rather than a frame with an empty signature that
                // every peer would refuse.
                if let Some(signature) = votes.get(&self.id) {
                    out.sends.push((
                        Dest::All,
                        Message::Propose {
                            vertex: v.clone(),
                            signature: signature.clone(),
                        },
                    ));
                }
            } else if let Some(c) = self.dag.get(self.round, self.id) {
                out.sends.push((Dest::All, Message::Cert(c.clone())));
            }
        }
        self.progress(now_ms, &mut out);
        out
    }

    fn on_propose(&mut self, from: ValidatorId, v: Vertex, signature: &[u8], out: &mut Output) {
        if !self.voting
            || v.epoch != self.params.epoch
            || v.round == 0
            || !self.in_round_window(v.round)
            || v.parents.len() > usize::from(self.committee.size())
            || v.author >= self.committee.size()
            || v.batch.len() > self.params.batch_size
            || !within_batch_bound(&v, self.params.max_batch_bytes)
        {
            return;
        }
        let digest = v.digest();
        if !self
            .auth
            .verify(v.author, v.epoch, v.round, v.author, &digest, signature)
        {
            return;
        }
        if !self.record_proposal(&v, signature, digest, out) {
            return;
        }
        let probe = Certificate {
            vertex: v,
            votes: Vec::new(),
            signatures: Vec::new(),
        };
        let missing = self.dag.missing_parents(&probe);
        if !missing.is_empty() {
            for d in missing {
                out.sends.push((Dest::To(from), Message::Fetch(d)));
            }
            return; // the author re-proposes on its next tick
        }
        let v = probe.vertex;
        let quorum_parents = self.has_parent_quorum(&v)
            && v.parents.windows(2).all(|w| w[0] < w[1])
            && v.parents.iter().all(|p| {
                self.dag
                    .by_digest(p)
                    .is_none_or(|c| c.vertex.round + 1 == v.round)
            });
        if !quorum_parents {
            return;
        }
        let slot = self.voted.entry((v.round, v.author)).or_insert(digest);
        if *slot == digest {
            out.sends.push((
                Dest::To(v.author),
                Message::Vote {
                    digest,
                    round: v.round,
                    voter: self.id,
                    signature: self.auth.sign(
                        SignContext {
                            kind: SignKind::Vote,
                            epoch: v.epoch,
                            round: v.round,
                            author: v.author,
                        },
                        &digest,
                    ),
                },
            ));
        }
    }

    /// Remembers the first signed proposal per slot; reports a second,
    /// different one as an equivocation. Returns whether `v` may be voted for.
    fn record_proposal(
        &mut self,
        v: &Vertex,
        signature: &[u8],
        digest: Digest,
        out: &mut Output,
    ) -> bool {
        let slot = (v.round, v.author);
        match self.seen.get(&slot) {
            None => {
                self.seen
                    .insert(slot, (v.header(), signature.to_vec(), digest));
                true
            }
            Some((_, _, first_digest)) if *first_digest == digest => true,
            Some((first, first_signature, _)) => {
                out.equivocations.push(Equivocation {
                    first: first.clone(),
                    first_signature: first_signature.clone(),
                    second: v.header(),
                    second_signature: signature.to_vec(),
                });
                false
            }
        }
    }

    fn on_vote(
        &mut self,
        digest: Digest,
        round: u64,
        voter: ValidatorId,
        signature: Vec<u8>,
        out: &mut Output,
    ) {
        let Some((vertex, votes)) = &mut self.pending else {
            return;
        };
        if vertex.round != round
            || self.pending_digest != Some(digest)
            || voter >= self.committee.size()
            || votes.contains_key(&voter)
            || !self.auth.verify(
                voter,
                vertex.epoch,
                vertex.round,
                vertex.author,
                &digest,
                &signature,
            )
        {
            return;
        }
        votes.insert(voter, signature);
        if self.committee.is_quorum(votes.keys().copied()) {
            let (voters, signatures) = votes.iter().map(|(v, s)| (*v, s.clone())).unzip();
            let cert = Certificate {
                vertex: vertex.clone(),
                votes: voters,
                signatures,
            };
            self.pending = None;
            out.sends.push((Dest::All, Message::Cert(cert.clone())));
            self.accept(cert, digest, self.id, out);
        }
    }

    fn on_cert(&mut self, now_ms: u64, from: ValidatorId, c: Certificate, out: &mut Output) {
        if c.vertex.epoch != self.params.epoch
            || !c.is_well_formed(&self.committee)
            || c.vertex.parents.len() > usize::from(self.committee.size())
        {
            return;
        }
        // Before the digest and the signatures: `accept` drops a certificate
        // below the horizon or past the buffer ceiling anyway, and hashing a
        // full vertex plus a quorum of verifications is the expensive part.
        if !self.in_round_window(c.vertex.round) {
            return;
        }
        // A held slot answers before the digest does: certification leaves one
        // certificate per slot, and the DAG refuses a second anyway, so a
        // re-broadcast need not be hashed — which for a full vertex is
        // megabytes — to be recognised.
        if self.dag.get(c.vertex.round, c.vertex.author).is_some() {
            return;
        }
        let digest = c.digest();
        // Before the signatures: a re-broadcast of a held certificate costs a
        // lookup, not a quorum of verifications.
        if self.dag.contains(&digest) {
            return;
        }
        // Still waiting on parents: ask again. The first fetch, or its reply,
        // may have been lost, and nothing else would ever re-request it.
        if self.buffer.contains_key(&digest) {
            if now_ms.saturating_sub(self.last_refetch_ms) >= self.params.resend_interval_ms {
                self.last_refetch_ms = now_ms;
                self.fetch_missing(digest, from, out);
            }
            return;
        }
        let authentic = c.votes.iter().zip(&c.signatures).all(|(voter, sig)| {
            self.auth.verify(
                *voter,
                c.vertex.epoch,
                c.vertex.round,
                c.vertex.author,
                &digest,
                sig,
            )
        });
        if authentic {
            self.accept(c, digest, from, out);
        }
    }

    fn accept(&mut self, c: Certificate, digest: Digest, from: ValidatorId, out: &mut Output) {
        if self.dag.contains(&digest) || c.vertex.round < self.dag.gc_round() {
            return;
        }
        if !self.dag.missing_parents(&c).is_empty() {
            if c.vertex.round > self.buffer_ceiling() {
                // Too far ahead to wait for: dropped, not buffered, so the
                // buffer stays within `BUFFER_ROUNDS` rounds of what this node
                // holds (one certificate per slot). Once it is that close
                // again, re-broadcasts and fetches bring the round back.
                return;
            }
            // Buffered first: `fetch_missing` walks from the buffer.
            self.buffer.insert(digest, c);
            self.fetch_missing(digest, from, out);
            return;
        }
        if !self.has_parent_quorum(&c.vertex) {
            return;
        }
        // Our own vertex certified by someone else's broadcast (or replayed
        // from disk after a restart): nothing is pending any more.
        if self.pending.is_some() && self.pending_digest == Some(digest) {
            self.pending = None;
        }
        if self.dag.insert_digested(c, digest) {
            self.report_inserted(&digest, out);
        }
        self.drain_buffer(out);
    }

    /// Highest round a certificate waiting for parents may be buffered at:
    /// [`BUFFER_ROUNDS`] above the newer of the highest round held and the
    /// horizon (after a resume the DAG may hold nothing yet).
    fn buffer_ceiling(&self) -> u64 {
        self.dag
            .highest_round()
            .max(self.dag.gc_round())
            .saturating_add(BUFFER_ROUNDS)
    }

    /// Whether `round` is one this node can still use: not below the
    /// collection horizon, and within [`Self::buffer_ceiling`]. A proposal or
    /// certificate outside it would be stored, fetched for or verified for
    /// nothing. (The parent cap beside it: a round holds at most one
    /// certificate per member, so no honest vertex lists more parents.)
    fn in_round_window(&self, round: u64) -> bool {
        round >= self.dag.gc_round() && round <= self.buffer_ceiling()
    }

    /// Fetches from `from` the ancestors buffered certificate `digest` waits
    /// on, through parents that are themselves buffered: each once, and at
    /// most two committees' worth per call. Every fetch is a gossip frame the
    /// whole network carries, so one inbound certificate must not turn into
    /// a fetch per edge of a long stuck chain; what the cap leaves out is
    /// asked for on the next retry.
    fn fetch_missing(&self, digest: Digest, from: ValidatorId, out: &mut Output) {
        let cap = 2 * usize::from(self.committee.size());
        let mut asked = 0;
        let mut stack = vec![digest];
        let mut seen = BTreeSet::new();
        while let Some(d) = stack.pop() {
            if !seen.insert(d) {
                continue;
            }
            let Some(c) = self.buffer.get(&d) else {
                continue;
            };
            for p in self.dag.missing_parents(c) {
                if self.buffer.contains_key(&p) {
                    stack.push(p);
                } else if asked < cap && seen.insert(p) {
                    asked += 1;
                    out.sends.push((Dest::To(from), Message::Fetch(p)));
                }
            }
        }
    }

    /// Whether `v`'s parents, all held, were authored by a quorum of weight
    /// in the round just before `v`'s. Genesis has none and needs none. At
    /// or below the collection horizon the parents are gone and cannot be
    /// weighed — the exemption `Dag::missing_parents` makes — so only
    /// `is_well_formed`'s head-count floor applies there. Elsewhere a parent
    /// not held, or from another round, counts for nothing.
    fn has_parent_quorum(&self, v: &Vertex) -> bool {
        v.round == 0
            || v.round <= self.dag.gc_round()
            || self.committee.is_quorum(v.parents.iter().filter_map(|p| {
                self.dag
                    .by_digest(p)
                    .filter(|c| c.vertex.round + 1 == v.round)
                    .map(|c| c.vertex.author)
            }))
    }

    /// Copies a certificate just inserted into `out.inserted`, while the DAG
    /// still holds it.
    fn report_inserted(&mut self, digest: &Digest, out: &mut Output) {
        self.commit_due = true;
        if let Some(c) = self.dag.by_digest(digest) {
            out.inserted.push(c.clone());
        }
    }

    /// Inserts buffered certificates whose parents have arrived.
    fn drain_buffer(&mut self, out: &mut Output) {
        loop {
            let ready: Vec<Digest> = self
                .buffer
                .iter()
                .filter(|(_, c)| self.dag.missing_parents(c).is_empty())
                .map(|(d, _)| *d)
                .collect();
            if ready.is_empty() {
                return;
            }
            for d in ready {
                if let Some(c) = self.buffer.remove(&d)
                    && self.has_parent_quorum(&c.vertex)
                    && self.dag.insert_digested(c, d)
                {
                    self.report_inserted(&d, out);
                }
            }
        }
    }

    fn progress(&mut self, now_ms: u64, out: &mut Output) {
        let sub_dags = if std::mem::take(&mut self.commit_due) {
            self.committer
                .try_commit_sub_dags(&self.dag, &self.committee)
        } else {
            Vec::new()
        };
        if !sub_dags.is_empty() {
            let horizon = self
                .committer
                .last_committed_round()
                .saturating_sub(GC_DEPTH);
            // Only a horizon that moved can make a buffered certificate ready.
            self.drain_due |= horizon > self.dag.gc_round();
            self.dag.collect_below(horizon);
            self.committer.collect_below(horizon);
            self.voted = self.voted.split_off(&(horizon, 0));
            self.seen = self.seen.split_off(&(horizon, 0));
            self.buffer.retain(|_, c| c.vertex.round >= horizon);
        }
        if std::mem::take(&mut self.drain_due) {
            self.drain_buffer(out);
        }
        out.committed
            .extend(sub_dags.iter().flat_map(|s| s.certificates.iter().cloned()));
        out.sub_dags.extend(sub_dags);
        if self.voting {
            self.try_advance(now_ms, out);
        }
    }

    /// Proposes the next round once this round has a quorum (and, in an
    /// anchor round, the anchor or a timeout).
    fn try_advance(&mut self, now_ms: u64, out: &mut Output) {
        loop {
            let round = self.round;
            // Our own vertex need not be among the quorum: a slow certificate
            // must not stall the node, which is what lets it tolerate loss.
            if !self
                .committee
                .is_quorum(self.dag.round(round).map(|c| c.vertex.author))
            {
                return;
            }
            if let Some(leader) = self.committee.leader(round)
                && round > 0
                && self.dag.get(round, leader).is_none()
            {
                match self.waiting_since {
                    Some((r, since)) if r == round => {
                        if now_ms.saturating_sub(since) < self.params.anchor_timeout_ms {
                            return;
                        }
                    }
                    _ => {
                        self.waiting_since = Some((round, now_ms));
                        return;
                    }
                }
            }
            let full = self.mempool.len() >= self.params.batch_size;
            let early =
                now_ms.saturating_sub(self.last_proposed_ms) < self.params.min_round_interval_ms;
            if round > 0 && early && !full {
                return; // the next tick retries
            }
            self.propose(round + 1, now_ms, out);
        }
    }

    /// Takes the next batch off the queue, within both the count and the byte
    /// bound.
    fn next_batch(&mut self) -> Vec<Payload> {
        take_batch(
            &mut self.mempool,
            self.params.batch_size,
            self.params.max_batch_bytes,
        )
    }

    fn propose(&mut self, round: u64, now_ms: u64, out: &mut Output) {
        let mut parents: Vec<Digest> = self.dag.round_digests(round - 1);
        parents.sort_unstable();
        // A vertex that never gathered a quorum is abandoned; its
        // transactions go back to the front of the queue, not into the void.
        if let Some((abandoned, _)) = self.pending.take() {
            for tx in abandoned.batch.into_iter().rev() {
                self.mempool.push_front(tx);
            }
        }
        let vertex = Vertex {
            epoch: self.params.epoch,
            round,
            author: self.id,
            timestamp_ms: now_ms,
            parents,
            batch: self.next_batch(),
        };
        let digest = vertex.digest();
        let signature = self.auth.sign(
            SignContext {
                kind: SignKind::Proposal,
                epoch: self.params.epoch,
                round,
                author: self.id,
            },
            &digest,
        );
        self.voted.insert((round, self.id), digest);
        self.seen.insert(
            (round, self.id),
            (vertex.header(), signature.clone(), digest),
        );
        self.round = round;
        self.waiting_since = None;
        self.last_proposed_ms = now_ms;
        // Our own vote counts; with a committee of one that is a quorum.
        let mut votes = BTreeMap::new();
        votes.insert(self.id, signature.clone());
        self.pending = Some((vertex.clone(), votes));
        self.pending_digest = Some(digest);
        out.sends
            .push((Dest::All, Message::Propose { vertex, signature }));
        if self.committee.is_quorum([self.id]) {
            self.certify_alone(out);
        }
    }

    /// A committee of one certifies its own vertex on its own vote.
    fn certify_alone(&mut self, out: &mut Output) {
        let Some((vertex, votes)) = self.pending.take() else {
            return;
        };
        let (voters, signatures) = votes.into_iter().unzip();
        let cert = Certificate {
            vertex,
            votes: voters,
            signatures,
        };
        let digest = self.pending_digest.unwrap_or_else(|| cert.digest());
        out.sends.push((Dest::All, Message::Cert(cert.clone())));
        self.accept(cert, digest, self.id, out);
    }
}

#[cfg(test)]
mod batch_tests {
    use super::*;

    fn queue(sizes: &[usize]) -> VecDeque<Payload> {
        sizes.iter().map(|&n| vec![1u8; n]).collect()
    }

    #[test]
    fn a_payload_over_the_bound_is_sent_alone_and_the_queue_moves_on() {
        let mut q = queue(&[10, 50, 20]);
        let first = take_batch(&mut q, 500, 40);
        assert_eq!(first.iter().map(Vec::len).collect::<Vec<_>>(), vec![10]);
        let second = take_batch(&mut q, 500, 40);
        assert_eq!(second.iter().map(Vec::len).collect::<Vec<_>>(), vec![50]);
        let third = take_batch(&mut q, 500, 40);
        assert_eq!(third.iter().map(Vec::len).collect::<Vec<_>>(), vec![20]);
        assert!(q.is_empty());
    }

    #[test]
    fn small_payloads_pack_up_to_the_bound_and_wait_for_the_next_vertex() {
        let mut q = queue(&[15, 15, 15]);
        assert_eq!(take_batch(&mut q, 500, 40).len(), 2);
        assert_eq!(q.len(), 1, "the third payload waits, it is not dropped");
    }

    #[test]
    fn a_lone_oversize_payload_is_received_but_a_packed_one_is_not() {
        let with = |batch: Vec<Payload>| Vertex {
            batch,
            ..Vertex::genesis_in(0, 0)
        };
        let big = with(vec![vec![0u8; 50]]);
        assert!(within_batch_bound(&big, 40));
        let packed = with(vec![vec![0u8; 30], vec![0u8; 30]]);
        assert!(!within_batch_bound(&packed, 40));
        let huge = with(vec![vec![0u8; LONE_PAYLOAD_BYTES + 1]]);
        assert!(!within_batch_bound(&huge, 40));
    }

    /// Through `handle`: a missing parent makes an accepted proposal ask for it,
    /// and a rejected one returns nothing. So the sends show the bound's verdict.
    #[test]
    fn on_receipt_a_lone_oversize_proposal_is_accepted_and_a_packed_one_is_not() {
        let params = Params {
            max_batch_bytes: 40,
            ..Params::default()
        };
        let proposal = |batch: Vec<Payload>| Vertex {
            epoch: 0,
            round: 1,
            author: 1,
            timestamp_ms: 0,
            parents: vec![[9u8; 32]],
            batch,
        };
        let mut validator = Validator::new(0, Committee::new(4), params);

        let packed = validator.handle(
            0,
            1,
            Message::Propose {
                vertex: proposal(vec![vec![0u8; 30], vec![0u8; 30]]),
                signature: Vec::new(),
            },
        );
        // `handle` also runs `progress`, which may broadcast this validator's
        // own vertex; only a Fetch for the missing parent shows a receipt.
        assert!(
            !packed
                .sends
                .iter()
                .any(|(_, m)| matches!(m, Message::Fetch(_))),
            "two payloads over the bound are not received"
        );

        let lone = validator.handle(
            0,
            1,
            Message::Propose {
                vertex: proposal(vec![vec![0u8; 50]]),
                signature: Vec::new(),
            },
        );
        assert!(
            lone.sends
                .iter()
                .any(|(_, m)| matches!(m, Message::Fetch(_))),
            "a lone oversize payload is received, and asks for its missing parent"
        );
    }
}
