//! Node-local Simplex fault monitoring. Threshold BLS shares cannot establish
//! public attribution. Never export votes, signer indices, or fault proofs.
use super::{epoch::Registry, Scheme};
use commonware_actor::Feedback;
use commonware_consensus::{
    simplex::types::Activity, types::Round, Automaton, CertifiableAutomaton, Epochable, Handoff,
    Relay, Reporter,
};
use commonware_cryptography::{certificate::Provider, sha256::Digest};
use commonware_parallel::Sequential;
use commonware_runtime::{
    telemetry::metrics::{Counter, MetricsExt},
    Metrics, Spawner,
};
use commonware_utils::channel::oneshot;
use std::future::Future;
use tokio::sync::mpsc;

type Notice = Activity<Scheme, Digest>;
const CAPACITY: usize = 64;

#[derive(Clone)]
pub(super) struct Monitor {
    queue: mpsc::Sender<Notice>,
    dropped: Counter,
}

struct Counters {
    notarize: Counter,
    finalize: Counter,
    nullify_finalize: Counter,
    rejected: Counter,
}

impl Counters {
    fn new(ctx: &impl Metrics) -> Self {
        Self {
            notarize: ctx.counter(
                "conflicting_notarize",
                "Verified conflicting notarize pairs seen locally",
            ),
            finalize: ctx.counter(
                "conflicting_finalize",
                "Verified conflicting finalize pairs seen locally",
            ),
            nullify_finalize: ctx.counter(
                "nullify_finalize",
                "Verified nullify and finalize pairs seen locally",
            ),
            rejected: ctx.counter(
                "rejected",
                "Conflict reports without a matching epoch scheme or two valid votes",
            ),
        }
    }

    fn check(&self, rng: &mut impl rand10::CryptoRng, registry: &Registry, activity: Notice) {
        let counter = match &activity {
            Activity::ConflictingNotarize(_) => &self.notarize,
            Activity::ConflictingFinalize(_) => &self.finalize,
            Activity::NullifyFinalize(_) => &self.nullify_finalize,
            _ => return,
        };
        // The batcher can report a pair before either vote is verified.
        // Resolve by the reported epoch, including across a reshare.
        if registry
            .scheme(activity.epoch())
            .is_some_and(|scheme| activity.verify(rng, &scheme, &Sequential))
        {
            counter.inc();
        } else {
            self.rejected.inc();
        }
    }
}

impl Monitor {
    pub fn start(ctx: impl Metrics + Spawner + rand10::CryptoRng, registry: Registry) -> Self {
        let counters = Counters::new(&ctx);
        let dropped = ctx.counter(
            "dropped",
            "Conflict reports dropped by the bounded verification queue",
        );
        let (queue, mut rx) = mpsc::channel(CAPACITY);
        ctx.dedicated().spawn(move |mut rng| async move {
            while let Some(activity) = rx.recv().await {
                counters.check(&mut rng, &registry, activity);
            }
        });
        Self { queue, dropped }
    }

    pub fn observe<A>(&self, inner: A) -> Observed<A> {
        Observed {
            inner,
            monitor: self.clone(),
        }
    }
}

/// The rotating orchestrator uses the same object as reporter, relay and
/// automaton. Forward all protocol operations, including pipelined handoff.
#[derive(Clone)]
pub(super) struct Observed<A> {
    inner: A,
    monitor: Monitor,
}

impl<A: Reporter<Activity = Notice>> Reporter for Observed<A> {
    type Activity = Notice;
    fn report(&mut self, activity: Notice) -> Feedback {
        if matches!(
            activity,
            Activity::ConflictingNotarize(_)
                | Activity::ConflictingFinalize(_)
                | Activity::NullifyFinalize(_)
        ) && self.monitor.queue.try_send(activity.clone()).is_err()
        {
            self.monitor.dropped.inc();
        }
        self.inner.report(activity)
    }
}

impl<A: Automaton> Automaton for Observed<A> {
    type Context = A::Context;
    type Digest = A::Digest;

    fn propose(
        &mut self,
        context: Self::Context,
    ) -> impl Future<Output = oneshot::Receiver<Self::Digest>> + Send {
        self.inner.propose(context)
    }

    fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> impl Future<Output = oneshot::Receiver<bool>> + Send {
        self.inner.verify(context, payload)
    }
}

impl<A: CertifiableAutomaton> CertifiableAutomaton for Observed<A> {
    fn prepare(
        &mut self,
        context: Self::Context,
    ) -> impl Future<Output = oneshot::Receiver<Handoff<Self::Digest>>> + Send {
        self.inner.prepare(context)
    }

    fn certify(
        &mut self,
        round: Round,
        payload: Self::Digest,
    ) -> impl Future<Output = oneshot::Receiver<bool>> + Send {
        self.inner.certify(round, payload)
    }
}

impl<A: Relay> Relay for Observed<A> {
    type Digest = A::Digest;
    type PublicKey = A::PublicKey;
    type Plan = A::Plan;

    fn broadcast(&mut self, payload: Self::Digest, plan: Self::Plan) -> Feedback {
        self.inner.broadcast(payload, plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{recovery, tests::fixture, Genesis};
    use commonware_codec::Encode;
    use commonware_consensus::{
        simplex::types::{
            ConflictingFinalize, ConflictingNotarize, Finalize, Notarize, Nullify, NullifyFinalize,
            Proposal,
        },
        types::{Epoch, View},
    };
    use commonware_cryptography::bls12381::{
        dkg::feldman_desmedt::deal,
        primitives::{sharing::Mode, variant::MinSig},
    };
    use commonware_glue::dkg::{types::SchemeInfo, Registrar};
    use commonware_runtime::{deterministic, Runner};
    use commonware_utils::N3f1;

    fn signer() -> (Genesis, Scheme) {
        let (mut genesis, _) = fixture();
        let players = genesis.committee().unwrap();
        let (output, shares) =
            deal::<MinSig, _, N3f1>(rand10::rng(), Mode::NonZeroCounter, players.clone()).unwrap();
        genesis.public_polynomial = Some(hex::encode(output.public().encode()));
        let key = players.get(0).unwrap();
        let scheme =
            recovery::scheme(&genesis, key, shares.get_value(key).unwrap().clone()).unwrap();
        (genesis, scheme)
    }

    #[test]
    fn verify_both_signatures_with_the_reported_epoch() {
        let (g, scheme) = signer();
        deterministic::Runner::new(deterministic::Config::new()).start(|mut ctx| async move {
            let registry = Registry::new(&g, scheme.clone()).unwrap();
            let counts = Counters::new(&ctx);
            let round = Round::new(Epoch::zero(), View::new(1));
            let proposal = |round, tag| Proposal::new(round, View::zero(), Digest([tag; 32]));
            let vote = |r, tag| Notarize::sign(&scheme, proposal(r, tag)).unwrap();
            let pair = |a, b| Activity::ConflictingNotarize(ConflictingNotarize::new(a, b));
            counts.check(&mut ctx, &registry, pair(vote(round, 1), vote(round, 2)));
            let mut invalid = vote(round, 3);
            invalid.proposal.payload = Digest([4; 32]);
            counts.check(&mut ctx, &registry, pair(vote(round, 1), invalid.clone()));
            counts.check(&mut ctx, &registry, pair(invalid, vote(round, 1)));
            let unknown = Round::new(Epoch::new(1), View::new(1));
            counts.check(
                &mut ctx,
                &registry,
                pair(vote(unknown, 1), vote(unknown, 2)),
            );
            let finalize = |tag| Finalize::sign(&scheme, proposal(round, tag)).unwrap();
            counts.check(
                &mut ctx,
                &registry,
                Activity::ConflictingFinalize(ConflictingFinalize::new(finalize(1), finalize(2))),
            );
            counts.check(
                &mut ctx,
                &registry,
                Activity::NullifyFinalize(NullifyFinalize::new(
                    Nullify::sign::<Digest>(&scheme, round).unwrap(),
                    finalize(1),
                )),
            );
            assert_eq!(counts.notarize.get(), 1);
            assert_eq!(counts.finalize.get(), 1);
            assert_eq!(counts.nullify_finalize.get(), 1);
            assert_eq!(counts.rejected.get(), 3);
        });
    }

    #[test]
    fn delayed_reports_use_the_historical_verifier_after_retirement() {
        let (g, first) = signer();
        deterministic::Runner::new(deterministic::Config::new()).start(|mut ctx| async move {
            let registry = Registry::new(&g, first.clone()).unwrap();
            let counts = Counters::new(&ctx);
            let players = g.committee().unwrap();
            let (output, shares) =
                deal::<MinSig, _, N3f1>(&mut ctx, Mode::NonZeroCounter, players.clone()).unwrap();
            let second = Scheme::signer(
                &g.namespace().unwrap(),
                players.clone(),
                output.public().clone(),
                shares.get_value(players.get(0).unwrap()).unwrap().clone(),
            )
            .unwrap();
            for epoch in 1..=2 {
                registry
                    .register(
                        Epoch::new(epoch),
                        SchemeInfo::Verifier {
                            participants: players.clone(),
                            sharing: output.public().clone(),
                        },
                    )
                    .await;
            }
            let pair = |scheme: &Scheme, epoch| {
                let round = Round::new(Epoch::new(epoch), View::new(1));
                let vote = |tag| {
                    Finalize::sign(
                        scheme,
                        Proposal::new(round, View::zero(), Digest([tag; 32])),
                    )
                    .unwrap()
                };
                Activity::ConflictingFinalize(ConflictingFinalize::new(vote(1), vote(2)))
            };
            counts.check(&mut ctx, &registry, pair(&first, 0));
            counts.check(&mut ctx, &registry, pair(&second, 2));
            assert_eq!(counts.finalize.get(), 2);
            counts.check(&mut ctx, &registry, pair(&first, 2));
            counts.check(&mut ctx, &registry, pair(&second, 0));
            assert_eq!(counts.rejected.get(), 2);
            assert_eq!(counts.finalize.get(), 2);
        });
    }

    #[derive(Clone)]
    struct Downstream(usize);

    impl Reporter for Downstream {
        type Activity = Notice;
        fn report(&mut self, _: Notice) -> Feedback {
            self.0 += 1;
            Feedback::Closed
        }
    }

    #[test]
    fn saturated_or_closed_monitor_never_intercepts_protocol_feedback() {
        let (_, scheme) = signer();
        deterministic::Runner::new(deterministic::Config::new()).start(|ctx| async move {
            let (queue, mut rx) = mpsc::channel(1);
            let monitor = Monitor {
                queue,
                dropped: ctx.counter("drops", "Test drops"),
            };
            let mut observed = monitor.observe(Downstream(0));
            let round = Round::new(Epoch::zero(), View::new(1));
            let vote = |tag| {
                Notarize::sign(
                    &scheme,
                    Proposal::new(round, View::zero(), Digest([tag; 32])),
                )
                .unwrap()
            };
            let pair = Activity::ConflictingNotarize(ConflictingNotarize::new(vote(1), vote(2)));
            let _ = observed.report(Activity::Notarize(vote(1)));
            assert!(rx.try_recv().is_err());
            for _ in 0..2 {
                assert!(matches!(observed.report(pair.clone()), Feedback::Closed));
            }
            assert_eq!(rx.try_recv().unwrap(), pair);
            drop(rx);
            assert!(matches!(observed.report(pair), Feedback::Closed));
            assert_eq!(observed.inner.0, 4);
            assert_eq!(monitor.dropped.get(), 2);
        });
    }
}
