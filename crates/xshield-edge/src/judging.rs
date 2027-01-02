//! Judging off the proxy's worker threads (#318).
//!
//! Pingora runs the request filters on its worker threads, and judging a request is synchronous CPU
//! work that can keep a worker busy for a while. A busy judgement holds up every connection that worker
//! serves, including the origin connects waiting on it, so a request could outlast the origin connect
//! budget (#312). The judgements, and the learning from each response, therefore run on threads of their
//! own, and the proxy only awaits their results.
//!
//! Learning keeps its order within a site, including aliases and pending logins. [`Ordered`] applies the responses one at a time in the order they were
//! submitted. A judgement waits for every earlier response on its own shard, so the
//! client's next request sees what the response before it taught (docs/01 section 1.4 step 8).

use std::hash::{BuildHasher, RandomState};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};

use crate::sink::DecisionSink;
use bytes::Bytes;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{OwnedSemaphorePermit, oneshot, watch};
use xshield_core::context::SiteSpec;
use xshield_core::context::business::PageReport;
use xshield_core::context::log::BusinessAiEvent;
use xshield_core::context::{DecisionRecord, ObservationSummary, Outcome, Resolved, Skip};
use xshield_judge::context::Digest16;
use xshield_judge::engine::DeferredAnalysis;
use xshield_judge::engine::files::FileRead;
use xshield_judge::engine::{Judge, Judgement, Observation, RequestFacts, Visitor};
use xshield_judge::jev::JevPort;
use xshield_judge::takeover::Answer;

use crate::proxy::renewed_credential;
use crate::proxy::takeover::SealedResponse;
use crate::sites::EdgeSite;

/// Threads that run judgements. Fixed rather than configured: judging needs no more cores than this at
/// once, and the count is not a setting.
const JUDGE_THREADS: usize = 4;
/// Different sites may learn concurrently. A session can span several credentials
/// and a credential can arrive before its login is learned, so keep a site together.
const LEARNERS: usize = 4;
/// Bound active judgements, model calls, upstream exchanges and queued observations together.
const JUDGEMENTS: usize = 1024;
/// The background budget covers pending jobs plus those already running.
const ANALYSIS_CAPACITY: usize = 128;
const ANALYSIS_CONCURRENCY: usize = 8;

/// In observe mode the original record is only emitted after the origin
/// finishes. Keep the two cumulative events with this particular request
/// until then. No analysis worker or database connection waits for the origin.
pub(crate) struct ObservationAudit(Mutex<Option<[Option<BusinessAiEvent>; 2]>>);

impl ObservationAudit {
    fn pending() -> Arc<Self> {
        Arc::new(Self(Mutex::new(Some([None, None]))))
    }

    fn publish(&self, sink: &DecisionSink, event: BusinessAiEvent) {
        let mut pending = lock(&self.0);
        if let Some(events) = pending.as_mut() {
            let index = usize::from(event.business_ai.status != "started");
            events[index] = Some(event);
        } else {
            sink.analysis(event);
        }
    }

    pub(crate) fn release(&self, sink: &DecisionSink) {
        let mut pending = lock(&self.0);
        if let Some(events) = pending.take() {
            for event in events.into_iter().flatten() {
                sink.analysis(event);
            }
        }
    }
}

/// A job that changes the context it is given, run on the thread of an [`Ordered`].
type Job<C> = Box<dyn FnOnce(&C) + Send>;

/// Applies jobs to one shared context, one at a time and in the order they were submitted, on a thread
/// of its own.
pub struct Ordered<C: Send + Sync + 'static> {
    /// Held while a job is submitted, so the count and the order of the jobs agree.
    queue: Mutex<Queue<C>>,
    /// How many jobs the thread has applied, in order.
    applied: watch::Receiver<u64>,
}

struct Queue<C: Send + Sync + 'static> {
    submitted: u64,
    jobs: mpsc::Sender<Job<C>>,
}

/// The jobs submitted before the fence was taken. [`Fence::wait`] returns once they have all been applied.
pub struct Fence {
    owed: u64,
    applied: watch::Receiver<u64>,
}

impl<C: Send + Sync + 'static> Ordered<C> {
    /// Starts the thread that applies the jobs to `context`.
    ///
    /// # Errors
    /// When the thread cannot be started.
    pub fn new(context: Arc<C>) -> io::Result<Self> {
        let (jobs, received) = mpsc::channel::<Job<C>>();
        let (applied_tx, applied) = watch::channel(0_u64);
        std::thread::Builder::new()
            .name("xshield-learn".to_owned())
            .spawn(move || {
                let mut count = 0_u64;
                // Ends when every sender is gone, which is when the proxy goes away. A job that
                // panics loses only its own effect: the jobs after it still run.
                while let Ok(job) = received.recv() {
                    let _ = catch_unwind(AssertUnwindSafe(|| job(&context)));
                    count += 1;
                    applied_tx.send_replace(count);
                }
            })?;
        Ok(Self {
            queue: Mutex::new(Queue { submitted: 0, jobs }),
            applied,
        })
    }

    /// Queues `job` behind the jobs submitted before it.
    pub fn submit(&self, job: impl FnOnce(&C) + Send + 'static) {
        let mut queue = lock(&self.queue);
        queue.submitted += 1;
        // The thread outlives every submitter, so the send does not fail while the proxy runs.
        let _ = queue.jobs.send(Box::new(job));
    }

    /// A fence over the jobs submitted so far.
    #[must_use]
    pub fn fence(&self) -> Fence {
        Fence {
            owed: lock(&self.queue).submitted,
            applied: self.applied.clone(),
        }
    }
}

impl Fence {
    /// Resolves to `Some(())` once every job the fence covers has been applied, and to `None` if the
    /// thread has stopped before that.
    pub async fn wait(mut self) -> Option<()> {
        let owed = self.owed;
        self.applied
            .wait_for(|done| *done >= owed)
            .await
            .ok()
            .map(|_| ())
    }
}

/// A request as the judge sees it, owned so that it can move to a judge thread. [`OwnedFacts::view`]
/// gives the [`RequestFacts`] the judge takes.
pub struct OwnedFacts {
    pub inspection: Option<xshield_core::context::trace::SafetyVerdict>,
    pub page: Option<PageReport>,
    pub hook: &'static str,
    pub visitor_cookie: Option<String>,
    pub origin: crate::visitor::Origin,
    pub request_id: String,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub content_type: Option<String>,
    pub body: Bytes,
    pub credential: Option<String>,
    pub client: String,
    pub now_ms: u64,
    pub route: Resolved,
    pub request_headers: Vec<String>,
    pub headers: Vec<(String, String)>,
    pub method_overrides: Vec<String>,
    pub body_over_limit: bool,
}

impl OwnedFacts {
    #[must_use]
    pub fn view(&self) -> RequestFacts<'_> {
        RequestFacts {
            request_id: &self.request_id,
            method: &self.method,
            path: &self.path,
            query: self.query.as_deref(),
            content_type: self.content_type.as_deref(),
            body: &self.body,
            credential: self.credential.as_deref(),
            client: &self.client,
            now_ms: self.now_ms,
            route: Some(&self.route),
            request_headers: &self.request_headers,
            headers: &self.headers,
            method_overrides: &self.method_overrides,
            body_over_limit: self.body_over_limit,
        }
    }
}

/// A response as the judge learns from it, owned for the same reason as [`OwnedFacts`].
/// [`OwnedObservation::view`] gives the [`Observation`] the judge takes.
pub struct OwnedObservation {
    pub bound: Option<Digest16>,
    pub _admission: Option<OwnedSemaphorePermit>,
    pub visit: crate::visitor::Visit,
    pub request_id: String,
    pub credential: Option<String>,
    pub client: String,
    pub issued_credential: Option<String>,
    pub location: Option<String>,
    pub method: String,
    pub path: String,
    /// Set for a file whose content names further files.
    pub file: Option<FileRead>,
    pub query: Option<String>,
    pub status: u16,
    pub route: Option<Resolved>,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    pub unread: Option<Skip>,
    pub would_block: bool,
    pub now_ms: u64,
    pub sent: Vec<Digest16>,
    pub typed: Vec<Digest16>,
    pub echo: Vec<Digest16>,
    pub skip_learning: bool,
    pub password: bool,
    pub delivery: xshield_judge::engine::Delivery,
    /// How to open the response the application encrypted, before it is learned from.
    pub sealed: Option<SealedResponse>,
}

impl OwnedObservation {
    /// Replaces an encrypted response by its content. One that does not open is a response that
    /// was not read, whatever its type.
    fn unseal(&mut self) {
        let Some(sealed) = self.sealed.take() else {
            return;
        };
        if self.unread.is_some() {
            return;
        }
        match sealed.open(&self.body) {
            Answer::NotEncrypted => {}
            Answer::Opened(content) => {
                self.body = content.to_vec();
                self.content_type = Some("application/json".to_owned());
            }
            Answer::Failed(_) => {
                self.unread = Some(Skip::Sealed);
                self.body = Vec::new();
            }
        }
    }

    /// A token the origin renewed in the body of its answer. Read once the body is the content,
    /// so a response the application encrypted is read like any other.
    fn take_renewed_credential(&mut self, site: &SiteSpec) {
        if self.issued_credential.is_none() {
            let credential = self.credential.as_deref();
            self.issued_credential = renewed_credential(site, &self.path, credential, &self.body);
        }
    }

    #[must_use]
    pub fn view(&self) -> Observation<'_> {
        Observation {
            request_id: &self.request_id,
            credential: self.credential.as_deref(),
            client: &self.client,
            location: self.location.as_deref(),
            issued_credential: self.issued_credential.as_deref(),
            method: &self.method,
            path: &self.path,
            status: self.status,
            route: self.route.as_ref(),
            content_type: self.content_type.as_deref(),
            body: &self.body,
            unread: self.unread,
            would_block: self.would_block,
            now_ms: self.now_ms,
            sent: &self.sent,
            typed: &self.typed,
            echo: &self.echo,
            skip_learning: self.skip_learning,
            password: self.password,
            delivery: self.delivery,
        }
    }
}

/// The judge, the threads that judge requests, and the learner that applies responses in order.
pub struct Judging<J: JevPort + 'static> {
    pub judge: Arc<Judge<J>>,
    learners: Vec<Ordered<Judge<J>>>,
    routing: RandomState,
    admission: Arc<tokio::sync::Semaphore>,
    analyses: Arc<tokio::sync::Semaphore>,
    running: Arc<tokio::sync::Semaphore>,
    /// Shut down on drop without waiting: a runtime cannot be dropped inside another runtime's context,
    /// and a judgement still running when the proxy stops is abandoned with it.
    runtime: Option<Runtime>,
}

impl<J: JevPort + 'static> Judging<J> {
    /// Starts the judge threads and the learner for `judge`.
    ///
    /// # Errors
    /// When those threads cannot be started.
    pub fn new(judge: Arc<Judge<J>>) -> io::Result<Self> {
        let learners = (0..LEARNERS)
            .map(|_| Ordered::new(Arc::clone(&judge)))
            .collect::<io::Result<_>>()?;
        let runtime = Builder::new_multi_thread()
            .worker_threads(JUDGE_THREADS)
            .thread_name("xshield-judge")
            .enable_all()
            .build()?;
        Ok(Self {
            judge,
            learners,
            routing: RandomState::new(),
            admission: Arc::new(tokio::sync::Semaphore::new(JUDGEMENTS)),
            analyses: Arc::new(tokio::sync::Semaphore::new(ANALYSIS_CAPACITY)),
            running: Arc::new(tokio::sync::Semaphore::new(ANALYSIS_CONCURRENCY)),
            runtime: Some(runtime),
        })
    }

    fn learner(&self, site: &str) -> &Ordered<Judge<J>> {
        let index = self.routing.hash_one(site) % (LEARNERS as u64);
        &self.learners[usize::try_from(index).unwrap_or_default()]
    }

    /// A place among the judgements, waited for at most one second.
    async fn admit(&self) -> Option<OwnedSemaphorePermit> {
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            Arc::clone(&self.admission).acquire_owned(),
        )
        .await
        .ok()?
        .ok()
    }

    /// Runs the work a request needs before it can be judged, on a judge thread and under the
    /// same budget; the permit goes on to [`Judging::judge`]. `None` as there.
    pub async fn prepare<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Option<(T, OwnedSemaphorePermit)> {
        let permit = self.admit().await?;
        let task = self.runtime.as_ref()?.spawn(async move { work() });
        Some((task.await.ok()?, permit))
    }

    /// Judges `facts` for `site` on a judge thread, once every response handed to the learner before this
    /// call has been learned. `None` when judging has stopped: a judgement panicked, or the learner did not
    /// run, or no capacity freed up within one second. A client that goes away does not
    /// cancel the judgement. The returned permit travels with the response until learning
    /// finishes, so no learner can have an unbounded backlog.
    pub async fn judge(
        &self,
        site: Arc<EdgeSite>,
        facts: OwnedFacts,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Option<(Judgement, Option<Visitor>, OwnedSemaphorePermit)> {
        let queued = std::time::Instant::now();
        let permit = match permit {
            Some(permit) => permit,
            None => self.admit().await?,
        };
        let fence = self.learner(site.spec().name()).fence();
        let judge = Arc::clone(&self.judge);
        let task = self.runtime.as_ref()?.spawn(async move {
            fence.wait().await?;
            let request = facts.view();
            let visitor = facts
                .visitor_cookie
                .as_deref()
                .and_then(|cookie| {
                    judge.visitor(
                        site.spec().name(),
                        site.visitor_generation(),
                        cookie,
                        &request,
                    )
                })
                .map(|v| facts.origin.bind(v));
            let wait = queued.elapsed();
            let mut decision = judge
                .judge_with_inspection(
                    site.spec(),
                    &request,
                    visitor,
                    facts.page.as_ref(),
                    facts.hook,
                    facts.inspection,
                )
                .await;
            decision.record.trace.timing.queue_us = u64::try_from(wait.as_micros()).ok();
            Some((decision, visitor.filter(|v| v.live()), permit))
        });
        task.await.ok().flatten()
    }

    /// Queue post-decision inference independently of the response learner.
    /// Both admission and reporting are nonblocking for the client.
    pub(crate) fn analyze(
        &self,
        job: DeferredAnalysis,
        record: &mut DecisionRecord,
        sink: &DecisionSink,
    ) -> Option<Arc<ObservationAudit>> {
        let audit = record.trace.business_ai.as_mut()?;
        let (Some(runtime), Ok(permit)) = (
            &self.runtime,
            Arc::clone(&self.analyses).try_acquire_owned(),
        ) else {
            audit.status = "dropped".into();
            audit.partial = true;
            audit.failure = Some("JEV_QUEUE_FULL".into());
            return None;
        };
        let pending = (record.outcome == Outcome::WouldBlock).then(ObservationAudit::pending);
        let wait = pending.clone();
        let judge = Arc::clone(&self.judge);
        let running = Arc::clone(&self.running);
        let sink = sink.clone();
        runtime.spawn(async move {
            let _admitted = permit;
            let Ok(_slot) = running.acquire_owned().await else {
                return;
            };
            let publish = |event| {
                if let Some(gate) = &wait {
                    gate.publish(&sink, event);
                } else {
                    sink.analysis(event);
                }
            };
            let result = judge.analyze_rejection(job, &publish).await;
            publish(result);
        });
        pending
    }

    /// Include page changes queued while DNS and the upstream connection were pending.
    pub async fn learned_pending_responses(&self, site: &str) -> Option<()> {
        self.learner(site).fence().wait().await
    }

    /// Hands a response to the learner, which applies it after the responses handed over before it. The
    /// summary comes back on the returned receiver, which closes if the response is never learned.
    pub fn observe(
        &self,
        site: Arc<EdgeSite>,
        mut observation: OwnedObservation,
    ) -> oneshot::Receiver<ObservationSummary> {
        let (summary, learned) = oneshot::channel();
        self.learner(site.spec().name()).submit(move |judge| {
            // Opened on the learner, so the client's next request waits for it like for the
            // rest of the learning.
            observation.unseal();
            observation.take_renewed_credential(site.spec());
            if observation.file == Some(FileRead::Unread) {
                judge.observe_file(
                    site.spec(),
                    &observation.view(),
                    observation.query.as_deref(),
                );
            }
            let _ = summary.send(judge.observe_bound(
                site.spec(),
                &observation.view(),
                observation.visit.visitor,
                observation.visit.collect,
                observation.bound,
            ));
        });
        learned
    }
}

impl<J: JevPort + 'static> Drop for Judging<J> {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::{BusinessAiEvent, DecisionSink, ObservationAudit, Ordered};

    #[test]
    fn a_slow_observed_response_delays_database_delivery_but_never_loses_progress() {
        let (mut sink, _records) = DecisionSink::channel(2);
        let mut events = sink.analysis_channel();
        let event = |status: &str| BusinessAiEvent {
            at_millis: 100,
            request_id: "req_00000000000000000000000000000363".into(),
            business_ai: xshield_core::context::trace::TraceBusinessAi {
                mode: "async".into(),
                status: status.into(),
                ..Default::default()
            },
        };
        for early in [true, false] {
            let gate = ObservationAudit::pending();
            gate.publish(&sink, event("started"));
            if early {
                gate.publish(&sink, event("completed"));
            }
            assert!(events.try_recv().is_err());
            gate.release(&sink);
            if !early {
                gate.publish(&sink, event("completed"));
            }
            assert_eq!(events.try_recv().unwrap(), event("started"));
            assert_eq!(events.try_recv().unwrap(), event("completed"));
            assert!(events.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn jobs_are_applied_in_the_order_they_were_submitted() {
        let values = Arc::new(Mutex::new(Vec::new()));
        let ordered = Ordered::new(Arc::clone(&values)).expect("a thread");
        for value in 0..500_u32 {
            ordered.submit(move |values: &Mutex<Vec<u32>>| {
                values.lock().expect("a lock").push(value);
            });
        }
        assert_eq!(ordered.fence().wait().await, Some(()));
        assert_eq!(
            *values.lock().expect("a lock"),
            (0..500).collect::<Vec<u32>>()
        );
    }

    #[tokio::test]
    async fn a_fence_waits_for_a_slow_job() {
        let done = Arc::new(AtomicBool::new(false));
        let ordered = Ordered::new(Arc::new(())).expect("a thread");
        let flag = Arc::clone(&done);
        ordered.submit(move |(): &()| {
            std::thread::sleep(Duration::from_millis(50));
            flag.store(true, Ordering::SeqCst);
        });
        assert_eq!(ordered.fence().wait().await, Some(()));
        assert!(done.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_fence_over_nothing_resolves_at_once() {
        let ordered = Ordered::new(Arc::new(())).expect("a thread");
        assert_eq!(ordered.fence().wait().await, Some(()));
    }

    #[tokio::test]
    async fn a_job_that_panics_does_not_stop_the_jobs_after_it() {
        let values = Arc::new(Mutex::new(Vec::new()));
        let ordered = Ordered::new(Arc::clone(&values)).expect("a thread");
        ordered.submit(|_: &Mutex<Vec<u32>>| panic!("a job that panics"));
        ordered.submit(|values: &Mutex<Vec<u32>>| values.lock().expect("a lock").push(7));
        assert_eq!(ordered.fence().wait().await, Some(()));
        assert_eq!(*values.lock().expect("a lock"), vec![7]);
    }
}
