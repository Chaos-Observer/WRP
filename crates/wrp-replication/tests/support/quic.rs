//! Three independent SQLite stores and QUIC endpoints on IPv6 loopback.
use super::runtime;
use runtime::application::Application;
use std::time::Duration;
use tokio::time::{sleep, timeout};
#[path = "voters.rs"]
mod voters;

pub(crate) async fn exercise<A: Application>(requests: Vec<A::Request>) {
    exercise_batches::<A>(requests.into_iter().map(|request| vec![request]).collect()).await;
}

pub(crate) async fn exercise_batches<A: Application>(
    batches: Vec<Vec<A::Request>>,
) -> Vec<A::Response> {
    timeout(Duration::from_secs(90), async {
        let group = voters::Voters::<A>::start([11; 32]).await;
        let nodes = &group.nodes;
        let mut expected = A::State::default();
        let mut results = Vec::new();
        for batch in batches {
            let writes = batch.into_iter().map(|request| {
                async move {
                    // Leadership can change after the discovery check under a loaded
                    // workspace run. Retry only an explicit pre-admission redirect.
                    // A timeout or any other write error remains a test failure, since
                    // it can represent an unknown outcome.
                    let reply = timeout(Duration::from_secs(30), async {
                        loop {
                            for node in nodes.values().filter(|node| node.is_leader()) {
                                match node.client_write(request.clone()).await {
                                    Ok(reply) => return reply,
                                    Err(openraft::errors::RaftError::APIError(
                                        openraft::errors::ClientWriteError::ForwardToLeader(_),
                                    )) => {}
                                    Err(error) => {
                                        panic!("foundation write failed without redirect: {error}")
                                    }
                                }
                            }
                            sleep(Duration::from_millis(50)).await;
                        }
                    })
                    .await
                    .expect("foundation write admission deadline");
                    (reply.log_id.index, request, reply.data)
                }
            });
            // Futures in each batch are polled concurrently. Validate effects
            // against the committed log order, independent of completion order.
            let mut committed = futures_util::future::join_all(writes).await;
            committed.sort_by_key(|(index, _, _)| *index);
            assert!(committed.windows(2).all(|pair| pair[0].0 < pair[1].0));
            for (_, request, actual) in committed {
                let expected_reply = A::apply(&mut expected, request);
                assert_eq!(
                    serde_json::to_vec(&actual).unwrap(),
                    serde_json::to_vec(&expected_reply).unwrap()
                );
                results.push(actual);
            }
        }
        group.finish(expected).await;
        results
    })
    .await
    .expect("foundation application cluster deadline")
}
