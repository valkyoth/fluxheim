use super::*;
use std::time::Duration;
use tokio::time::timeout;

#[tokio::test]
async fn compression_job_owns_permits_until_worker_really_stops() {
    let _exclusive = super::super::FIXTURES.acquire_many(4).await.unwrap();
    let budget = Arc::new(Semaphore::new(BUDGET / UNIT));
    let job = Job::admit(&budget, 1, "gzip", &CompressionConfig::default()).unwrap();
    let remaining = budget.available_permits();
    let other: Vec<_> = (0..3)
        .map(|_| try_acquire_request_blocking_work(NativeBlockingWorkClass::Compression).unwrap())
        .collect();
    let (begin, started) = tokio::sync::oneshot::channel();
    let (end, release) = std::sync::mpsc::channel();
    let consumer = tokio::spawn(async move {
        let mut response = NativeHttp1Response::new(200, "OK", b"test");
        job.run(&mut response, move |_| {
            let _ = begin.send(());
            release.recv_timeout(Duration::from_secs(5)).unwrap();
            None
        })
        .await;
    });
    timeout(Duration::from_secs(3), started)
        .await
        .unwrap()
        .unwrap();
    consumer.abort();
    assert!(consumer.await.unwrap_err().is_cancelled());
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert!(try_acquire_request_blocking_work(NativeBlockingWorkClass::Compression).is_err());
    assert_eq!(budget.available_permits(), remaining);
    end.send(()).unwrap();
    timeout(Duration::from_secs(3), async {
        while budget.available_permits() != BUDGET / UNIT {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert!(try_acquire_request_blocking_work(NativeBlockingWorkClass::Compression).is_ok());
    drop(other);
}

#[tokio::test]
async fn compression_memory_budget_rejects_overcommit_and_releases_output_after_write() {
    let _exclusive = super::super::FIXTURES.acquire_many(4).await.unwrap();
    let budget = Arc::new(Semaphore::new(BUDGET / UNIT));
    let config = CompressionConfig {
        brotli_quality: 11,
        ..Default::default()
    };
    assert!(Job::admit(&budget, usize::MAX, "gzip", &config).is_none());
    let first = Job::admit(&budget, MIB, "br", &config).unwrap();
    let second = Job::admit(&budget, MIB, "br", &config).unwrap();
    assert!(Job::admit(&budget, MIB, "br", &config).is_none());
    drop((first, second));
    assert_eq!(budget.available_permits(), BUDGET / UNIT);
    let mut response = NativeHttp1Response::new(200, "OK", b"input");
    let job = Job::admit(&budget, 5, "gzip", &config).unwrap();
    job.run(&mut response, |_| Some(("gzip", vec![0; UNIT + 1])))
        .await;
    assert_eq!(budget.available_permits(), BUDGET / UNIT - 2);
    let writing = response.retention().unwrap();
    drop(response);
    assert_eq!(budget.available_permits(), BUDGET / UNIT - 2);
    drop(writing);
    assert_eq!(budget.available_permits(), BUDGET / UNIT);

    let job = Job::admit(&budget, 5, "gzip", &config).unwrap();
    let mut response = NativeHttp1Response::new(200, "OK", b"input");
    job.run(&mut response, |_| None).await;
    assert_eq!(response.body(), b"input");
    assert_eq!(budget.available_permits(), BUDGET / UNIT);
}
