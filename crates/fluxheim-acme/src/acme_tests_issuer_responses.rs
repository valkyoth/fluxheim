use super::*;
use instant_acme::{BodyWrapper, BytesResponse, Error, HttpClient};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

type Reply = (&'static str, http::Response<BodyWrapper<Bytes>>);
#[derive(Clone, Default)]
struct Issuer(Arc<Mutex<VecDeque<Reply>>>);

impl Issuer {
    fn push(&self, path: &'static str, response: http::response::Builder, body: Value) {
        let response = response
            .header("replay-nonce", crate::unique_transaction_id().unwrap())
            .body(BodyWrapper::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        self.0.lock().unwrap().push_back((path, response));
    }

    async fn account(&self, replay_endpoint: &str) -> instant_acme::Account {
        self.push(
            "/directory",
            http::Response::builder(),
            json!({
                "newNonce": replay_endpoint,
                "newAccount": "https://acme.example.test/account",
                "newOrder": "https://acme.example.test/new",
            }),
        );
        instant_acme::Account::builder_with_http(Box::new(self.clone()))
            .from_credentials(test_account_credentials())
            .await
            .unwrap()
    }
}

impl HttpClient for Issuer {
    fn request(
        &self,
        request: http::Request<BodyWrapper<Bytes>>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<BytesResponse, Error>> + Send>>
    {
        if request.method() == http::Method::HEAD {
            assert_eq!(request.uri().path(), "/nonce");
            let response = http::Response::builder()
                .header("replay-nonce", crate::unique_transaction_id().unwrap())
                .body(BodyWrapper::from(Vec::<u8>::new()))
                .unwrap();
            return Box::pin(async move { Ok(response.into()) });
        }
        let (expected, response) = self.0.lock().unwrap().pop_front().unwrap();
        assert_eq!(request.uri().path(), expected);
        Box::pin(async move { Ok(response.into()) })
    }
}

const REPLAY_ENDPOINT: &str = "https://acme.example.test/nonce";

#[test]
fn issuer_returns_fresh_replay_values_separate_from_the_endpoint() {
    runtime().block_on(async {
        let ca = Issuer::default();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..2 {
            let request = http::Request::head(REPLAY_ENDPOINT)
                .body(BodyWrapper::default())
                .unwrap();
            let response = ca.request(request).await.unwrap();
            let value = response.parts.headers["replay-nonce"].to_str().unwrap();
            assert_eq!(value.len(), 32);
            assert!(value.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(seen.insert(value.to_owned()));
        }
    });
}

#[test]
fn invalid_nonce_is_a_request_error_even_without_directory_filter() {
    runtime().block_on(async {
        let account = Issuer::default()
            .account("https://acme.example.test/bad nonce")
            .await;
        assert!(matches!(
            account.order(ORDER.into()).await,
            Err(Error::Http(_))
        ));
    });
}

#[test]
fn polling_caps_retry_after_before_deadline_arithmetic() {
    runtime().block_on(async {
        for value in [
            "18446744073709551615",
            "Fri, 31 Dec 9999 23:59:59 GMT",
            "120",
        ] {
            let ca = Issuer::default();
            let account = ca.account(REPLAY_ENDPOINT).await;
            let order = json!({"status":"pending", "authorizations":[],
                               "finalize":"https://acme.example.test/finalize"});
            ca.push("/order/1", http::Response::builder(), order.clone());
            ca.push(
                "/order/1",
                http::Response::builder().header("retry-after", value),
                order,
            );
            let mut order = account.order(ORDER.into()).await.unwrap();
            let before = Instant::now();
            let policy = instant_acme::RetryPolicy::new().initial_delay(Duration::from_millis(1));
            let Err(Error::Timeout(Some(next))) = order.poll_ready(&policy).await else {
                panic!("expected retry hint");
            };
            let delay = Duration::from_secs(if value == "120" { 120 } else { 604800 });
            assert!(next >= before + delay - Duration::from_secs(1));
            assert!(next <= Instant::now() + delay + Duration::from_secs(1));
        }
    });
}

#[test]
fn only_confirmed_missing_orders_release_the_reservation() {
    runtime().block_on(async {
        let missing = json!({"type":"urn:ietf:params:acme:error:malformed", "status":404});
        for (status, body, release) in [
            (404, missing.clone(), true),
            (503, missing, false),
            (
                404,
                json!({"type":"urn:ietf:params:acme:error:malformed", "status":500}),
                false,
            ),
            (404, json!({"status":404}), false),
            (404, Value::Null, false),
        ] {
            let ca = Issuer::default();
            let account = ca.account(REPLAY_ENDPOINT).await;
            ca.push("/order/1", http::Response::builder().status(status), body);
            let (storage, item) = fixture();
            let started = AtomicBool::new(true);
            let pending = new(&storage, &item, 0)
                .reserve(ORDER.into(), account_binding(&account), key(), 0)
                .unwrap();
            assert!(
                resume_order(&item, &account, pending, &started)
                    .await
                    .is_err()
            );
            assert_eq!(started.load(Ordering::Acquire), !release);
            assert_eq!(matches!(begin(&storage, &item, 1), Start::New(_)), release);
            let dir = item.target.certificate.cert_path.parent().unwrap();
            assert_eq!(dir.join(".issuance.key").exists(), !release);
            assert_eq!(dir.join(".issuance.json").exists(), !release);
        }
    });
}

#[test]
fn valid_authorizations_are_counted_and_scoped_before_skipping_challenges() {
    runtime().block_on(async {
        for (count, names) in [
            (3, vec![]),
            (2, vec!["a.test", "A.TEST"]),
            (1, vec!["other.test"]),
        ] {
            let ca = Issuer::default();
            let account = ca.account(REPLAY_ENDPOINT).await;
            let (storage, mut item) = fixture();
            item.target.domains = vec!["a.test".into(), "b.test".into()];
            ca.push("/new", http::Response::builder().status(201).header("location", ORDER), json!({
                "status":"pending", "authorizations":vec!["https://acme.example.test/auth"; count],
                "finalize":"https://acme.example.test/finalize"
            }));
            for name in names {
                ca.push(
                    "/auth",
                    http::Response::builder(),
                    json!({
                        "status":"valid", "challenges":[], "identifier":{"type":"dns","value":name}
                    }),
                );
            }
            let started = AtomicBool::new(false);
            assert!(
                prepare_with_account(
                    &account,
                    &item,
                    &storage,
                    &mut None,
                    &started,
                    new(&storage, &item, 1)
                )
                .await
                .is_err()
            );
            assert!(ca.0.lock().unwrap().is_empty());
            assert!(!started.load(Ordering::Acquire));
        }
    });
}
