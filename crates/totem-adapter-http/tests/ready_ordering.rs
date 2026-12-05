//! Once the HTTP integration says it is listening, its poller already hears the clock: a tick
//! sent at once is polled, with no wait first.

use std::sync::Arc;
use std::time::Duration;

use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use tokio::net::TcpListener;
use totem_adapter_http::{
    schemas, HttpAdapter, PayloadMapping, PollTargetConfig, UnifiedHttpConfig, WebhookEndpointConfig,
};
use totem_core::{
    BusAction, DeliveryClass, Event, EventBus, Grant, GrantEffect, GrantTarget, Origin, Path,
    PathGlob, PrincipalId, Route, RouteFilter, SchemaName, SchemaPattern, SubscriberClass,
    Supervisor,
};

async fn one_tick_as_soon_as_listening() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let app = Router::new().route("/reading", get(|| async { Json(json!({ "temp": 20.0 })) }));
        let _ = axum::serve(upstream, app).await;
    });

    let bus = EventBus::new("http-ready-ordering");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let clock_principal = PrincipalId::new("/adapters/clock").unwrap();
    let clock_path = Path::new("/adapters/clock/main").unwrap();
    let clock_thing = bus
        .paths()
        .register_owned(clock_path.clone(), vec![schemas::clock_tick()], Vec::new(), clock_principal.clone())
        .unwrap();
    bus.grants()
        .add_grant(Grant::new(
            clock_principal.clone(),
            BusAction::Emit,
            GrantTarget::ExactPath(clock_path.clone()),
            SchemaPattern::Exact(schemas::clock_tick()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::new("/adapters/http/**").unwrap()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    let readings = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/http/**").unwrap()),
            SchemaPattern::Any,
        )
        .with_retained(false),
        DeliveryClass::Reliable { capacity: 8 },
    ));

    let sample = SchemaName::parse("metric.sample@1").unwrap();
    let mapping = PayloadMapping::new(sample.clone()).with_field("temp", "temp");
    let config = UnifiedHttpConfig::new(
        Some("127.0.0.1:0".parse().unwrap()),
        vec![WebhookEndpointConfig::new(
            "push",
            Path::new("/adapters/http/push").unwrap(),
            mapping.clone(),
        )],
        vec![PollTargetConfig::new(
            "pull",
            format!("http://{upstream_addr}/reading"),
            Path::new("/adapters/http/pull").unwrap(),
            mapping,
        )],
    );
    let adapter = Arc::new(HttpAdapter::new(config));
    let mut listening = adapter.bound_addr_watcher();
    supervisor.start_root_adapter(adapter).unwrap();
    tokio::time::timeout(Duration::from_secs(5), listening.wait_for(Option::is_some))
        .await
        .expect("listening")
        .expect("watcher open");

    bus.emit(Event::fact(
        clock_thing,
        clock_path,
        schemas::clock_tick(),
        json!({ "tick": 1 }),
        clock_principal,
        Origin::Adapter,
    ))
    .unwrap();
    let delivery = tokio::time::timeout(Duration::from_secs(5), readings.recv())
        .await
        .expect("the tick sent at once was polled")
        .expect("subscription open");
    assert_eq!(delivery.event.schema, sample);

    supervisor.shutdown_all();
    server.abort();
}

/// Runs on the hub's kind of runtime, many times over, because an ordering gap shows up only
/// on some runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clock_tick_sent_as_soon_as_it_listens_is_polled() {
    for _ in 0..100 {
        one_tick_as_soon_as_listening().await;
    }
}
