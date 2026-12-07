//! Request and MCP tool metrics, through the real router: labels are the
//! matched route and the tool's name, never the request's path (ADR-0034).

mod common;

use std::collections::BTreeMap;

use ax_hub::{Options, telemetry::Metrics};
use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use common::{Reply, World, world_with};
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::{
    InMemoryMetricExporter, PeriodicReader, SdkMeterProvider,
    data::{AggregatedMetrics, MetricData},
};
use serde_json::{Value, json};

type Labels = BTreeMap<String, String>;

/// Each data point of the histogram `name`: its labels and count.
fn points(exporter: &InMemoryMetricExporter, name: &str) -> Vec<(Labels, u64)> {
    let mut out = Vec::new();
    for rm in exporter.get_finished_metrics().unwrap() {
        for m in rm
            .scope_metrics()
            .flat_map(opentelemetry_sdk::metrics::data::ScopeMetrics::metrics)
        {
            if m.name() != name {
                continue;
            }
            let AggregatedMetrics::F64(MetricData::Histogram(h)) = m.data() else {
                panic!("{name} is not an f64 histogram");
            };
            for p in h.data_points() {
                let labels = p
                    .attributes()
                    .map(|kv| (kv.key.to_string(), kv.value.to_string()))
                    .collect();
                out.push((labels, p.count()));
            }
        }
    }
    out
}

fn labels(pairs: &[(&str, &str)]) -> Labels {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

async fn tool_call(w: &World, key: &str, tool: &str, arguments: Value) -> Reply {
    let msg = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": tool, "arguments": arguments },
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-11-25")
        .header(header::AUTHORIZATION, format!("Bearer {key}"))
        .body(Body::from(msg.to_string()))
        .unwrap();
    w.raw(req).await
}

#[tokio::test]
async fn labels_are_routes_and_tool_names() {
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(exporter.clone()).build())
        .build();
    let Some(w) = world_with(Options {
        metrics: Metrics::new(&provider.meter("test")),
        ..Options::default()
    })
    .await
    else {
        return;
    };
    let key = w.agent("metrics@test").await;

    assert_eq!(
        w.call(Method::GET, "/healthz", None, None).await.status,
        StatusCode::OK
    );
    let secret_path = "/v1/records/q_secretpathvalue";
    let r = w.call(Method::GET, secret_path, Some(&key), None).await;
    assert!(r.status.is_client_error(), "{:?}", r.body);
    w.call(Method::GET, "/no/such/secretpathvalue", None, None)
        .await;
    let ok = tool_call(&w, &key, "search", json!({ "query": "ERESOLVE" })).await;
    assert_eq!(ok.status, StatusCode::OK, "{:?}", ok.body);
    let bad = tool_call(&w, &key, "get", json!({ "nope": 1 })).await;
    assert_eq!(bad.status, StatusCode::OK, "{:?}", bad.body);

    provider.force_flush().unwrap();
    let http = points(&exporter, "http.server.request.duration");
    let has = |route: &str, status: &str| {
        http.iter().any(|(l, n)| {
            *n > 0
                && l.get("http.route").map(String::as_str) == Some(route)
                && l.get("http.response.status_code").map(String::as_str) == Some(status)
        })
    };
    assert!(has("/healthz", "200"), "{http:?}");
    assert!(
        http.iter()
            .any(|(l, _)| l.get("http.route").map(String::as_str) == Some("/v1/records/{id}")),
        "{http:?}"
    );
    assert!(has("other", "404"), "{http:?}");
    assert!(has("/mcp", "200"), "{http:?}");
    assert!(
        http.iter()
            .flat_map(|(l, _)| l.values())
            .all(|v| !v.contains("secretpathvalue")),
        "a raw path leaked into a label: {http:?}"
    );

    let mcp = points(&exporter, "ax.mcp.tool.duration");
    assert!(
        mcp.contains(&(
            labels(&[("ax.mcp.tool", "search"), ("ax.outcome", "ok")]),
            1
        )),
        "{mcp:?}"
    );
    assert!(
        mcp.contains(&(
            labels(&[("ax.mcp.tool", "get"), ("ax.outcome", "client_error")]),
            1
        )),
        "{mcp:?}"
    );
}
