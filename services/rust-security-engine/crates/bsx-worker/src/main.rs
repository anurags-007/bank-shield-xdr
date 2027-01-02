#![forbid(unsafe_code)]
//! Standalone Rust Detection Worker Daemon (`bsx-worker`) for Profile B distributed deployment.
//! Exposes `/healthz`, `/metrics`, and `POST /v1/evaluate` over bounded HTTP/1.1 without unsafe code.

use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use bsx_core::worker::DetectionWorkerPool;

const MAX_HTTP_BODY: usize = 4 * 1024 * 1024;

fn handle_client(
    mut stream: TcpStream,
    pool: &DetectionWorkerPool,
    checkpoint_path: Option<&PathBuf>,
) {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    break;
                }
                if buf.len() > 32768 {
                    let _ = stream.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n");
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let Some(hend) = header_end else {
        return;
    };
    let (method, path, content_len) = {
        let head = String::from_utf8_lossy(&buf[..hend]);
        let first_line = head.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("/").to_string();
        let mut clen = 0usize;
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    clen = v.trim().parse::<usize>().unwrap_or(0);
                }
            }
        }
        (method, path, clen)
    };
    if content_len > MAX_HTTP_BODY {
        let _ = stream.write_all(b"HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\n\r\n");
        return;
    }
    while buf.len() < hend + content_len {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    let body = &buf[hend..buf.len().min(hend + content_len)];

    let (status, ctype, resp_body) = match (method.as_str(), path.as_str()) {
        ("GET", "/healthz") => {
            let h = pool.health_metrics();
            (
                "200 OK",
                "application/json",
                serde_json::to_string(&h).unwrap_or_else(|_| "{}".into()),
            )
        }
        ("GET", "/metrics") => {
            let h = pool.health_metrics();
            let prom = format!(
                "# TYPE bsx_worker_events_processed_total counter\nbsx_worker_events_processed_total {}\n\
                 # TYPE bsx_worker_alerts_emitted_total counter\nbsx_worker_alerts_emitted_total {}\n\
                 # TYPE bsx_worker_dedup_suppressed_total counter\nbsx_worker_dedup_suppressed_total {}\n\
                 # TYPE bsx_worker_watermark_epoch_seconds gauge\nbsx_worker_watermark_epoch_seconds {}\n\
                 # TYPE bsx_worker_active_orgs gauge\nbsx_worker_active_orgs {}\n",
                h.events_processed, h.alerts_emitted, h.dedup_suppressed, h.watermark_epoch_s, h.active_orgs
            );
            ("200 OK", "text/plain; version=0.0.4", prom)
        }
        ("POST", "/v1/evaluate") => {
            let s = String::from_utf8_lossy(body);
            match pool.process_batch_json(&s) {
                Ok(out) => {
                    if let Some(cp) = checkpoint_path {
                        let _ = pool.save_checkpoint_atomic(cp);
                    }
                    (
                        "200 OK",
                        "application/json",
                        serde_json::to_string(&out).unwrap_or_else(|_| "{}".into()),
                    )
                }
                Err(e) => (
                    "400 Bad Request",
                    "application/json",
                    format!(r#"{{"error":{:?}}}"#, e.to_string()),
                ),
            }
        }
        _ => (
            "404 Not Found",
            "application/json",
            r#"{"error":"not found"}"#.into(),
        ),
    };

    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp_body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(resp_body.as_bytes());
}

fn main() {
    let listen = env::var("BSX_WORKER_LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:8092".into());
    let worker_id = env::var("BSX_WORKER_ID").unwrap_or_else(|_| "bsx-worker-1".into());
    let rules_json = env::var("BSX_WORKER_RULES_JSON").unwrap_or_else(|_| "[]".into());
    let chk_path = env::var("BSX_WORKER_CHECKPOINT_FILE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let pool = Arc::new(
        DetectionWorkerPool::new(worker_id, &rules_json, 300, 60)
            .expect("failed to initialize DetectionWorkerPool"),
    );
    if let Some(ref cp) = chk_path {
        if cp.exists() {
            let _ = pool.load_checkpoint_file(cp);
        }
    }

    let running = Arc::new(AtomicBool::new(true));
    let listener = TcpListener::bind(&listen).expect("bind bsx-worker listener");
    eprintln!("BANK-SHIELD bsx-worker listening on http://{listen}");

    while running.load(Ordering::SeqCst) {
        if let Ok((stream, _)) = listener.accept() {
            let p = Arc::clone(&pool);
            let cp = chk_path.clone();
            thread::spawn(move || handle_client(stream, &p, cp.as_ref()));
        }
    }
}
