//! Scripted HTTP mock servers for R2 reader tests.
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
const MAX_CAPTURED_HEAD_BYTES: usize = 64 * 1024;
pub async fn mock_r2_held(status: u16, hold: std::time::Duration) -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let (in_flight, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (inf, pk) = (in_flight.clone(), peak.clone());
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (inf, pk) = (inf.clone(), pk.clone());
            tokio::spawn(async move {
                let now = inf.fetch_add(1, Ordering::SeqCst) + 1;
                pk.fetch_max(now, Ordering::SeqCst);
                let _ = sock.read(&mut [0u8; 4096]).await;
                tokio::time::sleep(hold).await;
                let head = format!(
                    "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
                );
                let _ = sock.write_all(head.as_bytes()).await;
                inf.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (endpoint, peak)
}
pub async fn mock_r2(responses: Vec<(u16, impl Into<Vec<u8>>)>) -> (String, Arc<AtomicUsize>) {
    let (ep, hits, _) = mock_r2_capturing(responses).await;
    (ep, hits)
}
pub async fn mock_r2_capturing(
    responses: Vec<(u16, impl Into<Vec<u8>>)>,
) -> (String, Arc<AtomicUsize>, Arc<std::sync::Mutex<Vec<String>>>) {
    let responses: Vec<(u16, Vec<u8>)> =
        responses.into_iter().map(|(s, b)| (s, b.into())).collect();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let (hits, heads) =
        (Arc::new(AtomicUsize::new(0)), Arc::new(std::sync::Mutex::new(Vec::new())));
    let (counter, captured) = (hits.clone(), heads.clone());
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (status, body) =
                &responses[counter.fetch_add(1, Ordering::SeqCst).min(responses.len() - 1)];
            let (mut head_bytes, mut buf) = (Vec::new(), [0u8; 4096]);
            while !head_bytes.windows(4).any(|w| w == b"\r\n\r\n") &&
                head_bytes.len() < MAX_CAPTURED_HEAD_BYTES
            {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head_bytes.extend_from_slice(&buf[..n]),
                }
            }
            captured.lock().unwrap().push(String::from_utf8_lossy(&head_bytes).into_owned());
            let head = format!(
                "HTTP/1.1 {status} X\r\nconnection: close\r\nlocation: http://example.invalid/elsewhere\r\ncontent-length: {}\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body).await;
        }
    });
    (endpoint, hits, heads)
}
