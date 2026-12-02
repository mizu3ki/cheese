use std::net::SocketAddr;

use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub const SECRET: &str = "loopback-controller";

pub async fn request(address: SocketAddr, method: &str, path: &str, body: &str) -> (u16, Value) {
    let (status, _, payload) = wire(
        address,
        method,
        path,
        body,
        &format!("Authorization: Bearer {SECRET}\r\n"),
    )
    .await;
    let value = if payload.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&payload).unwrap_or(Value::String(payload))
    };
    (status, value)
}

pub async fn wire(
    address: SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    headers: &str,
) -> (u16, String, String) {
    timeout(super::DEADLINE, async {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(format!(
            "{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        ).as_bytes()).await.unwrap();
        let mut wire = String::new();
        stream.read_to_string(&mut wire).await.unwrap();
        let (headers, payload) = wire.split_once("\r\n\r\n").expect("complete HTTP response");
        let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
        (status, headers.to_ascii_lowercase(), payload.to_owned())
    }).await.expect("Clash HTTP response timed out")
}

pub async fn websocket(
    address: SocketAddr,
    path: &str,
) -> tokio_tungstenite::WebSocketStream<TcpStream> {
    let stream = TcpStream::connect(address).await.unwrap();
    let delimiter = if path.contains('?') { '&' } else { '?' };
    let url = format!("ws://{address}{path}{delimiter}token={SECRET}");
    timeout(
        super::DEADLINE,
        tokio_tungstenite::client_async(url, stream),
    )
    .await
    .expect("WebSocket handshake timed out")
    .unwrap()
    .0
}

pub async fn frame(ws: &mut tokio_tungstenite::WebSocketStream<TcpStream>) -> Value {
    use futures_util::StreamExt;
    let text = timeout(super::DEADLINE, ws.next())
        .await
        .expect("Clash WebSocket frame timed out")
        .expect("WebSocket closed")
        .unwrap()
        .into_text()
        .unwrap();
    serde_json::from_str(text.as_str()).unwrap()
}
