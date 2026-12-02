use std::{
    future::poll_fn,
    pin::{Pin, pin},
    task::Poll,
};

use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex};

use super::*;

fn pair(protocol: Protocol) -> (Connection, Connection, mpsc::Receiver<StreamIo>) {
    let (client, server) = duplex(32 * 1024);
    let (send, recv) = mpsc::channel(MAX_STREAMS);
    let addr = ([127, 0, 0, 1], 0).into();
    (
        Connection::start(StreamIo::new(client, addr), protocol, None),
        Connection::start(StreamIo::new(server, addr), protocol, Some(send)),
        recv,
    )
}

#[tokio::test]
async fn yamux_stops_at_the_receive_window_and_keeps_other_streams_moving() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, _server, mut inbound) = pair(Protocol::Yamux);
        let mut upload = client.open().unwrap();
        let remote_upload = inbound.recv().await.unwrap();
        let payload = vec![42; INITIAL_WINDOW as usize];
        upload.write_all(&payload).await.unwrap();
        upload.flush().await.unwrap();
        poll_fn(|cx| {
            assert!(
                Pin::new(&mut upload)
                    .poll_write(cx, b"blocked")
                    .is_pending()
            );
            Poll::Ready(())
        })
        .await;

        let mut sibling = client.open().unwrap();
        let mut remote_sibling = inbound.recv().await.unwrap();
        sibling.write_all(b"sibling").await.unwrap();
        let mut received = [0; 7];
        remote_sibling.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"sibling");

        let write = async {
            upload.write_all(b"end").await.unwrap();
            upload.shutdown().await.unwrap();
        };
        let read = async {
            let mut remote = remote_upload;
            let mut received = Vec::new();
            remote.read_to_end(&mut received).await.unwrap();
            assert_eq!(received.len(), payload.len() + 3);
            assert_eq!(&received[..payload.len()], payload);
            assert_eq!(&received[payload.len()..], b"end");
        };
        tokio::join!(write, read);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dropping_a_smux_reader_releases_the_connection_buffer() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, server, mut inbound) = pair(Protocol::Smux);
        let mut stream = client.open().unwrap();
        let remote = inbound.recv().await.unwrap();
        let payload = vec![123; MAX_QUEUED_BYTES + 128 * 1024];
        let mut write = pin!(async {
            stream.write_all(&payload).await?;
            stream.flush().await
        });
        let mut deadline = pin!(tokio::time::sleep(Duration::from_millis(2)));
        while server.shared.read_budget.available_permits() != 0 {
            tokio::select! {
                result = &mut write => panic!("carrier wrote past its receive budget: {result:?}"),
                () = deadline.as_mut() => deadline.as_mut().reset(tokio::time::Instant::now() + Duration::from_millis(2)),
            }
        }
        drop(remote);
        write.await.unwrap();
        let mut sibling = client.open().unwrap();
        let mut remote_sibling = inbound.recv().await.unwrap();
        sibling.write_all(b"ok").await.unwrap();
        let mut received = [0; 2];
        remote_sibling.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"ok");
    }).await.unwrap();
}
