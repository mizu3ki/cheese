use std::{io, net::SocketAddr};

use hickory_proto::op::{Message, MessageType};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

pub(super) async fn exchange(server: SocketAddr, query: &Message) -> io::Result<Message> {
    let packet = query.to_vec().map_err(io::Error::other)?;
    let local: SocketAddr = match server {
        SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
        SocketAddr::V6(_) => ([0; 8], 0).into(),
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(server).await?;
    socket.send(&packet).await?;

    let mut buffer = vec![0; usize::from(u16::MAX)];
    loop {
        let received = socket.recv(&mut buffer).await?;
        if let Ok(response) = Message::from_vec(&buffer[..received])
            && matches_query(query, &response)
        {
            return if response.metadata.truncation {
                exchange_tcp(server, query, &packet).await
            } else {
                Ok(response)
            };
        }
    }
}

async fn exchange_tcp(server: SocketAddr, query: &Message, packet: &[u8]) -> io::Result<Message> {
    let size = u16::try_from(packet.len()).map_err(io::Error::other)?;
    let mut stream = TcpStream::connect(server).await?;
    stream.write_u16(size).await?;
    stream.write_all(packet).await?;
    let received = stream.read_u16().await?;
    let mut buffer = vec![0; usize::from(received)];
    stream.read_exact(&mut buffer).await?;
    let response = Message::from_vec(&buffer).map_err(io::Error::other)?;
    if !matches_query(query, &response) || response.metadata.truncation {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DNS TCP response",
        ));
    }
    Ok(response)
}

fn matches_query(query: &Message, response: &Message) -> bool {
    response.metadata.message_type == MessageType::Response
        && response.metadata.id == query.metadata.id
        && response.metadata.op_code == query.metadata.op_code
        && response.queries == query.queries
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::Query,
        rr::{Name, RecordType},
    };

    #[test]
    fn validates_transaction_and_question_before_accepting_reply() {
        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_ascii("alias.example.").unwrap(),
            RecordType::A,
        ));
        let mut response = Message::response(query.metadata.id, query.metadata.op_code);
        response.queries = query.queries.clone();
        assert!(matches_query(&query, &response));

        response.metadata.id ^= 1;
        assert!(!matches_query(&query, &response));
        response.metadata.id ^= 1;
        response.queries[0] = Query::query(
            Name::from_ascii("alias.example.").unwrap(),
            RecordType::AAAA,
        );
        assert!(!matches_query(&query, &response));
    }
}
