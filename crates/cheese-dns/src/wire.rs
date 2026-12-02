use std::{future::Future, io, net::SocketAddr};

use hickory_proto::op::{Message, MessageType};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

pub(super) async fn exchange(server: SocketAddr, query: &Message) -> io::Result<Message> {
    let local: SocketAddr = match server {
        SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
        SocketAddr::V6(_) => ([0; 8], 0).into(),
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(server).await?;
    let response = exchange_over_udp(&socket, query).await?;
    if response.metadata.truncation {
        exchange_over_tcp(TcpStream::connect(server).await?, query).await
    } else {
        Ok(response)
    }
}

/// Exchanges datagrams with a connected peer selected by the caller.
pub trait Datagram: Sync {
    /// Sends one DNS packet to the connected peer.
    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
    /// Receives one packet into `packet` and returns the number of bytes written.
    fn recv(&self, packet: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
}

impl Datagram for UdpSocket {
    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.send(packet).await.map(|_| ())
    }

    async fn recv(&self, packet: &mut [u8]) -> io::Result<usize> {
        self.recv(packet).await
    }
}

/// Sends a query and waits for a response with the same transaction and question.
/// Malformed and unrelated packets are skipped. The caller supplies any timeout
/// and handles a response marked as truncated.
pub async fn exchange_over_udp(socket: &impl Datagram, query: &Message) -> io::Result<Message> {
    let packet = query.to_vec().map_err(io::Error::other)?;
    socket.send(&packet).await?;

    let mut buffer = vec![0; usize::from(u16::MAX)];
    loop {
        let received = socket.recv(&mut buffer).await?;
        if let Ok(response) = Message::from_vec(&buffer[..received])
            && matches_query(query, &response)
        {
            return Ok(response);
        }
    }
}

/// Exchanges one length-prefixed DNS message on an established stream.
pub async fn exchange_over_tcp(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    query: &Message,
) -> io::Result<Message> {
    let packet = query.to_vec().map_err(io::Error::other)?;
    let size = u16::try_from(packet.len()).map_err(io::Error::other)?;
    stream.write_u16(size).await?;
    stream.write_all(&packet).await?;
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

/// Serializes a UDP response within the querying client's advertised limit.
pub fn udp_response(query: &Message, mut response: Message) -> io::Result<Vec<u8>> {
    let size = usize::from(query.max_payload().clamp(512, 4096));
    let mut packet = response.to_vec().map_err(io::Error::other)?;
    if packet.len() > size {
        response.metadata.truncation = true;
        response.answers.clear();
        response.authorities.clear();
        response.additionals.clear();
        if let Some(edns) = &mut response.edns {
            edns.options_mut().options.clear();
        }
        packet = response.to_vec().map_err(io::Error::other)?;
    }
    Ok(packet)
}

/// Parses a wire response and checks that it answers the sent query.
pub fn validate_response(query: &Message, packet: &[u8]) -> io::Result<Message> {
    let answer = Message::from_vec(packet).map_err(io::Error::other)?;
    if !matches_query(query, &answer) || answer.metadata.truncation {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DNS response",
        ));
    }
    Ok(answer)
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
