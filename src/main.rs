use std::net::UdpSocket;
use std::sync::mpsc;
use std::sync::mpsc::Sender;
use std::thread;
use dhcproto::v4::{Message, Decoder, Decodable};

mod error;

use error::Result;

#[derive(Debug)]
enum DhcpMessage {
    Discover(Message),
    Offer(Message),
}

fn main() {
    match run() {
        Ok(()) => {
            println!("Done");
        },
        Err(e) => {
            println!("{}", e);
        }
    }
}
fn run() -> Result<()> {
    let (tx, rx) = mpsc::channel();

    let server_socket = UdpSocket::bind("0.0.0.0:67")?;
    let server_tx = tx.clone();
    let _server_handle = thread::spawn(move || dhcp_discover(server_socket, server_tx));

    let client_socket = UdpSocket::bind("0.0.0.0:68")?;
    let client_tx = tx.clone();
    let _client_handle = thread::spawn(move || dhcp_offer(client_socket, client_tx));

    loop {
        let msg = rx.recv()?;
        println!("Received: {:?}", msg);
    }
}

fn dhcp_offer(socket: UdpSocket, tx: Sender<DhcpMessage>) -> Result<()> {
    println!("Listening on {}", socket.local_addr()?);
    loop {
        let mut buf = [0; 1536];
        let (_amt, _src) = socket.recv_from(&mut buf)?;
        let msg = Message::decode(&mut Decoder::new(&buf))?;
        tx.send(DhcpMessage::Offer(msg))?;
    }
}

fn dhcp_discover(socket: UdpSocket, tx: Sender<DhcpMessage>) -> Result<()> {
    println!("Listening on {}", socket.local_addr()?);
    loop {
        let mut buf = [0; 1536];
        let (_amt, _src) = socket.recv_from(&mut buf)?;
        let msg = Message::decode(&mut Decoder::new(&buf))?;
        tx.send(DhcpMessage::Discover(msg))?;
    }
}