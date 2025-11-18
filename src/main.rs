use clap::Parser;
use log::{error, info, warn};
use pnet::datalink::{self, Channel, Config, NetworkInterface};
use pnet::packet::Packet;
use pnet::packet::dhcp::DhcpPacket;
use pnet::packet::ethernet::{EtherTypes, EthernetPacket};
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::udp::UdpPacket;

mod error;
use error::{Error, Result};

// Define DHCP port numbers
const DHCP_CLIENT_PORT: u16 = 68;
const DHCP_SERVER_PORT: u16 = 67;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Arguments {
    interface: String,
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args = Arguments::parse();
    match listen(args.interface) {
        Err(err) => {
            error!("{}", err);
        }
        Ok(()) => {
            info!("DCHP capture done");
        }
    }
}

fn listen(iface_name: String) -> Result<()> {
    let interface = datalink::interfaces()
        .into_iter()
        .filter(|iface| iface.name == iface_name)
        .next()
        .ok_or_else(|| Error::InterfaceNotFound(iface_name.clone()))?;

    let config = Config {
        promiscuous: true,
        ..Default::default()
    };
    let mut rx = match datalink::channel(&interface, config) {
        Ok(Channel::Ethernet(_, rx)) => Ok(rx),
        Ok(_) => Err(Error::InterfaceNotSupported(iface_name)),
        Err(e) => Err(Error::IOError(e)),
    }?;

    info!("Listening for DHCP traffic on {}", interface);
    loop {
        match rx.next() {
            Ok(packet) => parse_ethernet(packet)?,
            Err(err) => error!("Error receiving packet: {}", err),
        }
    }
}

fn parse_ethernet(packet: &[u8]) -> Result<()> {
    if let Some(ethernet) = EthernetPacket::new(packet) {
        match ethernet.get_ethertype() {
            EtherTypes::Ipv4 => parse_udp_dhcp(
                "IPv4",
                Ipv4Packet::new(ethernet.payload())
                    .ok_or_else(|| "Unable to parse Ipv4 packet")?
                    .payload(),
            )?,
            EtherTypes::Ipv6 => parse_udp_dhcp(
                "IPv6",
                Ipv6Packet::new(ethernet.payload())
                    .ok_or_else(|| "Unable to parse Ipv6 packet")?
                    .payload(),
            )?,
            _ => {}
        }
    } else {
        warn!("Unable to parse ethernet packet");
    }
    Ok(())
}

fn parse_udp_dhcp(proto: &str, packet: &[u8]) -> Result<()> {
    if let Some(udp) = UdpPacket::new(packet) {
        let src = udp.get_source();
        let dst = udp.get_destination();
        match (src, dst) {
            (DHCP_CLIENT_PORT, DHCP_SERVER_PORT) => {
                if let Some(dhcp) = DhcpPacket::new(udp.payload()) {
                    info!(
                        "{} DHCP client->server received! op: {:?}, xid: {:?}, ether: {:?}",
                        proto,
                        dhcp.get_op(),
                        dhcp.get_xid(),
                        dhcp.get_chaddr(),
                    );
                }
            }
            (DHCP_SERVER_PORT, DHCP_CLIENT_PORT) => {
                if let Some(dhcp) = DhcpPacket::new(udp.payload()) {
                    info!(
                        "{} DHCP server->client received! op: {:?}, xid: {:?}, ether: {:?}",
                        proto,
                        dhcp.get_op(),
                        dhcp.get_xid(),
                        dhcp.get_chaddr(),
                    );
                }
            }
            (_, _) => {}
        }
    }
    Ok(())
}
