use clap::Parser;
use log::{error, info, warn};
use pcap::{Capture, Device};
use std::thread;
use std::time::Duration;
use dhcproto::{v4, Decoder, Decodable};
use etherparse::{SlicedPacket, TransportSlice};
use thousands::Separable;

mod error;
use error::Error;
use error::Result;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Arguments {
    interface: String,
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args = Arguments::parse();
    let device = Device::list()
        .map_err(Error::DeviceListError)?
        .into_iter()
        .find(|dev| dev.name == args.interface)
        .ok_or_else(|| Error::InterfaceNotFound(args.interface))?;

    info!("Capturing device: {}", device.name);
    let mut cap = Capture::from_device(device)?
        .promisc(true)
        .timeout(10_000)
        .open()?;

    cap.filter("udp and (port 67 or port 68)", true)?;

    let mut count = 0;
    let mut last_stats = None;
    loop {
        match cap.stats() {
            Ok(stats) => {
                let current = (stats.received, stats.dropped, stats.if_dropped);
                if last_stats != Some(current) {
                    last_stats = Some(current);
                    let (received, dropped, if_dropped) = current;
                    info!(
                        "Packets: {}, kernel drops: {}, buffer drops: {}, filter drops: {}, matched: {}",
                        received.separate_with_commas(),
                        dropped.separate_with_commas(),
                        if_dropped.separate_with_commas(),
                        received.saturating_sub(count).separate_with_commas(),
                        count.separate_with_commas()
                    );
                }
            }
            Err(e) => warn!("Unable to retrieve stats: {:?}", e),
        }
        match cap.next_packet() {
            Ok(packet) => {
                let value = SlicedPacket::from_ethernet(packet.data)?;
                match value.transport {
                    Some(TransportSlice::Udp(udp)) => info!("UDP: {:?}", udp),
                    Some(TransportSlice::Tcp(tcp)) => info!("TCP: {:?}", tcp),
                    _ => warn!("Unexpected packet type"),
                }
                // if packet.data.len() > 42 {
                //     let mut decoder = Decoder::new(&packet.data[42..]);
                //     let msg = v4::Message::decode(&mut decoder)?;
                //     info!("PACKET len: {}, {:?}", packet.data.len(), msg);
                // }
                count += 1;
            }
            Err(pcap::Error::TimeoutExpired) => {}
            Err(pcap::Error::PcapError(e)) if e.contains("Packets are not available") => {
                thread::sleep(Duration::from_micros(500));
            }
            Err(pcap::Error::PcapError(e)) if e.contains("Interrupted") => {
                warn!("Capture interrupted cleanly");
                break;
            }
            Err(pcap::Error::PcapError(e)) if e.contains("Operation not permitted") => {
                error!(
                    "Missing privileges. Try:\nsudo setcap cap_net_raw,cap_net_admin=eip ./your_binary"
                );
                break;
            }
            Err(e) => {
                error!("Unknown error: {:?}", e);
                break;
            }
        }
    }
    Ok(())
}
