use clap::Parser;
use log::{error, info, warn};
use pcap::{Capture, Device};
use std::thread;
use std::time::Duration;
// use dhcproto::v4::{Message, Decoder, Decodable};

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
    let mut capture = Capture::from_device(device)?
        .promisc(true)
        .timeout(10)
        .open()?
        .setnonblock()?;

    let mut count = 0;
    let mut last_stats = None;
    loop {
        match capture.stats() {
            Ok(stats) => {
                let current = (stats.received, stats.dropped, stats.if_dropped);
                if last_stats != Some(current) {
                    last_stats = Some(current);
                    let (received, dropped, if_dropped) = current;
                    info!(
                        "Stats => received: {}, dropped: {}, kernel drop: {}",
                        received, dropped, if_dropped
                    );
                    info!("Delta recv - processed: {}", received.saturating_sub(count));
                }
            }
            Err(e) => warn!("Unable to retrieve stats: {:?}", e),
        }
        match capture.next_packet() {
            Ok(packet) => {
                info!(
                    "PACKET len = {}, ts = {}.{}",
                    packet.data.len(),
                    packet.header.ts.tv_sec,
                    packet.header.ts.tv_usec
                );
                count += 1;
            }
            Err(pcap::Error::TimeoutExpired) => {
                thread::sleep(Duration::from_micros(500));
            }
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
