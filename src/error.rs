use dhcproto::v4::DecodeError;
use etherparse::err;
use thiserror::Error;
use pcap::Error as PcapError;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Error listing network interfaces: {0}")]
    DeviceListError(#[from] PcapError),

    #[error("Error parsing ethernet packet: {0}")]
    PacketSliceError(#[from] err::packet::SliceError),

    #[error("Network interface not found: {0}")]
    InterfaceNotFound(String),

    #[error(transparent)]
    DecodeError(#[from] DecodeError),

    #[error(transparent)]
    IOError(#[from] std::io::Error),

    #[error("{0}")]
    General(String),
}

impl From<&str> for Error {
    fn from(message: &str) -> Self {
        Error::General(message.to_string())
    }
}

impl From<String> for Error {
    fn from(message: String) -> Self {
        Error::General(message)
    }
}

pub type Result<T> = std::result::Result<T, Error>;