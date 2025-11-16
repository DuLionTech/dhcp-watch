use std::sync::mpsc::RecvError;
use std::sync::mpsc::SendError;
use dhcproto::v4::DecodeError;
use thiserror::Error;
use crate::DhcpMessage;

#[derive(Error, Debug)]
pub enum Error {
    #[error(transparent)]
    DecodeError(#[from] DecodeError),
    #[error(transparent)]
    SendError(#[from] SendError<DhcpMessage>),
    #[error(transparent)]
    RecvError(#[from] RecvError),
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