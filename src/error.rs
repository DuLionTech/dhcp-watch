use std::io;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Network interface not found: {0}")]
    InterfaceNotFound(String),

    #[error("Network interface not supported: {0}")]
    InterfaceNotSupported(String),

    #[error(transparent)]
    IOError(#[from] io::Error),

    #[error("{0}")]
    Error(String),
}

impl From<&str> for Error {
    fn from(message: &str) -> Self {
        Error::Error(message.to_string())
    }
}

impl From<String> for Error {
    fn from(message: String) -> Self {
        Error::Error(message)
    }
}

pub type Result<T> = std::result::Result<T, Error>;