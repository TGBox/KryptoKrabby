use std::time::Duration;

use lettre::transport::smtp::authentication::Credentials;
use lettre::{Message, SmtpTransport, Transport};

use crate::{Result, Security, ServerConfig, TransportError};

const TIMEOUT: Duration = Duration::from_secs(120);

fn transport(server: &ServerConfig) -> Result<SmtpTransport> {
    let builder = match server.security {
        Security::Tls => SmtpTransport::relay(&server.host),
        Security::StartTls => SmtpTransport::starttls_relay(&server.host),
    }
    .map_err(|e| TransportError::Smtp(e.to_string()))?;
    Ok(builder
        .port(server.port)
        .credentials(Credentials::new(
            server.username.clone(),
            server.password.clone(),
        ))
        .timeout(Some(TIMEOUT))
        .build())
}

/// Sends `message` through the given SMTP server.
pub fn send(server: &ServerConfig, message: &Message) -> Result<()> {
    transport(server)?
        .send(message)
        .map(|_| ())
        .map_err(|e| TransportError::Smtp(e.to_string()))
}

/// Connects to the SMTP server and checks that it answers.
pub fn test_smtp(server: &ServerConfig) -> Result<()> {
    match transport(server)?.test_connection() {
        Ok(true) => Ok(()),
        Ok(false) => Err(TransportError::Smtp("server did not respond".into())),
        Err(e) => Err(TransportError::Smtp(e.to_string())),
    }
}
