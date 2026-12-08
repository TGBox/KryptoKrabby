use imap::{ClientBuilder, ConnectionMode, Session, TlsKind};

use crate::{Result, Security, ServerConfig, TransportError};

type Connection = imap::Connection;

/// A message fetched from the mailbox, identified by its IMAP UID.
#[derive(Debug, Clone)]
pub struct RawMessage {
    pub uid: u32,
    pub data: Vec<u8>,
}

/// Mailbox receiving the replies of the acceptance points.
pub struct ReplyInbox {
    session: Session<Connection>,
}

fn imap_err(e: imap::Error) -> TransportError {
    TransportError::Imap(e.to_string())
}

impl ReplyInbox {
    /// Connects, logs in and selects `mailbox` (usually `INBOX`).
    pub fn connect(server: &ServerConfig, mailbox: &str) -> Result<Self> {
        let mode = match server.security {
            Security::Tls => ConnectionMode::Tls,
            Security::StartTls => ConnectionMode::StartTls,
        };
        let client = ClientBuilder::new(server.host.as_str(), server.port)
            .mode(mode)
            .tls_kind(TlsKind::Rust)
            .connect()
            .map_err(imap_err)?;
        let mut session = client
            .login(&server.username, &server.password)
            .map_err(|(e, _)| imap_err(e))?;
        session.select(mailbox).map_err(imap_err)?;
        Ok(Self { session })
    }

    /// Fetches all unseen messages without marking them as seen.
    pub fn unseen(&mut self) -> Result<Vec<RawMessage>> {
        let mut uids: Vec<u32> = self
            .session
            .uid_search("UNSEEN")
            .map_err(imap_err)?
            .into_iter()
            .collect();
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        uids.sort_unstable();
        let set = uid_set(&uids);
        let fetches = self
            .session
            .uid_fetch(&set, "(UID BODY.PEEK[])")
            .map_err(imap_err)?;
        let mut messages: Vec<RawMessage> = fetches
            .iter()
            .filter_map(|f| {
                Some(RawMessage {
                    uid: f.uid?,
                    data: f.body()?.to_vec(),
                })
            })
            .collect();
        messages.sort_by_key(|m| m.uid);
        Ok(messages)
    }

    /// Marks the given messages as seen, e.g. after they were stored in the journal.
    pub fn mark_seen(&mut self, uids: &[u32]) -> Result<()> {
        if uids.is_empty() {
            return Ok(());
        }
        self.session
            .uid_store(uid_set(uids), r"+FLAGS (\Seen)")
            .map(|_| ())
            .map_err(imap_err)
    }

    /// Logs out and closes the connection.
    pub fn close(mut self) -> Result<()> {
        self.session.logout().map_err(imap_err)
    }
}

fn uid_set(uids: &[u32]) -> String {
    uids.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}
