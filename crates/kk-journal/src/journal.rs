use std::path::Path;

use chrono::NaiveDateTime;
use kk_auftrag::{Auftragssatz, Ik, Mode, TransferNumber, physical_file_name};
use kk_transport::{Reply, ReplyKind};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::{JournalError, Result, schema};

const TIME_FORMAT: &str = "%Y-%m-%d %H:%M:%S";

/// Processing state of a transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Recorded, not yet handed to the mail server.
    Prepared,
    /// Accepted by the mail server, no reply yet.
    Sent,
    /// Sending failed.
    Failed,
    /// The acceptance point confirmed the delivery.
    Accepted,
    /// The acceptance point rejected the file.
    FileRejected,
    /// The acceptance point rejected records of the file.
    RecordsRejected,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Sent => "sent",
            Self::Failed => "failed",
            Self::Accepted => "accepted",
            Self::FileRejected => "file_rejected",
            Self::RecordsRejected => "records_rejected",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        [
            Self::Prepared,
            Self::Sent,
            Self::Failed,
            Self::Accepted,
            Self::FileRejected,
            Self::RecordsRejected,
        ]
        .into_iter()
        .find(|s| s.as_str() == value)
    }
}

fn kind_str(kind: ReplyKind) -> &'static str {
    match kind {
        ReplyKind::Acceptance => "acceptance",
        ReplyKind::FileRejection => "file_rejection",
        ReplyKind::RecordRejection => "record_rejection",
    }
}

fn mode_str(mode: Mode) -> &'static str {
    match mode {
        Mode::Echt => "E",
        Mode::Test => "T",
    }
}

fn time(at: NaiveDateTime) -> String {
    at.format(TIME_FORMAT).to_string()
}

/// Data of a transmission about to be sent.
#[derive(Debug, Clone, Copy)]
pub struct NewTransmission<'a> {
    pub auftrag: &'a Auftragssatz,
    /// Path of the payload file as delivered by the practice software.
    pub source: &'a str,
    /// E-mail address of the acceptance point.
    pub recipient_email: &'a str,
    /// The unencrypted payload, kept as backup copy until payment.
    pub payload: &'a [u8],
    /// Start of the transmission.
    pub started: NaiveDateTime,
}

/// A journal entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transmission {
    pub id: i64,
    pub sender: Ik,
    pub receiver_user: Ik,
    pub receiver_physical: Ik,
    pub mode: Mode,
    pub transfer_number: TransferNumber,
    pub physical_name: String,
    pub logical_name: String,
    pub source: String,
    pub recipient_email: String,
    pub created: NaiveDateTime,
    pub started: NaiveDateTime,
    pub finished: Option<NaiveDateTime>,
    pub payload_size: u64,
    pub transfer_size: u64,
    pub status: Status,
    pub error: Option<String>,
    /// Reference of the acceptance point taken from its reply.
    pub reference: Option<String>,
    pub paid: Option<NaiveDateTime>,
    /// Whether the backup copy of the payload is still stored.
    pub has_copy: bool,
}

const COLUMNS: &str = "id, sender, receiver_user, receiver_physical, mode, transfer_number, \
     physical_name, logical_name, source, recipient_email, created, started, finished, \
     payload_size, transfer_size, status, error, reference, paid, payload IS NOT NULL";

fn corrupt(what: impl Into<String>) -> JournalError {
    JournalError::Corrupt(what.into())
}

/// Converts a column value, reporting unexpected content as conversion error.
fn column<T, U>(
    row: &Row<'_>,
    idx: usize,
    convert: impl FnOnce(&T) -> Option<U>,
) -> rusqlite::Result<U>
where
    T: rusqlite::types::FromSql + std::fmt::Debug,
{
    let value: T = row.get(idx)?;
    convert(&value).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            idx,
            rusqlite::types::Type::Text,
            Box::new(corrupt(format!("{value:?}"))),
        )
    })
}

fn parse_time(value: &str) -> Option<NaiveDateTime> {
    NaiveDateTime::parse_from_str(value, TIME_FORMAT).ok()
}

fn opt_time(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<NaiveDateTime>> {
    column(row, idx, |v: &Option<String>| match v {
        None => Some(None),
        Some(t) => parse_time(t).map(Some),
    })
}

fn ik(row: &Row<'_>, idx: usize) -> rusqlite::Result<Ik> {
    column(row, idx, |v: &String| v.parse().ok())
}

fn size(row: &Row<'_>, idx: usize) -> rusqlite::Result<u64> {
    column(row, idx, |v: &i64| u64::try_from(*v).ok())
}

fn read_row(row: &Row<'_>) -> rusqlite::Result<Transmission> {
    Ok(Transmission {
        id: row.get(0)?,
        sender: ik(row, 1)?,
        receiver_user: ik(row, 2)?,
        receiver_physical: ik(row, 3)?,
        mode: column(row, 4, |v: &String| match v.as_str() {
            "E" => Some(Mode::Echt),
            "T" => Some(Mode::Test),
            _ => None,
        })?,
        transfer_number: column(row, 5, |v: &u16| TransferNumber::new(*v))?,
        physical_name: row.get(6)?,
        logical_name: row.get(7)?,
        source: row.get(8)?,
        recipient_email: row.get(9)?,
        created: column(row, 10, |v: &String| parse_time(v))?,
        started: column(row, 11, |v: &String| parse_time(v))?,
        finished: opt_time(row, 12)?,
        payload_size: size(row, 13)?,
        transfer_size: size(row, 14)?,
        status: column(row, 15, |v: &String| Status::parse(v))?,
        error: row.get(16)?,
        reference: row.get(17)?,
        paid: opt_time(row, 18)?,
        has_copy: row.get(19)?,
    })
}

/// The transmission journal, stored in a SQLite database.
pub struct Journal {
    db: Connection,
}

impl Journal {
    /// Opens (and if necessary creates) the journal at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::init(Connection::open(path)?)
    }

    /// Opens a journal that only lives in memory (for tests).
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(db: Connection) -> Result<Self> {
        db.pragma_update(None, "foreign_keys", true)?;
        let version: i32 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        match version {
            0 => {
                db.execute_batch(&format!(
                    "BEGIN; {} PRAGMA user_version = {}; COMMIT;",
                    schema::V1,
                    schema::VERSION
                ))?;
            }
            schema::VERSION => {}
            other => {
                return Err(corrupt(format!("unsupported schema version {other}")));
            }
        }
        Ok(Self { db })
    }

    /// Transfer number to use for the next transmission between the two
    /// physical communication partners (starts at 1).
    pub fn next_transfer_number(&self, sender: Ik, receiver: Ik) -> Result<TransferNumber> {
        let next: Option<u16> = self
            .db
            .query_row(
                "SELECT next FROM transfer_counter WHERE sender = ?1 AND receiver = ?2",
                params![sender.as_str(), receiver.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        let value = next.unwrap_or(1);
        TransferNumber::new(value).ok_or_else(|| corrupt(value.to_string()))
    }

    /// Overrides the next transfer number, e.g. when taking over from another program.
    pub fn set_next_transfer_number(
        &self,
        sender: Ik,
        receiver: Ik,
        next: TransferNumber,
    ) -> Result<()> {
        self.db.execute(
            "INSERT INTO transfer_counter (sender, receiver, next) VALUES (?1, ?2, ?3)
             ON CONFLICT (sender, receiver) DO UPDATE SET next = excluded.next",
            params![sender.as_str(), receiver.as_str(), next.value()],
        )?;
        Ok(())
    }

    /// Records a transmission before it is sent and returns its id.
    pub fn record(&self, new: &NewTransmission<'_>) -> Result<i64> {
        let a = new.auftrag;
        self.db.execute(
            "INSERT INTO transmission (sender, sender_physical, receiver_user, receiver_physical,
                 mode, transfer_number, physical_name, logical_name, source, recipient_email,
                 created, started, payload_size, transfer_size, status, payload, auftrag)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                a.sender_owner.as_str(),
                a.sender_physical.as_str(),
                a.receiver_user.as_str(),
                a.receiver_physical.as_str(),
                mode_str(a.mode),
                a.transfer_number.value(),
                physical_file_name(a.mode, a.transfer_number),
                a.logical_file_name,
                new.source,
                new.recipient_email,
                time(a.created),
                time(new.started),
                i64::try_from(a.payload_size).map_err(|_| corrupt("payload size"))?,
                i64::try_from(a.transfer_size).map_err(|_| corrupt("transfer size"))?,
                Status::Prepared.as_str(),
                new.payload,
                a.to_bytes().map_err(|e| corrupt(e.to_string()))?,
            ],
        )?;
        Ok(self.db.last_insert_rowid())
    }

    /// Marks a transmission as sent and advances the transfer number.
    pub fn mark_sent(&mut self, id: i64, at: NaiveDateTime) -> Result<()> {
        let tx = self.db.transaction()?;
        let (sender, receiver, number): (String, String, u16) = tx
            .query_row(
                "SELECT sender_physical, receiver_physical, transfer_number
                 FROM transmission WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .ok_or(JournalError::NotFound(id))?;
        let next = TransferNumber::new(number)
            .ok_or_else(|| corrupt(number.to_string()))?
            .next();
        tx.execute(
            "UPDATE transmission SET status = ?2, finished = ?3, error = NULL WHERE id = ?1",
            params![id, Status::Sent.as_str(), time(at)],
        )?;
        tx.execute(
            "INSERT INTO transfer_counter (sender, receiver, next) VALUES (?1, ?2, ?3)
             ON CONFLICT (sender, receiver) DO UPDATE SET next = excluded.next",
            params![sender, receiver, next.value()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Marks a transmission as failed; its transfer number stays free for a retry.
    pub fn mark_failed(&self, id: i64, at: NaiveDateTime, error: &str) -> Result<()> {
        self.update(
            id,
            "UPDATE transmission SET status = ?2, finished = ?3, error = ?4 WHERE id = ?1",
            params![id, Status::Failed.as_str(), time(at), error],
        )
    }

    /// Records that the transmission was paid and drops its backup copy.
    pub fn mark_paid(&self, id: i64, at: NaiveDateTime) -> Result<()> {
        self.update(
            id,
            "UPDATE transmission SET paid = ?2, payload = NULL WHERE id = ?1",
            params![id, time(at)],
        )
    }

    fn update(&self, id: i64, sql: &str, params: impl rusqlite::Params) -> Result<()> {
        match self.db.execute(sql, params)? {
            0 => Err(JournalError::NotFound(id)),
            _ => Ok(()),
        }
    }

    /// Stores a reply and updates the matching transmission.
    /// Returns the id of the matched transmission, if any.
    pub fn record_reply(
        &self,
        reply: &Reply,
        raw: &[u8],
        received: NaiveDateTime,
    ) -> Result<Option<i64>> {
        let matched = match &reply.parsed {
            Some(subject) => self.find_for_reply(subject)?,
            None => None,
        };
        let kind = reply.parsed.as_ref().map(|p| kind_str(p.kind));
        self.db.execute(
            "INSERT INTO reply (transmission_id, received, kind, subject, from_address,
                 reference, body, raw)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                matched,
                time(received),
                kind,
                reply.subject,
                reply.from,
                reply.reference,
                reply.body,
                raw
            ],
        )?;
        if let (Some(id), Some(subject)) = (matched, &reply.parsed) {
            let status = match subject.kind {
                ReplyKind::Acceptance => Status::Accepted,
                ReplyKind::FileRejection => Status::FileRejected,
                ReplyKind::RecordRejection => Status::RecordsRejected,
            };
            // A later acceptance must not hide an earlier rejection.
            self.db.execute(
                "UPDATE transmission
                 SET status = CASE WHEN ?2 = 'accepted' AND status <> 'sent' THEN status ELSE ?2 END,
                     reference = COALESCE(?3, reference)
                 WHERE id = ?1",
                params![id, status.as_str(), reply.reference],
            )?;
        }
        Ok(matched)
    }

    fn find_for_reply(&self, subject: &kk_transport::ReplySubject) -> Result<Option<i64>> {
        let (Some(sender), Some(number)) = (subject.sender, subject.transfer_number) else {
            return Ok(None);
        };
        let mode = match subject.procedure.as_deref() {
            Some("ESOL0") => Some("E"),
            Some("TSOL0") => Some("T"),
            _ => None,
        };
        let receiver = subject.receiver.map(|r| r.as_str().to_owned());
        Ok(self
            .db
            .query_row(
                "SELECT id FROM transmission
                 WHERE sender = ?1 AND transfer_number = ?2
                   AND (?3 IS NULL OR mode = ?3)
                   AND (?4 IS NULL OR receiver_user = ?4 OR receiver_physical = ?4)
                   AND status <> 'prepared' AND status <> 'failed'
                 ORDER BY id DESC LIMIT 1",
                params![sender.as_str(), number.value(), mode, receiver],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Returns one transmission.
    pub fn get(&self, id: i64) -> Result<Transmission> {
        self.db
            .query_row(
                &format!("SELECT {COLUMNS} FROM transmission WHERE id = ?1"),
                [id],
                read_row,
            )
            .optional()?
            .ok_or(JournalError::NotFound(id))
    }

    /// Returns the newest `limit` transmissions, newest first.
    pub fn list(&self, limit: u32) -> Result<Vec<Transmission>> {
        let mut stmt = self.db.prepare(&format!(
            "SELECT {COLUMNS} FROM transmission ORDER BY id DESC LIMIT ?1"
        ))?;
        let rows = stmt.query_map([limit], read_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Returns the backup copy of the payload, if it is still stored.
    pub fn payload_copy(&self, id: i64) -> Result<Option<Vec<u8>>> {
        self.db
            .query_row(
                "SELECT payload FROM transmission WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(JournalError::NotFound(id))
    }

    /// Deletes entries started before `cutoff` whose backup copy is no longer
    /// needed (paid), and unmatched replies received before `cutoff`.
    /// Returns the number of deleted transmissions.
    pub fn purge(&self, cutoff: NaiveDateTime) -> Result<usize> {
        let cutoff = time(cutoff);
        self.db.execute(
            "DELETE FROM reply WHERE transmission_id IN
                 (SELECT id FROM transmission WHERE started < ?1 AND payload IS NULL)",
            [&cutoff],
        )?;
        let deleted = self.db.execute(
            "DELETE FROM transmission WHERE started < ?1 AND payload IS NULL",
            [&cutoff],
        )?;
        self.db.execute(
            "DELETE FROM reply WHERE transmission_id IS NULL AND received < ?1",
            [&cutoff],
        )?;
        Ok(deleted)
    }
}
