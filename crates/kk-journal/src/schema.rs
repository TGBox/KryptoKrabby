/// Current schema version, stored in `PRAGMA user_version`.
pub const VERSION: i32 = 1;

/// Statements creating schema version 1.
pub const V1: &str = "
CREATE TABLE transfer_counter (
    sender   TEXT NOT NULL,
    receiver TEXT NOT NULL,
    next     INTEGER NOT NULL,
    PRIMARY KEY (sender, receiver)
);

CREATE TABLE transmission (
    id                INTEGER PRIMARY KEY,
    sender            TEXT NOT NULL,
    sender_physical   TEXT NOT NULL,
    receiver_user     TEXT NOT NULL,
    receiver_physical TEXT NOT NULL,
    mode              TEXT NOT NULL CHECK (mode IN ('E', 'T')),
    transfer_number   INTEGER NOT NULL,
    physical_name     TEXT NOT NULL,
    logical_name      TEXT NOT NULL,
    source            TEXT NOT NULL,
    recipient_email   TEXT NOT NULL,
    created           TEXT NOT NULL,
    started           TEXT NOT NULL,
    finished          TEXT,
    payload_size      INTEGER NOT NULL,
    transfer_size     INTEGER NOT NULL,
    status            TEXT NOT NULL,
    error             TEXT,
    reference         TEXT,
    paid              TEXT,
    payload           BLOB,
    auftrag           BLOB NOT NULL
);
CREATE INDEX transmission_match
    ON transmission (sender, transfer_number, mode);

CREATE TABLE reply (
    id              INTEGER PRIMARY KEY,
    transmission_id INTEGER REFERENCES transmission (id) ON DELETE SET NULL,
    received        TEXT NOT NULL,
    kind            TEXT,
    subject         TEXT NOT NULL,
    from_address    TEXT,
    reference       TEXT,
    body            TEXT NOT NULL,
    raw             BLOB NOT NULL
);
";
