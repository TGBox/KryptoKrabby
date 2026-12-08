use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Local, NaiveDateTime};
use kk_auftrag::{Auftragssatz, EncryptionMode, Ik, Mode, UnbHeader};
use kk_journal::{Journal, NewTransmission, Transmission};
use kk_ktr::CostCarrierDirectory;
use kk_pki::identity::{
    certification_request, decrypt_key, encrypt_key, generate_key, read_certificates,
    test_certificate,
};
use kk_pki::{ITSG_ROOT_FINGERPRINTS, Identity, RequestSubject, TrustStore};
use kk_secon::Signer;
use kk_transport::{ReplyInbox, Submission, build_certificate_request, build_message};
use x509_cert::Certificate;

use crate::paths::{self, DataDir};
use crate::{CoreError, Result, Secret, Secrets, Settings};

/// Readiness of the ITSG certificate list and revocation list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustStatus {
    pub ready: bool,
    pub text: String,
}

/// Readiness of the practice's own key and certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityStatus {
    pub ready: bool,
    pub text: String,
}

/// A payload file checked, routed and encrypted, ready to be sent.
#[derive(Debug, Clone)]
pub struct Prepared {
    pub source: PathBuf,
    pub header: UnbHeader,
    /// Name of the acceptance point with decryption authority.
    pub acceptance_point: String,
    /// Name of the physical receiver (may be a network operator).
    pub physical_receiver: String,
    pub email: String,
    /// Subject of the certificate the payload was encrypted for.
    pub certificate: String,
    pub auftrag: Auftragssatz,
    pub payload: Vec<u8>,
    pub sealed: Vec<u8>,
}

/// Result of processing one reply mail.
#[derive(Debug, Clone)]
pub struct ReplyOutcome {
    pub subject: String,
    /// Journal entry the reply was assigned to.
    pub transmission: Option<i64>,
}

/// Everything needed to send billing files: settings, trust data, cost carrier
/// files, own identity and the journal.
pub struct Workspace {
    dir: DataDir,
    settings: Settings,
    secrets: Secrets,
    trust: std::result::Result<TrustStore, String>,
    cost_carriers: CostCarrierDirectory,
    cost_carrier_files: usize,
    identity: std::result::Result<Identity, String>,
    journal: Journal,
}

fn now() -> NaiveDateTime {
    Local::now().naive_local()
}

fn local_date(at: SystemTime) -> String {
    DateTime::<Local>::from(at).format("%d.%m.%Y").to_string()
}

fn describe(cert: &Certificate) -> String {
    let tbs = cert.tbs_certificate();
    format!(
        "{} (gültig bis {})",
        tbs.subject(),
        local_date(tbs.validity().not_after.to_system_time())
    )
}

fn load_trust(dir: &DataDir) -> Result<TrustStore> {
    let list = dir.acceptance_list_file();
    if !list.exists() {
        return Err(CoreError::Missing(
            "Zertifikatsliste der Annahmestellen fehlt, bitte herunterladen".into(),
        ));
    }
    let text = String::from_utf8_lossy(&paths::read(&list)?).into_owned();
    let mut store = TrustStore::new(true);
    store.add_certificates(kk_pki::parse_key_list(&text)?, &ITSG_ROOT_FINGERPRINTS)?;
    let crl = dir.crl_file();
    if crl.exists() {
        store.add_crl(kk_pki::parse_crl(&paths::read(&crl)?)?)?;
    }
    Ok(store)
}

fn load_cost_carriers(dir: &Path) -> Result<(CostCarrierDirectory, usize)> {
    let mut directory = CostCarrierDirectory::new();
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| CoreError::io(dir, e))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.to_ascii_lowercase().starts_with("ke"))
        })
        .collect();
    files.sort();
    for file in &files {
        directory.load(&paths::read(file)?)?;
    }
    Ok((directory, files.len()))
}

impl Workspace {
    /// Opens the workspace in `dir`. Missing trust data or identity do not fail
    /// here; they are reported by [`Self::trust_status`] and [`Self::identity_status`].
    pub fn open(dir: DataDir, secrets: Secrets) -> Result<Self> {
        let settings = Settings::load(&dir.settings_file())?;
        let journal = Journal::open(dir.journal_file())?;
        let (cost_carriers, cost_carrier_files) = load_cost_carriers(&dir.cost_carrier_dir())?;
        let mut workspace = Self {
            trust: load_trust(&dir).map_err(|e| e.to_string()),
            identity: Err(String::new()),
            dir,
            settings,
            secrets,
            cost_carriers,
            cost_carrier_files,
            journal,
        };
        workspace.reload_identity();
        Ok(workspace)
    }

    pub fn data_dir(&self) -> &DataDir {
        &self.dir
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn secrets(&self) -> &Secrets {
        &self.secrets
    }

    /// Stores new settings.
    pub fn save_settings(&mut self, settings: Settings) -> Result<()> {
        if !settings.ik.is_empty() {
            settings
                .ik
                .parse::<Ik>()
                .map_err(|e| CoreError::Settings(format!("IK: {e}")))?;
        }
        settings.save(&self.dir.settings_file())?;
        self.settings = settings;
        Ok(())
    }

    pub fn trust_status(&self) -> TrustStatus {
        match &self.trust {
            Ok(store) => TrustStatus {
                ready: true,
                text: format!(
                    "{} Zertifikate der Annahmestellen geladen",
                    store.certificates().len()
                ),
            },
            Err(e) => TrustStatus {
                ready: false,
                text: e.clone(),
            },
        }
    }

    pub fn identity_status(&self) -> IdentityStatus {
        match &self.identity {
            Ok(identity) => IdentityStatus {
                ready: true,
                text: describe(&identity.certificate),
            },
            Err(e) => IdentityStatus {
                ready: false,
                text: e.clone(),
            },
        }
    }

    /// Number of loaded cost carrier files and institutions.
    pub fn cost_carrier_status(&self) -> (usize, usize) {
        (self.cost_carrier_files, self.cost_carriers.len())
    }

    /// Reloads the cost carrier files from the data folder.
    pub fn reload_cost_carriers(&mut self) -> Result<()> {
        let (directory, files) = load_cost_carriers(&self.dir.cost_carrier_dir())?;
        self.cost_carriers = directory;
        self.cost_carrier_files = files;
        Ok(())
    }

    /// Copies cost carrier files into the data folder and reloads them.
    pub fn import_cost_carrier_files(&mut self, files: &[PathBuf]) -> Result<()> {
        for file in files {
            let mut check = CostCarrierDirectory::new();
            check.load(&paths::read(file)?)?;
            let name = file
                .file_name()
                .ok_or_else(|| CoreError::Missing(format!("{} ist keine Datei", file.display())))?;
            paths::write(&self.dir.cost_carrier_dir().join(name), &paths::read(file)?)?;
        }
        self.reload_cost_carriers()
    }

    /// Downloads the ITSG certificate list and revocation list, checks them and
    /// replaces the stored copies.
    pub fn download_trust_data(&mut self) -> Result<()> {
        let fetch = |url: &str| -> Result<Vec<u8>> {
            ureq::get(url)
                .call()
                .and_then(|mut r| r.body_mut().with_config().limit(64 << 20).read_to_vec())
                .map_err(|e| CoreError::Download(format!("{url}: {e}")))
        };
        let list = fetch(kk_pki::ITSG_ACCEPTANCE_LIST_URL)?;
        let crl = fetch(kk_pki::ITSG_CRL_URL)?;

        let mut check = TrustStore::new(true);
        check.add_certificates(
            kk_pki::parse_key_list(&String::from_utf8_lossy(&list))?,
            &ITSG_ROOT_FINGERPRINTS,
        )?;
        check.add_crl(kk_pki::parse_crl(&crl)?)?;

        paths::write(&self.dir.acceptance_list_file(), &list)?;
        paths::write(&self.dir.crl_file(), &crl)?;
        self.trust = Ok(check);
        Ok(())
    }

    fn load_identity(&self) -> Result<Identity> {
        let key_file = self.dir.key_file();
        if !key_file.exists() {
            return Err(CoreError::Missing(
                "Kein eigener Schlüssel vorhanden, bitte erzeugen".into(),
            ));
        }
        let cert_file = self.dir.certificate_file();
        if !cert_file.exists() {
            return Err(CoreError::Missing(
                "Schlüssel vorhanden, Zertifikat des ITSG fehlt noch".into(),
            ));
        }
        let passphrase = self.secrets.get(Secret::KeyPassphrase)?.ok_or_else(|| {
            CoreError::Missing("Kennwort des Schlüssels fehlt im Passwortspeicher".into())
        })?;
        let pem = String::from_utf8_lossy(&paths::read(&key_file)?).into_owned();
        let key = decrypt_key(&pem, &passphrase)?;
        let certs = read_certificates(&paths::read(&cert_file)?)?;
        Ok(Identity::from_key_and_certificates(key, certs)?)
    }

    /// Reloads key and certificate from the data folder.
    pub fn reload_identity(&mut self) {
        self.identity = self.load_identity().map_err(|e| e.to_string());
    }

    /// Generates a new key pair, stores it encrypted with `passphrase` and
    /// writes the certification request. Returns the path of the request file.
    pub fn create_key(&mut self, passphrase: &str, subject: &RequestSubject) -> Result<PathBuf> {
        if passphrase.chars().count() < 10 {
            return Err(CoreError::Settings(
                "Das Kennwort muss mindestens 10 Zeichen lang sein".into(),
            ));
        }
        let key = generate_key()?;
        let request = certification_request(&key, subject)?;
        let request_file = self.dir.identity_dir().join(subject.request_file_name());

        // Keep a previous key: an existing certificate may still be needed.
        let key_file = self.dir.key_file();
        if key_file.exists() {
            let stamp = Local::now().format("%Y%m%d-%H%M%S");
            let backup = key_file.with_extension(format!("{stamp}.pem"));
            fs::rename(&key_file, &backup).map_err(|e| CoreError::io(&backup, e))?;
        }
        paths::write(&key_file, encrypt_key(&key, passphrase)?.as_bytes())?;
        self.secrets.set(Secret::KeyPassphrase, passphrase)?;
        paths::write(&request_file, &request)?;
        self.reload_identity();
        Ok(request_file)
    }

    /// Creates a self-signed test certificate for the stored key, so the program
    /// can be tried out before the trust center's certificate arrives.
    pub fn create_test_certificate(&mut self, subject: &RequestSubject) -> Result<()> {
        let passphrase = self
            .secrets
            .get(Secret::KeyPassphrase)?
            .ok_or_else(|| CoreError::Missing("Kennwort des Schlüssels fehlt".into()))?;
        let pem = String::from_utf8_lossy(&paths::read(&self.dir.key_file())?).into_owned();
        let key = decrypt_key(&pem, &passphrase)?;
        let cert = test_certificate(&key, subject, 90)?;
        let der = der::Encode::to_der(&cert).map_err(|e| CoreError::Payload(e.to_string()))?;
        paths::write(&self.dir.certificate_file(), &der)?;
        self.reload_identity();
        Ok(())
    }

    /// Mails a certification request file to the ITSG trust center.
    pub fn send_certificate_request(&self, request_file: &Path) -> Result<()> {
        let request = paths::read(request_file)?;
        let file_name = request_file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| CoreError::Missing("ungültiger Dateiname".into()))?;
        let message = build_certificate_request(
            &self.settings.email,
            &self.settings.ik,
            file_name,
            &request,
        )?;
        kk_transport::send(&self.smtp_config()?, &message)?;
        Ok(())
    }

    /// Imports the certificate answer of the trust center after checking that it
    /// matches the stored key.
    pub fn import_certificate(&mut self, file: &Path) -> Result<()> {
        let bytes = paths::read(file)?;
        let passphrase = self
            .secrets
            .get(Secret::KeyPassphrase)?
            .ok_or_else(|| CoreError::Missing("Kennwort des Schlüssels fehlt".into()))?;
        let pem = String::from_utf8_lossy(&paths::read(&self.dir.key_file())?).into_owned();
        let key = decrypt_key(&pem, &passphrase)?;
        Identity::from_key_and_certificates(key, read_certificates(&bytes)?)?;
        paths::write(&self.dir.certificate_file(), &bytes)?;
        self.reload_identity();
        Ok(())
    }

    fn smtp_config(&self) -> Result<kk_transport::ServerConfig> {
        let password = self
            .secrets
            .get(Secret::SmtpPassword)?
            .ok_or_else(|| CoreError::Missing("SMTP-Kennwort fehlt".into()))?;
        Ok(self.settings.smtp.config(password))
    }

    fn imap_config(&self) -> Result<kk_transport::ServerConfig> {
        let password = self
            .secrets
            .get(Secret::ImapPassword)?
            .ok_or_else(|| CoreError::Missing("IMAP-Kennwort fehlt".into()))?;
        Ok(self.settings.imap.config(password))
    }

    /// Checks, routes and encrypts a payload file of the practice software.
    pub fn prepare(&self, source: &Path) -> Result<Prepared> {
        self.prepare_at(source, now())
    }

    /// Like [`Self::prepare`] at the local time `started`.
    pub fn prepare_at(&self, source: &Path, started: NaiveDateTime) -> Result<Prepared> {
        let identity = self
            .identity
            .as_ref()
            .map_err(|e| CoreError::Missing(e.clone()))?;
        let trust = self
            .trust
            .as_ref()
            .map_err(|e| CoreError::Missing(e.clone()))?;

        let payload = paths::read(source)?;
        let header = UnbHeader::parse(&payload)?;
        let own_ik: Ik =
            self.settings.ik.parse().map_err(|_| {
                CoreError::Settings("IK der Praxis fehlt in den Einstellungen".into())
            })?;
        if header.sender != own_ik {
            return Err(CoreError::Payload(format!(
                "Absender {} passt nicht zur eigenen IK {own_ik}",
                header.sender
            )));
        }

        let at: SystemTime = started
            .and_local_timezone(Local)
            .earliest()
            .map(SystemTime::from)
            .ok_or_else(|| CoreError::Payload("ungültige Uhrzeit".into()))?;
        let route = self.cost_carriers.route(&header.receiver, started.date())?;
        let certificate = trust.certificate_for_ik(header.receiver.as_str(), at)?;
        let signer = Signer {
            certificate: &identity.certificate,
            chain: &identity.chain,
            key: &identity.key,
        };
        let sealed = kk_secon::seal(&payload, &signer, std::slice::from_ref(&certificate))?;

        let transfer_number = self
            .journal
            .next_transfer_number(own_ik, route.physical.ik)?;
        let email = self.settings.email.trim();
        let auftrag = Auftragssatz {
            mode: header.test_indicator.mode(),
            transfer_number,
            sender_owner: own_ik,
            sender_physical: own_ik,
            receiver_user: header.receiver,
            receiver_physical: route.physical.ik,
            logical_file_name: header.logical_file_name.clone(),
            created: header.created,
            sent: started,
            payload_size: payload.len() as u64,
            transfer_size: sealed.len() as u64,
            encryption: EncryptionMode::Pkcs7,
            charset: route.charset.clone(),
            sender_email: (!email.is_empty()).then(|| email.to_owned()),
            error_number: 0,
            error_action: 0,
        };
        auftrag.to_bytes()?;

        Ok(Prepared {
            source: source.to_owned(),
            acceptance_point: route.decrypting.display_name(),
            physical_receiver: route.physical.display_name(),
            email: route.email.clone(),
            certificate: describe(&certificate),
            header,
            auftrag,
            payload,
            sealed,
        })
    }

    /// Sends a prepared file and documents it in the journal.
    /// Returns the journal id; a failed send is journaled as well.
    pub fn send(&mut self, prepared: &Prepared) -> Result<i64> {
        let mut auftrag = prepared.auftrag.clone();
        // The number may have advanced since preparing (another file was sent).
        auftrag.transfer_number = self
            .journal
            .next_transfer_number(auftrag.sender_physical, auftrag.receiver_physical)?;
        auftrag.sent = now();

        let contact = self.settings.contact();
        let message = build_message(&Submission {
            from: &self.settings.email,
            to: &prepared.email,
            auftrag: &auftrag,
            payload: &prepared.sealed,
            contact: &contact,
        })?;
        let smtp = self.smtp_config()?;
        let id = self.journal.record(&NewTransmission {
            auftrag: &auftrag,
            source: &prepared.source.display().to_string(),
            recipient_email: &prepared.email,
            payload: &prepared.payload,
            started: auftrag.sent,
        })?;
        match kk_transport::send(&smtp, &message) {
            Ok(()) => {
                self.journal.mark_sent(id, now())?;
                Ok(id)
            }
            Err(e) => {
                self.journal.mark_failed(id, now(), &e.to_string())?;
                Err(e.into())
            }
        }
    }

    /// Fetches unseen replies, journals them and marks them as seen.
    pub fn fetch_replies(&mut self) -> Result<Vec<ReplyOutcome>> {
        let mut inbox = ReplyInbox::connect(&self.imap_config()?, &self.settings.imap_folder)?;
        let mut outcomes = Vec::new();
        let mut handled = Vec::new();
        for raw in inbox.unseen()? {
            let Some(reply) = kk_transport::parse_reply(&raw.data) else {
                continue;
            };
            if reply.parsed.is_none() {
                // Not a reply of an acceptance point: leave it unread for the user.
                continue;
            }
            let transmission = self.journal.record_reply(&reply, &raw.data, now())?;
            handled.push(raw.uid);
            outcomes.push(ReplyOutcome {
                subject: reply.subject,
                transmission,
            });
        }
        inbox.mark_seen(&handled)?;
        inbox.close()?;
        Ok(outcomes)
    }

    /// Checks the SMTP and IMAP settings by connecting to both servers.
    pub fn test_mail_servers(&self) -> Result<()> {
        kk_transport::test_smtp(&self.smtp_config()?)?;
        ReplyInbox::connect(&self.imap_config()?, &self.settings.imap_folder)?.close()?;
        Ok(())
    }

    pub fn journal(&self) -> &Journal {
        &self.journal
    }

    /// The newest journal entries.
    pub fn transmissions(&self, limit: u32) -> Result<Vec<Transmission>> {
        Ok(self.journal.list(limit)?)
    }

    pub fn mark_paid(&self, id: i64) -> Result<()> {
        Ok(self.journal.mark_paid(id, now())?)
    }

    /// Deletes journal entries older than two years whose payment is documented.
    pub fn purge_journal(&self) -> Result<usize> {
        let cutoff = now() - chrono::Duration::days(2 * 366);
        Ok(self.journal.purge(cutoff)?)
    }
}

/// Human readable mode for the user interface.
pub fn mode_label(mode: Mode) -> &'static str {
    match mode {
        Mode::Echt => "Echtdaten",
        Mode::Test => "Testdaten",
    }
}
