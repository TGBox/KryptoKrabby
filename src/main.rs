// Hide the console window in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{anyhow, Context, Result};
use kk_core::{
    mode_label, DataDir, MailServer, Prepared, RequestSubject, Secret, Secrets, ServerSecurity,
    Settings, Status, Transmission, Workspace, ITSG_REQUEST_ADDRESS,
};
use rfd::{FileDialog, MessageButtons, MessageDialog, MessageDialogResult, MessageLevel};
use slint::{ComponentHandle, ModelRc, SharedString, StandardListViewItem, VecModel};

slint::include_modules!();

/// State shared between the UI thread and background tasks.
#[derive(Clone)]
struct Shared {
    workspace: Arc<Mutex<Workspace>>,
    prepared: Arc<Mutex<Option<Prepared>>>,
}

impl Shared {
    fn workspace(&self) -> Result<MutexGuard<'_, Workspace>> {
        self.workspace
            .lock()
            .map_err(|_| anyhow!("interner Fehler: Arbeitsbereich gesperrt"))
    }
}

fn status_label(status: Status) -> &'static str {
    match status {
        Status::Prepared => "vorbereitet",
        Status::Sent => "gesendet, ohne Rückmeldung",
        Status::Failed => "Versand fehlgeschlagen",
        Status::Accepted => "angenommen",
        Status::FileRejected => "Datei abgelehnt",
        Status::RecordsRejected => "Datensätze abgewiesen",
    }
}

fn error_text(error: &anyhow::Error) -> String {
    error
        .chain()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
}

fn set_status(ui: &AppWindow, text: impl Into<SharedString>, error: bool) {
    ui.set_status_text(text.into());
    ui.set_status_error(error);
}

fn confirm(title: &str, text: &str) -> bool {
    MessageDialog::new()
        .set_level(MessageLevel::Warning)
        .set_title(title)
        .set_description(text)
        .set_buttons(MessageButtons::YesNo)
        .show()
        == MessageDialogResult::Yes
}

/// Runs `task` on a worker thread while the UI shows `busy_text`, then hands the
/// result to `done` on the UI thread.
fn run_task<T, F, D>(ui: &AppWindow, busy_text: &str, task: F, done: D)
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
    D: FnOnce(&AppWindow, T) + Send + 'static,
{
    ui.set_busy(true);
    set_status(ui, busy_text, false);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let result = task();
        // The window only disappears when the program ends; nothing to report then.
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_busy(false);
            match result {
                Ok(value) => done(&ui, value),
                Err(e) => set_status(&ui, error_text(&e), true),
            }
        });
    });
}

fn refresh_status(ui: &AppWindow, ws: &Workspace) {
    let trust = ws.trust_status();
    ui.set_trust_ok(trust.ready);
    ui.set_trust_text(trust.text.into());
    let identity = ws.identity_status();
    ui.set_identity_ok(identity.ready);
    ui.set_identity_text(identity.text.into());
    let (files, institutions) = ws.cost_carrier_status();
    ui.set_ktr_ok(institutions > 0);
    ui.set_ktr_text(if files == 0 {
        "Keine Kostenträgerdateien vorhanden, bitte importieren".into()
    } else {
        format!("{files} Dateien mit {institutions} Einträgen geladen").into()
    });
}

fn journal_row(t: &Transmission) -> ModelRc<StandardListViewItem> {
    let cells: Vec<StandardListViewItem> = [
        t.finished
            .unwrap_or(t.started)
            .format("%d.%m.%Y %H:%M")
            .to_string(),
        t.physical_name.clone(),
        t.logical_name.clone(),
        t.recipient_email.clone(),
        match &t.error {
            Some(e) if t.status == Status::Failed => format!("{}: {e}", status_label(t.status)),
            _ => status_label(t.status).to_owned(),
        },
        t.reference.clone().unwrap_or_default(),
        if t.has_copy { "ja" } else { "nein" }.to_owned(),
    ]
    .into_iter()
    .map(|text| StandardListViewItem::from(SharedString::from(text)))
    .collect();
    ModelRc::new(VecModel::from(cells))
}

fn refresh_journal(ui: &AppWindow, ws: &Workspace) {
    match ws.transmissions(500) {
        Ok(list) => {
            let rows: Vec<_> = list.iter().map(journal_row).collect();
            let ids: Vec<i32> = list
                .iter()
                .map(|t| i32::try_from(t.id).unwrap_or(-1))
                .collect();
            ui.set_journal_selected(-1);
            ui.set_journal_rows(ModelRc::new(VecModel::from(rows)));
            ui.set_journal_ids(ModelRc::new(VecModel::from(ids)));
        }
        Err(e) => set_status(ui, e.to_string(), true),
    }
}

fn load_settings(ui: &AppWindow, ws: &Workspace) {
    let s = ws.settings();
    ui.set_ik(s.ik.clone().into());
    ui.set_company(s.company.clone().into());
    ui.set_contact_person(s.contact_person.clone().into());
    ui.set_phone(s.phone.clone().into());
    ui.set_fax(s.fax.clone().into());
    ui.set_email(s.email.clone().into());
    ui.set_smtp_host(s.smtp.host.clone().into());
    ui.set_smtp_port(s.smtp.port.to_string().into());
    ui.set_smtp_starttls(s.smtp.security == ServerSecurity::StartTls);
    ui.set_smtp_user(s.smtp.username.clone().into());
    ui.set_imap_host(s.imap.host.clone().into());
    ui.set_imap_port(s.imap.port.to_string().into());
    ui.set_imap_starttls(s.imap.security == ServerSecurity::StartTls);
    ui.set_imap_user(s.imap.username.clone().into());
    ui.set_imap_folder(s.imap_folder.clone().into());
    let secret = |secret| ws.secrets().get(secret).ok().flatten().unwrap_or_default();
    ui.set_smtp_password(secret(Secret::SmtpPassword).into());
    ui.set_imap_password(secret(Secret::ImapPassword).into());
}

fn server_from_ui(
    host: SharedString,
    port: SharedString,
    starttls: bool,
    user: SharedString,
    what: &str,
) -> Result<MailServer> {
    Ok(MailServer {
        host: host.trim().to_owned(),
        port: port
            .trim()
            .parse()
            .with_context(|| format!("Port des {what}-Servers ist keine Zahl"))?,
        security: if starttls {
            ServerSecurity::StartTls
        } else {
            ServerSecurity::Tls
        },
        username: user.trim().to_owned(),
    })
}

fn save_settings(ui: &AppWindow, ws: &mut Workspace) -> Result<()> {
    let settings = Settings {
        ik: ui.get_ik().trim().to_owned(),
        company: ui.get_company().trim().to_owned(),
        contact_person: ui.get_contact_person().trim().to_owned(),
        phone: ui.get_phone().trim().to_owned(),
        fax: ui.get_fax().trim().to_owned(),
        email: ui.get_email().trim().to_owned(),
        smtp: server_from_ui(
            ui.get_smtp_host(),
            ui.get_smtp_port(),
            ui.get_smtp_starttls(),
            ui.get_smtp_user(),
            "SMTP",
        )?,
        imap: server_from_ui(
            ui.get_imap_host(),
            ui.get_imap_port(),
            ui.get_imap_starttls(),
            ui.get_imap_user(),
            "IMAP",
        )?,
        imap_folder: match ui.get_imap_folder().trim() {
            "" => "INBOX".to_owned(),
            folder => folder.to_owned(),
        },
        outbox_dir: ws.settings().outbox_dir.clone(),
    };
    ws.save_settings(settings)?;
    ws.secrets()
        .set(Secret::SmtpPassword, &ui.get_smtp_password())?;
    ws.secrets()
        .set(Secret::ImapPassword, &ui.get_imap_password())?;
    Ok(())
}

fn request_subject(settings: &Settings) -> Result<RequestSubject> {
    if settings.ik.is_empty() || settings.company.is_empty() || settings.contact_person.is_empty() {
        return Err(anyhow!(
            "Bitte zuerst IK, Firma und Ansprechpartner in den Einstellungen speichern"
        ));
    }
    Ok(RequestSubject {
        ik: settings.ik.clone(),
        organisation: settings.company.clone(),
        contact: settings.contact_person.clone(),
    })
}

fn show_prepared(ui: &AppWindow, p: &Prepared) {
    let a = &p.auftrag;
    ui.set_prepared_file(p.source.display().to_string().into());
    ui.set_prepared_sender(a.sender_owner.to_string().into());
    ui.set_prepared_acceptance_point(
        format!("{} ({})", p.acceptance_point, a.receiver_user).into(),
    );
    ui.set_prepared_receiver(format!("{} ({})", p.physical_receiver, a.receiver_physical).into());
    ui.set_prepared_email(p.email.clone().into());
    ui.set_prepared_mode(mode_label(a.mode).into());
    ui.set_prepared_transfer(
        format!(
            "{}{} – logisch {}",
            a.mode.verfahrenskennung(),
            a.transfer_number,
            a.logical_file_name
        )
        .into(),
    );
    ui.set_prepared_sizes(
        format!(
            "{} Byte Nutzdaten, {} Byte verschlüsselt",
            a.payload_size, a.transfer_size
        )
        .into(),
    );
    ui.set_prepared_certificate(p.certificate.clone().into());
    ui.set_has_prepared(true);
}

fn connect_send(ui: &AppWindow, shared: &Shared) {
    let weak = ui.as_weak();
    let sh = shared.clone();
    ui.on_choose_file(move || {
        let Some(ui) = weak.upgrade() else { return };
        let start_dir = sh
            .workspace()
            .map(|ws| ws.settings().outbox_dir.clone())
            .unwrap_or_default();
        let mut dialog = FileDialog::new().set_title("Nutzdatei der Praxissoftware auswählen");
        if !start_dir.is_empty() {
            dialog = dialog.set_directory(&start_dir);
        }
        let Some(file) = dialog.pick_file() else {
            return;
        };
        ui.set_has_prepared(false);
        let task_sh = sh.clone();
        let done_sh = sh.clone();
        run_task(
            &ui,
            "Datei wird geprüft und verschlüsselt …",
            move || {
                let ws = task_sh.workspace()?;
                Ok(ws.prepare(&file)?)
            },
            move |ui, prepared| {
                show_prepared(ui, &prepared);
                if let Ok(mut slot) = done_sh.prepared.lock() {
                    *slot = Some(prepared);
                }
                set_status(
                    ui,
                    "Datei geprüft. Bitte Angaben kontrollieren und senden.",
                    false,
                );
            },
        );
    });

    let weak = ui.as_weak();
    let sh = shared.clone();
    ui.on_send_prepared(move || {
        let Some(ui) = weak.upgrade() else { return };
        let prepared = sh.prepared.lock().ok().and_then(|p| p.clone());
        let Some(prepared) = prepared else { return };
        let question = format!(
            "{} an {} senden?\n\nAnnahmestelle: {}\nLogischer Dateiname: {}",
            mode_label(prepared.auftrag.mode),
            prepared.email,
            prepared.acceptance_point,
            prepared.auftrag.logical_file_name
        );
        if !confirm("Versand bestätigen", &question) {
            return;
        }
        let task_sh = sh.clone();
        let done_sh = sh.clone();
        run_task(
            &ui,
            "Datei wird gesendet …",
            move || {
                let mut ws = task_sh.workspace()?;
                let id = ws.send(&prepared)?;
                Ok(ws.journal().get(id)?)
            },
            move |ui, sent| {
                if let Ok(mut slot) = done_sh.prepared.lock() {
                    *slot = None;
                }
                ui.set_has_prepared(false);
                if let Ok(ws) = done_sh.workspace() {
                    refresh_journal(ui, &ws);
                }
                set_status(
                    ui,
                    format!(
                        "{} an {} gesendet. Die Rückmeldung erscheint im Journal.",
                        sent.physical_name, sent.recipient_email
                    ),
                    false,
                );
            },
        );
    });
}

fn connect_journal(ui: &AppWindow, shared: &Shared) {
    let weak = ui.as_weak();
    let sh = shared.clone();
    ui.on_refresh_journal(move || {
        let Some(ui) = weak.upgrade() else { return };
        if let Ok(ws) = sh.workspace() {
            refresh_journal(&ui, &ws);
        }
    });

    let weak = ui.as_weak();
    let sh = shared.clone();
    ui.on_fetch_replies(move || {
        let Some(ui) = weak.upgrade() else { return };
        let task_sh = sh.clone();
        let done_sh = sh.clone();
        run_task(
            &ui,
            "Rückmeldungen werden abgerufen …",
            move || Ok(task_sh.workspace()?.fetch_replies()?),
            move |ui, outcomes| {
                if let Ok(ws) = done_sh.workspace() {
                    refresh_journal(ui, &ws);
                }
                let matched = outcomes.iter().filter(|o| o.transmission.is_some()).count();
                set_status(
                    ui,
                    format!(
                        "{} Rückmeldungen abgerufen, {matched} davon einem Versand zugeordnet.",
                        outcomes.len()
                    ),
                    false,
                );
            },
        );
    });

    let weak = ui.as_weak();
    let sh = shared.clone();
    ui.on_mark_paid(move |id| {
        let Some(ui) = weak.upgrade() else { return };
        if !confirm(
            "Zahlung vermerken",
            "Die Abrechnung als bezahlt markieren? Die Sicherungskopie der Nutzdatei wird dabei gelöscht.",
        ) {
            return;
        }
        let result = sh.workspace().and_then(|ws| {
            ws.mark_paid(i64::from(id))?;
            refresh_journal(&ui, &ws);
            Ok(())
        });
        match result {
            Ok(()) => set_status(&ui, "Zahlung vermerkt.", false),
            Err(e) => set_status(&ui, error_text(&e), true),
        }
    });
}

fn connect_certificates(ui: &AppWindow, shared: &Shared) {
    let weak = ui.as_weak();
    let sh = shared.clone();
    ui.on_download_trust(move || {
        let Some(ui) = weak.upgrade() else { return };
        let task_sh = sh.clone();
        let done_sh = sh.clone();
        run_task(
            &ui,
            "Zertifikatsliste und Sperrliste werden geladen …",
            move || Ok(task_sh.workspace()?.download_trust_data()?),
            move |ui, ()| {
                if let Ok(ws) = done_sh.workspace() {
                    refresh_status(ui, &ws);
                }
                set_status(ui, "Zertifikatsliste und Sperrliste aktualisiert.", false);
            },
        );
    });

    let weak = ui.as_weak();
    let sh = shared.clone();
    ui.on_import_ktr(move || {
        let Some(ui) = weak.upgrade() else { return };
        let extensions: Vec<String> = (0..10).map(|n| format!("ke{n}")).collect();
        let Some(files) = FileDialog::new()
            .set_title("Kostenträgerdateien auswählen")
            .add_filter("Kostenträgerdateien", &extensions)
            .add_filter("Alle Dateien", &["*"])
            .pick_files()
        else {
            return;
        };
        let task_sh = sh.clone();
        let done_sh = sh.clone();
        run_task(
            &ui,
            "Kostenträgerdateien werden eingelesen …",
            move || Ok(task_sh.workspace()?.import_cost_carrier_files(&files)?),
            move |ui, ()| {
                if let Ok(ws) = done_sh.workspace() {
                    refresh_status(ui, &ws);
                }
                set_status(ui, "Kostenträgerdateien importiert.", false);
            },
        );
    });

    let weak = ui.as_weak();
    let sh = shared.clone();
    ui.on_create_key(move |passphrase| {
        let Some(ui) = weak.upgrade() else { return };
        let subject = match sh.workspace().and_then(|ws| request_subject(ws.settings())) {
            Ok(subject) => subject,
            Err(e) => return set_status(&ui, error_text(&e), true),
        };
        if !confirm(
            "Schlüssel erzeugen",
            "Einen neuen Schlüssel und einen Zertifizierungsantrag erzeugen? Ein bestehender Schlüssel wird gesichert und ist danach nicht mehr aktiv.",
        ) {
            return;
        }
        let passphrase = passphrase.to_string();
        let task_sh = sh.clone();
        let done_sh = sh.clone();
        run_task(
            &ui,
            "Schlüssel wird erzeugt, das dauert etwas …",
            move || Ok(task_sh.workspace()?.create_key(&passphrase, &subject)?),
            move |ui, request: PathBuf| {
                ui.set_key_passphrase(SharedString::new());
                ui.set_key_passphrase_repeat(SharedString::new());
                if let Ok(ws) = done_sh.workspace() {
                    refresh_status(ui, &ws);
                }
                set_status(
                    ui,
                    format!("Schlüssel erzeugt. Antrag gespeichert: {}", request.display()),
                    false,
                );
            },
        );
    });

    let weak = ui.as_weak();
    let sh = shared.clone();
    ui.on_send_request(move || {
        let Some(ui) = weak.upgrade() else { return };
        let request = match sh.workspace().and_then(|ws| {
            let subject = request_subject(ws.settings())?;
            Ok(ws
                .data_dir()
                .identity_dir()
                .join(subject.request_file_name()))
        }) {
            Ok(path) if path.exists() => path,
            Ok(_) => {
                return set_status(
                    &ui,
                    "Es gibt noch keinen Antrag, bitte zuerst den Schlüssel erzeugen.",
                    true,
                )
            }
            Err(e) => return set_status(&ui, error_text(&e), true),
        };
        if !confirm(
            "Antrag senden",
            &format!(
                "Den Zertifizierungsantrag {} per E-Mail an {} senden?",
                request.display(),
                ITSG_REQUEST_ADDRESS
            ),
        ) {
            return;
        }
        let task_sh = sh.clone();
        run_task(
            &ui,
            "Antrag wird gesendet …",
            move || Ok(task_sh.workspace()?.send_certificate_request(&request)?),
            move |ui, ()| {
                set_status(
                    ui,
                    "Antrag gesendet. Das ITSG schickt das Zertifikat per E-Mail zurück.",
                    false,
                );
            },
        );
    });

    let weak = ui.as_weak();
    let sh = shared.clone();
    ui.on_import_certificate(move || {
        let Some(ui) = weak.upgrade() else { return };
        let Some(file) = FileDialog::new()
            .set_title("Zertifikat des ITSG auswählen")
            .add_filter("Zertifikate", &["p7c", "p7b", "cer", "crt", "der", "pem"])
            .add_filter("Alle Dateien", &["*"])
            .pick_file()
        else {
            return;
        };
        let task_sh = sh.clone();
        let done_sh = sh.clone();
        run_task(
            &ui,
            "Zertifikat wird geprüft …",
            move || Ok(task_sh.workspace()?.import_certificate(&file)?),
            move |ui, ()| {
                if let Ok(ws) = done_sh.workspace() {
                    refresh_status(ui, &ws);
                }
                set_status(ui, "Zertifikat importiert.", false);
            },
        );
    });

    let weak = ui.as_weak();
    let sh = shared.clone();
    ui.on_create_test_certificate(move || {
        let Some(ui) = weak.upgrade() else { return };
        let subject = match sh.workspace().and_then(|ws| request_subject(ws.settings())) {
            Ok(subject) => subject,
            Err(e) => return set_status(&ui, error_text(&e), true),
        };
        if !confirm(
            "Testzertifikat",
            "Ein selbst ausgestelltes Testzertifikat ersetzt das importierte Zertifikat. Annahmestellen lehnen damit signierte Dateien ab. Fortfahren?",
        ) {
            return;
        }
        let task_sh = sh.clone();
        let done_sh = sh.clone();
        run_task(
            &ui,
            "Testzertifikat wird erzeugt …",
            move || Ok(task_sh.workspace()?.create_test_certificate(&subject)?),
            move |ui, ()| {
                if let Ok(ws) = done_sh.workspace() {
                    refresh_status(ui, &ws);
                }
                set_status(ui, "Testzertifikat erzeugt (90 Tage gültig).", false);
            },
        );
    });

    let sh = shared.clone();
    ui.on_open_data_dir(move || {
        if let Ok(ws) = sh.workspace() {
            // Opening the folder is a convenience; a failure needs no handling.
            let _ = std::process::Command::new("explorer")
                .arg(ws.data_dir().root())
                .spawn();
        }
    });
}

fn connect_settings(ui: &AppWindow, shared: &Shared) {
    let weak = ui.as_weak();
    let sh = shared.clone();
    ui.on_save_settings(move || {
        let Some(ui) = weak.upgrade() else { return };
        let result = sh
            .workspace()
            .and_then(|mut ws| save_settings(&ui, &mut ws));
        match result {
            Ok(()) => set_status(&ui, "Einstellungen gespeichert.", false),
            Err(e) => set_status(&ui, error_text(&e), true),
        }
    });

    let weak = ui.as_weak();
    let sh = shared.clone();
    ui.on_test_servers(move || {
        let Some(ui) = weak.upgrade() else { return };
        if let Err(e) = sh
            .workspace()
            .and_then(|mut ws| save_settings(&ui, &mut ws))
        {
            return set_status(&ui, error_text(&e), true);
        }
        let task_sh = sh.clone();
        run_task(
            &ui,
            "Verbindung zu den Mailservern wird geprüft …",
            move || Ok(task_sh.workspace()?.test_mail_servers()?),
            move |ui, ()| set_status(ui, "SMTP- und IMAP-Server sind erreichbar.", false),
        );
    });
}

fn open_workspace() -> Result<Workspace> {
    let dir = DataDir::default_location()?;
    let ws = Workspace::open(dir, Secrets::system())?;
    // Retention: two years, unpaid copies are kept (TA 1, 2.2).
    ws.purge_journal()?;
    Ok(ws)
}

fn main() -> Result<()> {
    let workspace = match open_workspace() {
        Ok(ws) => ws,
        Err(e) => {
            MessageDialog::new()
                .set_level(MessageLevel::Error)
                .set_title("KryptoKrabby")
                .set_description(format!("Start nicht möglich: {}", error_text(&e)))
                .show();
            return Err(e);
        }
    };

    let ui = AppWindow::new()?;
    refresh_status(&ui, &workspace);
    refresh_journal(&ui, &workspace);
    load_settings(&ui, &workspace);
    set_status(
        &ui,
        if workspace.settings().ik.is_empty() {
            "Willkommen! Bitte zuerst die Einstellungen ausfüllen."
        } else {
            "Bereit."
        },
        false,
    );

    let shared = Shared {
        workspace: Arc::new(Mutex::new(workspace)),
        prepared: Arc::new(Mutex::new(None)),
    };
    connect_send(&ui, &shared);
    connect_journal(&ui, &shared);
    connect_certificates(&ui, &shared);
    connect_settings(&ui, &shared);

    ui.run()?;
    Ok(())
}
