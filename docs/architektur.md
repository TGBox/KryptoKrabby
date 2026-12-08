# KryptoKrabby – Scope & Architekturvorschlag

Stand: 08.12.2026 · Status: **Entscheidungen getroffen** (siehe Abschnitt 6)

KryptoKrabby soll für Sonstige Leistungserbringer (Heilmittel, §302 SGB V) die Aufgaben
übernehmen, die heute „Dakota“ erledigt: Abrechnungsdatei verschlüsseln und signieren,
Auftragsdatei erzeugen, an die richtige Datenannahmestelle senden, Rückmeldungen
auswerten und alles revisionssicher dokumentieren.

## 1. Maßgebliche Spezifikationen (geprüft am 08.12.2026)

| Thema | Dokument | Version / gültig ab | Kernaussage für uns |
|---|---|---|---|
| Fachverfahren | TA 1 zu §302 SGB V | V22, ab 01.02.2027 (V21 bis 30.04.2027) | Eine Nutzdatei (UNB–UNZ) je Datenannahmestelle mit Entschlüsselungsbefugnis und Kassenart; Dokumentation ≥ 2 Jahre |
| Übermittlung | TA 1 Anhang 1 | 31.08.2017 | DFÜ ist Pflicht. Zulässig: **E-Mail (GGT Anl. 7)**, FTAM over IP, HTTP(S) nur bilateral. **eXTra ist für §302 nicht vorgesehen.** |
| Dateinamen | TA 1 Anhang 1 | – | Logisch: `SL` + IK-Stellen 3–8 + `S`/`A` + Abrechnungsmonat; physikalisch: `ESOL0nnn` (Echt) / `TSOL0nnn` (Test) |
| Kostenträgerdatei | TA 1 Anhang 3 | V10, ab 01.02.2027 | EDIFACT-ähnlich: IDK, VDT, FKT, KTO, VKG, NAM, ANS, ASP, UEM, DFU. Routing über VKG (Kasse → Datenannahmestelle, Entschlüsselungsbefugnis) und UEM/DFU (Medium, E-Mail-Adresse) |
| Auftragsdatei | GGT Anlage 2 | ab 01.01.2025 | Fester Satz, **348 Byte**, ISO-8859-1 |
| E-Mail-Transport | GGT Anlage 7 | ab 01.07.2016 | Genau **zwei Anhänge** je Mail (Auftragsdatei `*.AUF` + Nutzdatei), Betreff ohne Umlaute, Rückmeldung (Annahmebestätigung/Ablehnung) per E-Mail |
| Kryptografie | GGT Anlage 16 (SECON) | Stand 02.09.2025, ab 01.01.2026, gültig bis 30.11.2031 | PKCS#7: **erst signieren, dann verschlüsseln**. RSA 4096, Signatur RSASSA-PSS (SHA-256, MGF1-SHA-256, Salt 32), Schlüsseltransport RSAES-OAEP (SHA-256), Inhalt AES-256-CBC |
| Post-Quanten | GGT Anlage 16a | ab 01.12.2028 | Hybrid ML-KEM-768 / ML-DSA-65, CMS AuthEnvelopedData + AES-256-GCM. Ab 01.12.2031 Pflicht. Für später einplanen. |
| Zertifikate | ITSG Trust Center | – | Eigenes Zertifikat per PKCS#10-Antrag (`<IK8>.p10`) + schriftlichem Antrag; Annahmestellen-Liste `annahme-rsa4096.key` und Sperrliste unter `https://trustcenter-data.itsg.de/dale/` (Base64-Zertifikate, durch Leerzeilen getrennt) |

Quellen: gkv-datenaustausch.de (TA §302, GGT Anlagen 2, 7, 16, 16a), trustcenter-data.itsg.de.

## 2. Scope

### Version 1 (MVP)

1. **Schlüssel & Zertifikat**: RSA-4096-Schlüssel erzeugen, PKCS#10-Antrag für das ITSG
   Trust Center erstellen, Zertifizierungsantwort (PKCS#7) importieren, Schlüssel lokal
   passwortgeschützt (PKCS#8, verschlüsselt) speichern.
2. **Verzeichnisse aktualisieren**: Annahmestellen-Zertifikate und Sperrliste vom ITSG
   laden, Kostenträgerdateien der Kassenarten laden und parsen.
3. **Routing**: Zu einer Abrechnungsdatei die Datenannahmestelle(n) mit
   Entschlüsselungsbefugnis, deren Zertifikat und E-Mail-Adresse bestimmen.
4. **Verschlüsseln**: SignedData (PSS) → EnvelopedData (OAEP + AES-256-CBC), DER-kodiert.
5. **Auftragsdatei** (348 Byte) erzeugen, Transfernummer verwalten.
6. **Versand per SMTP** (TLS) mit genau zwei Anhängen.
7. **Protokoll**: Versandjournal mit allen Pflichtangaben (Anhang 1, 4.5), 2 Jahre Aufbewahrung.
8. **Testmodus**: `TSOL0`-Dateien für die Erprobung mit den Annahmestellen.

9. **Rückmeldungen per IMAP** abholen und den Sendungen zuordnen (Annahmebestätigung, Ablehnung).
10. **Slint-GUI** als Hauptoberfläche.

### Version 2

- Anlage 16a (PQC) als zweites Kryptoprofil.
- Optional: HTTP(S)-Übermittlung, wo bilateral vereinbart.

### Nicht im Scope

- **Erstellen** der Abrechnungsdaten (SLGA/SLLA-EDIFACT). Das bleibt Sache der
  Praxissoftware; KryptoKrabby übernimmt die fertige Nutzdatei. Eine Plausibilitätsprüfung
  der UNB/UNZ-Segmente (Absender-IK, Empfänger-IK, logischer Dateiname) ist aber drin.
- FTAM, Datenträgerversand, X.400.

## 3. Architektur

Cargo-Workspace, Fachlogik strikt getrennt von der Oberfläche:

```
KryptoKrabby/
├── crates/
│   ├── kk-secon/      # Anlage 16: CMS SignedData/EnvelopedData, PSS/OAEP, Zertifikatsprüfung, CRL
│   ├── kk-pki/        # Schlüsselerzeugung, PKCS#10, PKCS#7-Antwort, Key-Store, ITSG-Listen
│   ├── kk-ktr/        # Parser Kostenträgerdatei + Routing (IK → Annahmestelle, Zertifikat, Adresse)
│   ├── kk-auftrag/    # Auftragsdatei (348 Byte), Dateinamen, Transfernummern, UNB-Prüfung
│   ├── kk-transport/  # SMTP-Versand, IMAP-Rückmeldungen
│   └── kk-journal/    # Versandjournal (SQLite), Archiv der gesendeten Dateien
├── src/               # Slint-Oberfläche (deutsch), Haupt-Binary
└── docs/
```

### Krypto-Bausteine (reines Rust, kein OpenSSL nötig)

| Aufgabe | Crate |
|---|---|
| ASN.1 / CMS-Strukturen | `der`, `cms`, `x509-cert`, `spki`, `pkcs8`, `x509-ocsp` (falls nötig) |
| RSA-PSS / RSA-OAEP | `rsa` |
| AES-256-CBC | `aes`, `cbc` |
| SHA-256 | `sha2` |
| PQC (V2) | `ml-kem`, `ml-dsa` |
| SMTP / IMAP | `lettre` (rustls) / `async-imap` |
| Journal | `rusqlite` |
| Fehler | `thiserror` (Crates), `anyhow` (Apps) |

Die `cms`-Builder unterstützen OAEP und PSS nicht vollständig out of the box; die
RecipientInfo- und SignerInfo-Teile bauen wir daher selbst mit den `cms`-Datentypen.
Abgesichert wird das über Testvektoren: Roundtrip gegen OpenSSL (`openssl cms`) und
idealerweise eine Testdatei, die eine Annahmestelle im Testverfahren akzeptiert.

### Datenfluss Versand

```
Nutzdatei (von Praxissoftware)
  → UNB prüfen, Empfänger-IK lesen
  → kk-ktr: Datenannahmestelle + E-Mail + Zertifikat
  → kk-pki: Zertifikat gegen ITSG-Kette und Sperrliste prüfen
  → kk-secon: signieren (eigener Schlüssel) → verschlüsseln (Annahmestelle)
  → kk-auftrag: ESOL0nnn + ESOL0nnn.AUF
  → kk-transport: SMTP-Mail mit 2 Anhängen
  → kk-journal: Eintrag + Kopie bis zur Bezahlung aufbewahren
```

## 4. Sicherheit

- Privater Schlüssel nur verschlüsselt auf der Platte (PKCS#8 mit scrypt/PBKDF2 + AES-256),
  Passwort wird nicht gespeichert; optional Windows-Zertifikatsspeicher/DPAPI.
- SMTP-Zugangsdaten im Windows Credential Manager (`keyring`), nicht in Konfigdateien.
- Klartext-Abrechnungsdaten werden nach dem Versand nicht dauerhaft unverschlüsselt abgelegt.
- Zertifikate der Annahmestellen nur nach Kettenprüfung gegen die ITSG-Wurzel und Sperrliste.

## 5. Risiken

- **Keine offizielle Testsuite/Zulassung**: Annahmestellen prüfen beim Erstversand.
  Wir brauchen Testläufe mit `TSOL0`-Dateien und einer echten Annahmestelle.
- **Eigenes Zertifikat**: Ein ITSG-Zertifikat für das IK ist Voraussetzung (Kosten,
  schriftlicher Antrag). Für die Entwicklung reicht eine eigene Test-CA.
- **PQC-Umstellung** bis spätestens 30.11.2031, Annahmestellen ab 01.12.2028.

## 6. Entscheidungen (08.12.2026)

1. **Transport**: V1 nur E-Mail/SMTP.
2. **Zertifikat**: Es wird nach einem vorhandenen Testzertifikat gesucht. KryptoKrabby
   unterstützt beides: Import eines vorhandenen Schlüssels/Zertifikats und Erzeugung eines
   neuen Schlüssels mit PKCS#10-Antrag. Bis dahin Entwicklung mit eigener Test-PKI.
3. **Oberfläche**: Direkt mit Slint-GUI (kein CLI-first).
4. **Rückmeldungen**: IMAP-Abruf der Annahmebestätigungen gehört in V1.
5. **Abrechnungsdaten**: Die Nutzdatei kommt fertig aus der Praxissoftware.
