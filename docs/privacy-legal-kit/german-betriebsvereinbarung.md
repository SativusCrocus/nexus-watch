# Muster-Betriebsvereinbarung: Einsatz von `nexus-watch` zur steuer- und sozialversicherungsrechtlichen Compliance (BetrVG § 87 Abs. 1 Nr. 6)

> **Hinweis:** Dieses Dokument ist ein technisch abgestimmter Entwurf für die Abstimmung zwischen Geschäftsleitung, Datenschutzbeauftragtem und Betriebsrat. Es ersetzt keine individuelle Rechtsberatung.

## § 1 Gegenstand und Zweckbestimmung
1. Gegenstand dieser Betriebsvereinbarung ist die Einführung und der Betrieb der Anwendung **`nexus-watch`** zur Erfüllung gesetzlicher Arbeitgeberpflichten im Bereich Lohnsteuerabzug, Sozialversicherung (A1-Bescheinigung gemäß VO (EG) Nr. 883/2004 sowie EU-Telearbeits-Rahmenvereinbarung) und Vermeidung ungewollter Betriebsstätten (OECD-Musterabkommen Art. 5).
2. **Ausschluss der Leistungs- und Verhaltenskontrolle:** Eine Auswertung von Daten aus `nexus-watch` zur Überwachung der Arbeitszeit, Produktivität, Anwesenheitszeiten oder zu arbeitsrechtlichen Disziplinarmaßnahmen ist ausdrücklich untersagt.

## § 2 Architekturprinzip „Zero-IP-Persistence“ (Datenminimierung)
1. Roh-IP-Adressen, User-Agent-Strings, exakte Login-Zeitstempel sowie Stadt- oder Geokoordinaten werden ausschließlich flüchtig im Arbeitsspeicher (Volatile RAM) während des Batch-Laufs verarbeitet und **unmittelbar nach der Grobzuordnung verworfen**.
2. In der Datenbank (`employees`, `daily_presence`, `alerts_audit`) werden ausschließlich folgende pseudonymisierte Daten gespeichert:
   - `emp_hash`: Einweg-HMAC-SHA256-Pseudonym der dienstlichen E-Mail-Adresse (mit mandantenspezifischem Pepper).
   - `utc_date`: Kalendertag (`YYYY-MM-DD`) ohne Uhrzeit.
   - `country_iso` / `region_iso`: ISO-Ländercode bzw. US-Bundesstaat (keine Stadt, keine Postleitzahl, keine GPS-Daten).
   - `status`: Compliance-Status (z. B. `WORKDAY_CONFIRMED`, `INTERPOLATED_PRESENCE`, `DISPUTED_VPN`).
3. Kommerzielle VPN-, Tor- und Proxy-Verbindungen werden verworfen; es erfolgt keine Auswertung privater Endgeräte oder privater Netzwerkverkehrsdaten (Tailscale Flow Logs sind technisch ausgeschlossen).

## § 3 Informationspflicht und technisches Freigabe-Gate (`notice_acked_at`)
Die Verarbeitung erfolgt technisch erst dann, wenn die betroffene Person den Datenschutzhinweis nachweislich zur Kenntnis genommen hat (`WHERE notice_acked_at IS NOT NULL`). Datensätze ohne dokumentierte Kenntnisnahme werden im RAM verworfen.

## § 4 Selbstauskunft der Beschäftigten (1-Klick-Attestierung)
Vor steuerlichen oder sozialversicherungsrechtlichen Korrekturen erhalten Beschäftigte bei Überschreitung eines Schwellenwerts eine signierte 1-Klick-Rückfrage mit den Optionen:
- `CONFIRM` (Bestätigung des Arbeitsorts),
- `PERSONAL_LEAVE` (Urlaub / Freizeit — keine Anrechnung als Arbeitstag),
- `DISPUTED_VPN` (Fehlerkennung durch Heim-Router/Travel-VPN — sofortige Löschung aus der Zählung).

## § 5 Löschfristen, Zugriff und Kontrollrechte des Betriebsrats
1. Die pseudonymisierten Tageszähler werden ausschließlich für den steuerlichen Aufbewahrungszeitraum vorgehalten und danach automatisiert gelöscht.
2. Dem Betriebsrat wird auf Anfrage jederzeit Einsicht in das Datenbankschema (`migrations/0001_initial_schema.sql`) sowie die automatisierten Zero-IP-Integritätstests (`tests/nexus_watch.test.ts`) gewährt.
