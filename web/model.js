const AL_MUTUAL_STATES = new Set([
  "US-AK",
  "US-FL",
  "US-NV",
  "US-NH",
  "US-SD",
  "US-TN",
  "US-TX",
  "US-WA",
  "US-WY",
  "US-IL",
  "US-IN",
  "US-LA",
  "US-MT",
  "US-ND",
  "US-UT",
  "US-WV",
]);

const EU_TELEWORK_23 = new Set([
  "AT",
  "BE",
  "CH",
  "CZ",
  "DE",
  "EE",
  "ES",
  "FI",
  "FR",
  "HR",
  "LI",
  "LT",
  "LU",
  "MT",
  "NL",
  "NO",
  "PL",
  "PT",
  "SE",
  "SI",
  "SK",
  "IT",
  "GR",
]);

const RECIPROCITY = {
  "US-PA": {
    homes: ["US-NJ", "US-MD", "US-OH", "US-VA", "US-WV", "US-IN"],
    form: "US-PA:REV-419",
  },
  "US-NJ": { homes: ["US-PA"], form: "US-NJ:NJ-165" },
  "US-IL": {
    homes: ["US-IA", "US-KY", "US-MI", "US-WI"],
    form: "US-IL:IL-W-5-NR",
  },
};

function evaluateSim() {
  const home = document.getElementById("sim-home").value;
  const employer = document.getElementById("sim-employer").value;
  const role = document.getElementById("sim-role").value;
  const dest = document.getElementById("sim-dest").value;
  const days = Number(document.getElementById("sim-days").value);
  const salary = Number(document.getElementById("sim-salary").value);

  document.getElementById("sim-days-val").textContent = String(days);
  document.getElementById("sim-salary-val").textContent =
    `$${salary.toLocaleString()}`;

  const findings = [];
  const homeCountry = home.split("-")[0];
  const destCountry = dest.split("-")[0];
  const employerCountry = employer.split("-")[0];

  if (dest === "US-CA" && home !== "US-CA") {
    const estWages = Math.round((salary / 240) * days);
    findings.push({
      sev: "high",
      title: "US_CA_DAY1_WITHHOLDING — DAY2_IMMEDIATE",
      meta: `${days}d in US-CA · Est. CA Wages: $${estWages.toLocaleString()} · $800 Corp Franchise Nexus`,
      body: "California enforces Day-1 / $1,500 quarterly wage withholding and $800 minimum corporate franchise tax nexus for remote employees.",
    });
  }

  if (employer === "US-NY" && home.startsWith("US-") && home !== "US-NY") {
    findings.push({
      sev: "high",
      title: "US_NY_14D_CLIFF [COTE OVERRIDE] — DAY2_IMMEDIATE",
      meta: `Employer Entity: US-NY · Remote Home: ${home}`,
      body: "Convenience of the Employer (20 NYCRR §132.18) overrides the 14-day threshold from Day 1 unless a bona fide employer-necessitated office exists.",
    });
  } else if (dest === "US-NY" && home !== "US-NY") {
    if (days >= 14) {
      findings.push({
        sev: "high",
        title: "US_NY_14D_CLIFF — CLIFF_BREACHED",
        meta: `${days} / 14 NY workdays`,
        body: "Exceeded New York 14-day nonresident payroll withholding threshold.",
      });
    } else {
      findings.push({
        sev: "warn",
        title: "US_NY_14D_CLIFF — PRE_CLIFF_14D",
        meta: `${days} / 14 NY workdays`,
        body: "Inside 14-day pre-cliff warning window. Notify payroll before day 14.",
      });
    }
  }

  if (dest === "US-AL" && home !== "US-AL") {
    const mutual = AL_MUTUAL_STATES.has(home);
    if (!mutual) {
      findings.push({
        sev: "high",
        title: "US_AL_30D_MUTUALITY_CLIFF [NON-MUTUAL] — DAY2_IMMEDIATE",
        meta: `Home state ${home} fails Alabama Act 2025-334 mutuality`,
        body: "Because the employee home state lacks a substantially similar 30-day exemption, Alabama Day-1 withholding applies.",
      });
    } else if (days >= 16) {
      findings.push({
        sev: days >= 30 ? "high" : "warn",
        title: `US_AL_30D_MUTUALITY_CLIFF — ${days >= 30 ? "CLIFF_BREACHED" : "PRE_CLIFF_14D"}`,
        meta: `${days} / 30 AL workdays (Mutual home state: ${home})`,
        body: "Act 2025-334 30-day safe harbor applies; monitor approaching 30-day ceiling.",
      });
    }
  }

  if (dest === "US-IL" && home !== "US-IL" && days >= 16) {
    findings.push({
      sev: days > 30 ? "high" : "warn",
      title: `US_IL_30D_CLIFF (Retroactive) — ${days > 30 ? "CLIFF_BREACHED" : "PRE_CLIFF_14D"}`,
      meta: `${days} / 30 IL working days`,
      body: "Exceeding 30 working days in Illinois triggers retroactive withholding back to Day 1.",
    });
  }

  if (RECIPROCITY[dest] && RECIPROCITY[dest].homes.includes(home)) {
    findings.push({
      sev: "ok",
      title: `Bilateral Reciprocity Exemption (${RECIPROCITY[dest].form})`,
      meta: `${home} <-> ${dest} wage reciprocity active`,
      body: `Collect signed ${RECIPROCITY[dest].form} so payroll continues home-state withholding without double state registration.`,
    });
  }

  if (destCountry !== homeCountry && EU_TELEWORK_23.has(destCountry)) {
    if (
      EU_TELEWORK_23.has(homeCountry) ||
      EU_TELEWORK_23.has(employerCountry)
    ) {
      findings.push({
        sev: "warn",
        title: "EU_A1_WORKATION_DAY1 — DAY2_IMMEDIATE",
        meta: `Reg (EC) 883/2004 · Sunset Note: Reg (EU) 2026/2359 eff. Nov 2, 2028`,
        body: `File an A1 Certificate of Coverage for cross-border work in ${destCountry}.`,
      });
      const pct = Math.round((days / 240) * 100);
      if (days >= 46) {
        findings.push({
          sev: days >= 120 ? "high" : "warn",
          title: "EU_TELEWORK_FRAMEWORK_50PCT",
          meta: `${days}/240 workdays (${pct}%) · 23 Signatory States (incl. Estonia Feb 2026)`,
          body:
            days >= 120
              ? "Reached >=50% annual workdays: mandatory social security shift to host state."
              : "Approaching/above 25% A1 trigger: file Art. 16(1) Telework Framework election to preserve employer-state coverage up to <50%.",
        });
      }
    }
  }

  if (destCountry !== employerCountry) {
    if (days >= 120) {
      findings.push({
        sev: "high",
        title: "OECD_ART5_HOME_OFFICE_PE [>=50% THRESHOLD]",
        meta: `${days}/240 workdays (${Math.round((days / 240) * 100)}%) · Nov 2025 OECD Commentary`,
        body: "Evaluate Fixed Place Permanent Establishment (50% working-time + commercial reason test).",
      });
    } else if (
      (role === "COMMERCIAL_SALES" || role === "EXEC_AGENT") &&
      days >= 15
    ) {
      findings.push({
        sev: "high",
        title: `OECD_ART5_HOME_OFFICE_PE [${role} EARLY REVIEW]`,
        meta: `${days} foreign workdays in ${destCountry}`,
        body: "Commercial/executive role triggers early Dependent Agent PE review at 15+ foreign workdays.",
      });
    }

    const estCalendarDays = Math.round(days * 1.42);
    if (estCalendarDays >= 169) {
      findings.push({
        sev: estCalendarDays >= 183 ? "high" : "warn",
        title: `TREATY_183D_PRESENCE — ${estCalendarDays >= 183 ? "CLIFF_BREACHED" : "PRE_CLIFF_14D"}`,
        meta: `~${estCalendarDays} rolling 365d calendar days (incl. interpolated weekends/holidays)`,
        body: "Physical presence counting weekends/holidays approaches or breaks the 183-day tax treaty exemption.",
      });
    }
  }

  const container = document.getElementById("sim-results");
  const badge = document.getElementById("sim-badge");
  container.innerHTML = "";

  if (findings.length === 0) {
    badge.textContent = "No match";
    badge.className = "status-pill status-ok";
    container.innerHTML = `<div class="finding-item sev-ok"><div class="finding-title">No model match</div><p class="finding-body">No withholding, A1, or PE thresholds triggered for this combination.</p></div>`;
    return;
  }

  const hasHigh = findings.some((f) => f.sev === "high");
  badge.textContent = `${findings.length} Rule${findings.length > 1 ? "s" : ""} Triggered`;
  badge.className = `status-pill ${hasHigh ? "status-danger" : "status-warn"}`;

  for (const f of findings) {
    const el = document.createElement("div");
    el.className = `finding-item sev-${f.sev}`;
    el.innerHTML = `<div class="finding-title">${f.title}</div><div class="finding-meta">${f.meta}</div><p class="finding-body">${f.body}</p>`;
    container.appendChild(el);
  }
}
const CPA_ROWS = [
  {
    emp_hash: "8f4a21c9d0…",
    home: "US-NJ",
    entity: "US-DE",
    role: "STANDARD",
    jur: "US-CA",
    confirmed: 3,
    interp: 0,
    total: 3,
    alert: "US_CA_DAY1_WITHHOLDING:DAY2_IMMEDIATE",
  },
  {
    emp_hash: "3b9e77a1c4…",
    home: "US-NJ",
    entity: "US-NY",
    role: "STANDARD",
    jur: "US-NY",
    confirmed: 2,
    interp: 0,
    total: 2,
    alert: "US_NY_14D_CLIFF:DAY2_IMMEDIATE (COTE)",
  },
  {
    emp_hash: "c71d04f8a2…",
    home: "US-CA",
    entity: "US-DE",
    role: "STANDARD",
    jur: "US-AL",
    confirmed: 2,
    interp: 0,
    total: 2,
    alert: "US_AL_30D_MUTUALITY_CLIFF:DAY2_IMMEDIATE",
  },
  {
    emp_hash: "a90e55b2e1…",
    home: "US-NJ",
    entity: "US-DE",
    role: "STANDARD",
    jur: "US-PA",
    confirmed: 2,
    interp: 0,
    total: 2,
    alert: "US_RECIPROCITY_FORM_REQUIRED (REV-419)",
  },
  {
    emp_hash: "5d22f9a7b8…",
    home: "US-NJ",
    entity: "US-DE",
    role: "COMMERCIAL_SALES",
    jur: "ES",
    confirmed: 16,
    interp: 6,
    total: 22,
    alert: "OECD_ART5_HOME_OFFICE_PE:PE_EARLY_REVIEW",
  },
  {
    emp_hash: "e14c88d0f3…",
    home: "DE",
    entity: "DE",
    role: "STANDARD",
    jur: "EE",
    confirmed: 2,
    interp: 0,
    total: 2,
    alert: "EU_A1_WORKATION_DAY1:DAY2_IMMEDIATE",
  },
];

const templates = {
  "french-cnil-dpia-summary":
    "# Résumé d'Analyse d'Impact relative à la Protection des Données (AIPD / DPIA — CNIL)\n\n**Système :** `nexus-watch` (Surveillance de conformité fiscale, retenue à la source, certificats A1 et risque d'établissement stable)  \n**Cadre réglementaire :** RGPD Art. 35, Loi Informatique et Libertés, lignes directrices CNIL sur la géolocalisation et le télétravail.\n\n## 1. Finalité et base légale\n- **Finalité strictement limitée :** Respect des obligations légales de l'employeur en matière de paie transfrontalière, de sécurité sociale (Règlement (CE) n° 883/2004, Accord-cadre européen sur le télétravail transfrontalier à 25 % / < 50 %) et de fiscalité des sociétés (Convention modèle OCDE Art. 5, commentaires nov. 2025).\n- **Base légale (Art. 6 RGPD) :** Art. 6(1)(c) (obligation légale) et Art. 6(1)(f) (intérêt légitime proportionné à prévenir un redressement fiscal/URSSAF), avec interdiction formelle de contrôle du temps de travail ou de la performance.\n\n## 2. Minimisation des données par conception (Zero-IP-Persistence)\nContrairement aux outils classiques de géolocalisation ou aux agents installés sur les postes (MDM/GPS) :\n- **Aucun agent poste de travail** n'est déployé.\n- **Aucune adresse IP brute**, aucun *User-Agent*, aucun horodatage exact de connexion et aucune coordonnée ville/GPS n'est écrit en base de données (`D1`/`SQLite`) ou dans les journaux applicatifs.\n- Le filtrage s'effectue intégralement en mémoire vive (RAM volatile) en 4 étapes, ne conservant que le triplet `(emp_hash, YYYY-MM-DD, ISO-Pays/État)`.\n- Un verrou technique dur (`WHERE notice_acked_at IS NOT NULL`) garantit qu'aucun salarié non informé au préalable n'est traité.\n\n## 3. Évaluation des risques résiduels et mesures d'atténuation\n| Risque identifié | Gravité initiale | Mesure technique `nexus-watch` | Risque résiduel |\n| --- | --- | --- | --- |\n| Ré-identification par adresse IP | Élevée | Destruction immédiate de `raw_ip` en RAM + tripwire SQL bloquant toute chaîne IP | Négligeable |\n| Faux positifs frontaliers / VPN domestique | Moyenne | Persistance 2 jours + suppression CGNAT + contestation salarié en 1 clic (`DISPUTED_VPN` / `PERSONAL_LEAVE`) | Faible |\n| Détournement de finalité (contrôle horaire) | Élevée | Absence totale d'horodatage exact en base (granularité jour calendaire uniquement) | Négligeable |\n\n## 4. Information des personnes et consultation CSE\nLe déploiement s'accompagne d'une information individuelle préalable (conditionnant `notice_acked_at`) et d'une information-consultation du Comité Social et Économique (CSE) accompagnée du schéma SQL auditable.\n",
  "german-betriebsvereinbarung":
    "# Muster-Betriebsvereinbarung: Einsatz von `nexus-watch` zur steuer- und sozialversicherungsrechtlichen Compliance (BetrVG § 87 Abs. 1 Nr. 6)\n\n> **Hinweis:** Dieses Dokument ist ein technisch abgestimmter Entwurf für die Abstimmung zwischen Geschäftsleitung, Datenschutzbeauftragtem und Betriebsrat. Es ersetzt keine individuelle Rechtsberatung.\n\n## § 1 Gegenstand und Zweckbestimmung\n1. Gegenstand dieser Betriebsvereinbarung ist die Einführung und der Betrieb der Anwendung **`nexus-watch`** zur Erfüllung gesetzlicher Arbeitgeberpflichten im Bereich Lohnsteuerabzug, Sozialversicherung (A1-Bescheinigung gemäß VO (EG) Nr. 883/2004 sowie EU-Telearbeits-Rahmenvereinbarung) und Vermeidung ungewollter Betriebsstätten (OECD-Musterabkommen Art. 5).\n2. **Ausschluss der Leistungs- und Verhaltenskontrolle:** Eine Auswertung von Daten aus `nexus-watch` zur Überwachung der Arbeitszeit, Produktivität, Anwesenheitszeiten oder zu arbeitsrechtlichen Disziplinarmaßnahmen ist ausdrücklich untersagt.\n\n## § 2 Architekturprinzip „Zero-IP-Persistence“ (Datenminimierung)\n1. Roh-IP-Adressen, User-Agent-Strings, exakte Login-Zeitstempel sowie Stadt- oder Geokoordinaten werden ausschließlich flüchtig im Arbeitsspeicher (Volatile RAM) während des Batch-Laufs verarbeitet und **unmittelbar nach der Grobzuordnung verworfen**.\n2. In der Datenbank (`employees`, `daily_presence`, `alerts_audit`) werden ausschließlich folgende pseudonymisierte Daten gespeichert:\n   - `emp_hash`: Einweg-HMAC-SHA256-Pseudonym der dienstlichen E-Mail-Adresse (mit mandantenspezifischem Pepper).\n   - `utc_date`: Kalendertag (`YYYY-MM-DD`) ohne Uhrzeit.\n   - `country_iso` / `region_iso`: ISO-Ländercode bzw. US-Bundesstaat (keine Stadt, keine Postleitzahl, keine GPS-Daten).\n   - `status`: Compliance-Status (z. B. `WORKDAY_CONFIRMED`, `INTERPOLATED_PRESENCE`, `DISPUTED_VPN`).\n3. Kommerzielle VPN-, Tor- und Proxy-Verbindungen werden verworfen; es erfolgt keine Auswertung privater Endgeräte oder privater Netzwerkverkehrsdaten (Tailscale Flow Logs sind technisch ausgeschlossen).\n\n## § 3 Informationspflicht und technisches Freigabe-Gate (`notice_acked_at`)\nDie Verarbeitung erfolgt technisch erst dann, wenn die betroffene Person den Datenschutzhinweis nachweislich zur Kenntnis genommen hat (`WHERE notice_acked_at IS NOT NULL`). Datensätze ohne dokumentierte Kenntnisnahme werden im RAM verworfen.\n\n## § 4 Selbstauskunft der Beschäftigten (1-Klick-Attestierung)\nVor steuerlichen oder sozialversicherungsrechtlichen Korrekturen erhalten Beschäftigte bei Überschreitung eines Schwellenwerts eine signierte 1-Klick-Rückfrage mit den Optionen:\n- `CONFIRM` (Bestätigung des Arbeitsorts),\n- `PERSONAL_LEAVE` (Urlaub / Freizeit — keine Anrechnung als Arbeitstag),\n- `DISPUTED_VPN` (Fehlerkennung durch Heim-Router/Travel-VPN — sofortige Löschung aus der Zählung).\n\n## § 5 Löschfristen, Zugriff und Kontrollrechte des Betriebsrats\n1. Die pseudonymisierten Tageszähler werden ausschließlich für den steuerlichen Aufbewahrungszeitraum vorgehalten und danach automatisiert gelöscht.\n2. Dem Betriebsrat wird auf Anfrage jederzeit Einsicht in das Datenbankschema (`migrations/0001_initial_schema.sql`) sowie die automatisierten Zero-IP-Integritätstests (`tests/nexus_watch.test.ts`) gewährt.\n",
  "us-state-monitoring-notices":
    '# US State Electronic Monitoring & Privacy Notice Snippets (2026)\n\n> **Implementation Requirement:** In `nexus-watch`, every US employee MUST acknowledge the applicable notice below so `employees.notice_acked_at` is populated with an ISO-8601 UTC timestamp. Until acknowledged, the Stage-1 Volatile-RAM Gate strictly drops all authentication telemetry for that employee.\n\n## 1. Multi-State Electronic Monitoring Notice (NY §52-c, CT §31-48d, DE Title 19 §705, Maine July 2026)\n> **Notice of Electronic Monitoring for Tax & Payroll Compliance:**  \n> Please be advised that `[Company Legal Name]` processes corporate identity-provider sign-in metadata (Okta, Google Workspace, Microsoft Entra ID, and/or Cloudflare Access) through our automated compliance utility, `nexus-watch`, solely to determine state and country tax withholding, payroll reciprocity, and corporate nexus obligations.  \n> **Privacy Safeguard:** Raw IP addresses, exact login timestamps, device user agents, and city/GPS coordinates are processed strictly in volatile memory and are **never stored** in our database or logs. Only your pseudonymized identifier, calendar date (`YYYY-MM-DD`), and coarse state or country code are retained. This system is not used for productivity tracking, keystroke monitoring, or timekeeping.  \n> By signing or clicking "Acknowledge" below, you confirm receipt of this prior written notice in accordance with New York Civil Rights Law §52-c, Connecticut General Statutes §31-48d, Delaware Code Title 19 §705, and Maine Electronic Monitoring Notice law (effective July 2026).\n\n## 2. California CPRA Notice at Collection (Cal. Civ. Code §1798.100)\n> **Categories Collected:** Pseudonymized employee identifier (`HMAC-SHA256`), coarse state/country work jurisdiction derived ephemerally from corporate SSO sign-ins, and employee self-attestation responses (`CONFIRM`, `PERSONAL_LEAVE`, `DISPUTED_VPN`).  \n> **Not Collected or Retained:** Precise geolocation (no city, ZIP, or GPS), raw IP addresses, or personal browsing activity.  \n> **Business Purpose:** Mandatory federal, state, and international payroll tax withholding, Form W-2 state wage allocation, and corporate tax nexus compliance.  \n> **Sale / Sharing:** Never sold or shared for cross-context behavioral advertising.  \n> **Retention:** Retained solely for the statutory tax-audit lookback period (typically 4–7 tax years) and purged thereafter.\n\n## 3. Acknowledgment Capture Metadata\nRecord the following in your HRIS / onboarding tool and sync only `notice_acked_at` to `nexus-watch`:\n- Employee Email (hashed in RAM via `HMAC_SHA256(tenant_pepper, lowercase(email))`)\n- Notice Version ID (e.g. `US-MON-2026-Q4`)\n- UTC Timestamp (`notice_acked_at`, ISO-8601)\n',
};
