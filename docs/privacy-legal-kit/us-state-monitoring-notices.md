# US State Electronic Monitoring & Privacy Notice Snippets (2026)

> **Implementation Requirement:** In `nexus-watch`, every US employee MUST acknowledge the applicable notice below so `employees.notice_acked_at` is populated with an ISO-8601 UTC timestamp. Until acknowledged, the Stage-1 Volatile-RAM Gate strictly drops all authentication telemetry for that employee.

## 1. Multi-State Electronic Monitoring Notice (NY §52-c, CT §31-48d, DE Title 19 §705, Maine July 2026)
> **Notice of Electronic Monitoring for Tax & Payroll Compliance:**  
> Please be advised that `[Company Legal Name]` processes corporate identity-provider sign-in metadata (Okta, Google Workspace, Microsoft Entra ID, and/or Cloudflare Access) through our automated compliance utility, `nexus-watch`, solely to determine state and country tax withholding, payroll reciprocity, and corporate nexus obligations.  
> **Privacy Safeguard:** Raw IP addresses, exact login timestamps, device user agents, and city/GPS coordinates are processed strictly in volatile memory and are **never stored** in our database or logs. Only your pseudonymized identifier, calendar date (`YYYY-MM-DD`), and coarse state or country code are retained. This system is not used for productivity tracking, keystroke monitoring, or timekeeping.  
> By signing or clicking "Acknowledge" below, you confirm receipt of this prior written notice in accordance with New York Civil Rights Law §52-c, Connecticut General Statutes §31-48d, Delaware Code Title 19 §705, and Maine Electronic Monitoring Notice law (effective July 2026).

## 2. California CPRA Notice at Collection (Cal. Civ. Code §1798.100)
> **Categories Collected:** Pseudonymized employee identifier (`HMAC-SHA256`), coarse state/country work jurisdiction derived ephemerally from corporate SSO sign-ins, and employee self-attestation responses (`CONFIRM`, `PERSONAL_LEAVE`, `DISPUTED_VPN`).  
> **Not Collected or Retained:** Precise geolocation (no city, ZIP, or GPS), raw IP addresses, or personal browsing activity.  
> **Business Purpose:** Mandatory federal, state, and international payroll tax withholding, Form W-2 state wage allocation, and corporate tax nexus compliance.  
> **Sale / Sharing:** Never sold or shared for cross-context behavioral advertising.  
> **Retention:** Retained solely for the statutory tax-audit lookback period (typically 4–7 tax years) and purged thereafter.

## 3. Acknowledgment Capture Metadata
Record the following in your HRIS / onboarding tool and sync only `notice_acked_at` to `nexus-watch`:
- Employee Email (hashed in RAM via `HMAC_SHA256(tenant_pepper, lowercase(email))`)
- Notice Version ID (e.g. `US-MON-2026-Q4`)
- UTC Timestamp (`notice_acked_at`, ISO-8601)
