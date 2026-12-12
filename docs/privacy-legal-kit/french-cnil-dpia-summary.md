# Résumé d'Analyse d'Impact relative à la Protection des Données (AIPD / DPIA — CNIL)

**Système :** `nexus-watch` (Surveillance de conformité fiscale, retenue à la source, certificats A1 et risque d'établissement stable)  
**Cadre réglementaire :** RGPD Art. 35, Loi Informatique et Libertés, lignes directrices CNIL sur la géolocalisation et le télétravail.

## 1. Finalité et base légale
- **Finalité strictement limitée :** Respect des obligations légales de l'employeur en matière de paie transfrontalière, de sécurité sociale (Règlement (CE) n° 883/2004, Accord-cadre européen sur le télétravail transfrontalier à 25 % / < 50 %) et de fiscalité des sociétés (Convention modèle OCDE Art. 5, commentaires nov. 2025).
- **Base légale (Art. 6 RGPD) :** Art. 6(1)(c) (obligation légale) et Art. 6(1)(f) (intérêt légitime proportionné à prévenir un redressement fiscal/URSSAF), avec interdiction formelle de contrôle du temps de travail ou de la performance.

## 2. Minimisation des données par conception (Zero-IP-Persistence)
Contrairement aux outils classiques de géolocalisation ou aux agents installés sur les postes (MDM/GPS) :
- **Aucun agent poste de travail** n'est déployé.
- **Aucune adresse IP brute**, aucun *User-Agent*, aucun horodatage exact de connexion et aucune coordonnée ville/GPS n'est écrit en base de données (`D1`/`SQLite`) ou dans les journaux applicatifs.
- Le filtrage s'effectue intégralement en mémoire vive (RAM volatile) en 4 étapes, ne conservant que le triplet `(emp_hash, YYYY-MM-DD, ISO-Pays/État)`.
- Un verrou technique dur (`WHERE notice_acked_at IS NOT NULL`) garantit qu'aucun salarié non informé au préalable n'est traité.

## 3. Évaluation des risques résiduels et mesures d'atténuation
| Risque identifié | Gravité initiale | Mesure technique `nexus-watch` | Risque résiduel |
| --- | --- | --- | --- |
| Ré-identification par adresse IP | Élevée | Destruction immédiate de `raw_ip` en RAM + tripwire SQL bloquant toute chaîne IP | Négligeable |
| Faux positifs frontaliers / VPN domestique | Moyenne | Persistance 2 jours + suppression CGNAT + contestation salarié en 1 clic (`DISPUTED_VPN` / `PERSONAL_LEAVE`) | Faible |
| Détournement de finalité (contrôle horaire) | Élevée | Absence totale d'horodatage exact en base (granularité jour calendaire uniquement) | Négligeable |

## 4. Information des personnes et consultation CSE
Le déploiement s'accompagne d'une information individuelle préalable (conditionnant `notice_acked_at`) et d'une information-consultation du Comité Social et Économique (CSE) accompagnée du schéma SQL auditable.
