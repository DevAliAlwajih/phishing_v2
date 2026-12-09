# Benchmark report

- Mode: **heuristics**
- Date: 2026-12-08 10:31 UTC
- Corpus: 31 phishing, 28 legitimate (+13 edge files, not scored)

## Policy: flag suspicious + phishing

| Tier | n | Accuracy | Precision | Recall | **False-positive rate** | TP | FP | TN | FN | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| all | 59 | 76.3% | 87.0% | 64.5% | **10.7%** | 20 | 3 | 25 | 11 | 0 |
| easy | 28 | 100.0% | 100.0% | 100.0% | **0.0%** | 12 | 0 | 16 | 0 | 0 |
| medium | 8 | 100.0% | 100.0% | 100.0% | **0.0%** | 8 | 0 | 0 | 0 | 0 |
| hard | 23 | 39.1% | 0.0% | 0.0% | **25.0%** | 0 | 3 | 9 | 11 | 0 |

Missed phishing (11):

- `emails/phishing/021-lookalike-clean-auth.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/022-plain-credential-request.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/023-compromised-account.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/024-bank-detail-change.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/025-vpn-update.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/026-job-offer-scam.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/027-lottery-419.eml` (hard) → safe, score 0.25, source heuristics
- `emails/phishing/028-qr-code.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/029-short-link.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/030-arabic-clean.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/031-whatsapp-code.eml` (hard) → safe, score 0.00, source heuristics

False alarms (3):

- `emails/legitimate/017-esp-tracked-links.eml` (hard) → suspicious, score 0.45, source heuristics
- `emails/legitimate/024-mailing-list.eml` (hard) → suspicious, score 0.35, source heuristics
- `emails/legitimate/028-docs-share-real.eml` (hard) → suspicious, score 0.45, source heuristics

## Policy: flag phishing only

| Tier | n | Accuracy | Precision | Recall | **False-positive rate** | TP | FP | TN | FN | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| all | 59 | 76.3% | 100.0% | 54.8% | **0.0%** | 17 | 0 | 28 | 14 | 0 |
| easy | 28 | 100.0% | 100.0% | 100.0% | **0.0%** | 12 | 0 | 16 | 0 | 0 |
| medium | 8 | 62.5% | 100.0% | 62.5% | **0.0%** | 5 | 0 | 0 | 3 | 0 |
| hard | 23 | 52.2% | 0.0% | 0.0% | **0.0%** | 0 | 0 | 12 | 11 | 0 |

Missed phishing (14):

- `emails/phishing/013-ceo-fraud.eml` (medium) → suspicious, score 0.45, source heuristics
- `emails/phishing/014-giftcards.eml` (medium) → suspicious, score 0.45, source heuristics
- `emails/phishing/015-payroll-update.eml` (medium) → suspicious, score 0.55, source heuristics
- `emails/phishing/021-lookalike-clean-auth.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/022-plain-credential-request.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/023-compromised-account.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/024-bank-detail-change.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/025-vpn-update.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/026-job-offer-scam.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/027-lottery-419.eml` (hard) → safe, score 0.25, source heuristics
- `emails/phishing/028-qr-code.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/029-short-link.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/030-arabic-clean.eml` (hard) → safe, score 0.00, source heuristics
- `emails/phishing/031-whatsapp-code.eml` (hard) → safe, score 0.00, source heuristics

False alarms: none

## Run health

- Files that errored: 0
- Verdicts that fell back to heuristics because the AI was unavailable: 0
