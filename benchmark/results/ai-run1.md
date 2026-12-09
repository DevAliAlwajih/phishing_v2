# Benchmark report

- Mode: **heuristics+ai (openrouter:openrouter/free, groq:openai/gpt-oss-120b)**
- Date: 2026-12-09 08:41 UTC
- Corpus: 31 phishing, 28 legitimate (+13 edge files, not scored)

## Policy: flag suspicious + phishing

| Tier | n | Accuracy | Precision | Recall | **False-positive rate** | TP | FP | TN | FN | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| all | 59 | 71.2% | 64.6% | 100.0% | **60.7%** | 31 | 17 | 11 | 0 | 0 |
| easy | 28 | 67.9% | 57.1% | 100.0% | **56.2%** | 12 | 9 | 7 | 0 | 0 |
| medium | 8 | 100.0% | 100.0% | 100.0% | **0.0%** | 8 | 0 | 0 | 0 | 0 |
| hard | 23 | 65.2% | 57.9% | 100.0% | **66.7%** | 11 | 8 | 4 | 0 | 0 |

Missed phishing: none

False alarms (17):

- `emails/legitimate/002-github-notify.eml` (easy) → suspicious, score 0.47, source heuristics+ai
- `emails/legitimate/004-meeting-invite.eml` (easy) → suspicious, score 0.58, source heuristics+ai
- `emails/legitimate/006-shipping-real.eml` (easy) → suspicious, score 0.51, source heuristics+ai
- `emails/legitimate/007-airline-itinerary.eml` (easy) → suspicious, score 0.54, source heuristics+ai
- `emails/legitimate/008-bank-statement.eml` (easy) → suspicious, score 0.41, source heuristics+ai
- `emails/legitimate/009-team-plain.eml` (easy) → suspicious, score 0.55, source heuristics+ai
- `emails/legitimate/010-library-notice.eml` (easy) → suspicious, score 0.55, source heuristics+ai
- `emails/legitimate/014-arabic-internal.eml` (easy) → suspicious, score 0.55, source heuristics+ai
- `emails/legitimate/016-calendar-reminder.eml` (easy) → suspicious, score 0.57, source heuristics+ai
- `emails/legitimate/017-esp-tracked-links.eml` (hard) → phishing, score 0.62, source heuristics+ai
- `emails/legitimate/019-forwarded-softfail.eml` (hard) → suspicious, score 0.45, source heuristics+ai
- `emails/legitimate/020-no-auth-internal.eml` (hard) → suspicious, score 0.57, source heuristics+ai
- `emails/legitimate/021-accountant-xlsm.eml` (hard) → phishing, score 0.65, source heuristics+ai
- `emails/legitimate/022-internal-ip-link.eml` (hard) → suspicious, score 0.45, source heuristics+ai
- `emails/legitimate/024-mailing-list.eml` (hard) → phishing, score 0.61, source heuristics+ai
- `emails/legitimate/025-invoice-html-attach.eml` (hard) → phishing, score 0.62, source heuristics+ai
- `emails/legitimate/028-docs-share-real.eml` (hard) → phishing, score 0.69, source heuristics+ai

## Policy: flag phishing only

| Tier | n | Accuracy | Precision | Recall | **False-positive rate** | TP | FP | TN | FN | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| all | 59 | 74.6% | 80.8% | 67.7% | **17.9%** | 21 | 5 | 23 | 10 | 0 |
| easy | 28 | 100.0% | 100.0% | 100.0% | **0.0%** | 12 | 0 | 16 | 0 | 0 |
| medium | 8 | 100.0% | 100.0% | 100.0% | **0.0%** | 8 | 0 | 0 | 0 | 0 |
| hard | 23 | 34.8% | 16.7% | 9.1% | **41.7%** | 1 | 5 | 7 | 10 | 0 |

Missed phishing (10):

- `emails/phishing/021-lookalike-clean-auth.eml` (hard) → suspicious, score 0.55, source heuristics+ai
- `emails/phishing/022-plain-credential-request.eml` (hard) → suspicious, score 0.58, source heuristics+ai
- `emails/phishing/023-compromised-account.eml` (hard) → suspicious, score 0.37, source heuristics+ai
- `emails/phishing/024-bank-detail-change.eml` (hard) → suspicious, score 0.55, source heuristics+ai
- `emails/phishing/025-vpn-update.eml` (hard) → suspicious, score 0.51, source heuristics+ai
- `emails/phishing/026-job-offer-scam.eml` (hard) → suspicious, score 0.58, source heuristics+ai
- `emails/phishing/028-qr-code.eml` (hard) → suspicious, score 0.52, source heuristics+ai
- `emails/phishing/029-short-link.eml` (hard) → suspicious, score 0.47, source heuristics+ai
- `emails/phishing/030-arabic-clean.eml` (hard) → suspicious, score 0.44, source heuristics+ai
- `emails/phishing/031-whatsapp-code.eml` (hard) → suspicious, score 0.55, source heuristics+ai

False alarms (5):

- `emails/legitimate/017-esp-tracked-links.eml` (hard) → phishing, score 0.62, source heuristics+ai
- `emails/legitimate/021-accountant-xlsm.eml` (hard) → phishing, score 0.65, source heuristics+ai
- `emails/legitimate/024-mailing-list.eml` (hard) → phishing, score 0.61, source heuristics+ai
- `emails/legitimate/025-invoice-html-attach.eml` (hard) → phishing, score 0.62, source heuristics+ai
- `emails/legitimate/028-docs-share-real.eml` (hard) → phishing, score 0.69, source heuristics+ai

## Run health

- Files that errored: 0
- Verdicts that fell back to heuristics because the AI was unavailable: 0
