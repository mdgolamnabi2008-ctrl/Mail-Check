## Mail Check

A command-line tool that reads emails saved as .eml files, lists the signs that each one is phishing, gives it a risk score and writes an audit report. It never opens a link or an attachment.

Built for: Workora Cyber Security, Task 4 (Email Risk Analyzer)

## What it does

Reads the sender, Reply-To, Return-Path and the servers the email passed through.

Reads SPF, DKIM and DMARC from your own mail server's header.

Spots look-alike domains and suspicious links.

Finds urgent wording and requests for passwords, codes or money.

Scores each email from 0 to 100.

Writes an HTML audit report.

Run it

Install Python 3.10 or newer.

Rate the practice inbox:
python mailcheck.py data/inbox

Analyse one email:
python mailcheck.py data/inbox/phish-parcel-fee.eml

Generate the report:
python mailcheck.py data/inbox --report report.html --notes notes.txt

Run automated checks:
python check.py

## How I checked it

All 16 automated checks passed.

Manually tested all 10 practice emails.

Checked the detailed analysis of phish-parcel-fee.eml.

Generated an HTML audit report.

Handling the samples

The practice emails are made up. Their domains end in .example or .test and their IP addresses are reserved for documentation. Mail Check only reads the files; it never opens a link or an attachment.

## What this project taught me

I learned how to analyse email headers, authentication results, sender domains and suspicious links using Python. Fixing errors and passing the tests improved my debugging skills. Next, I want to improve the tool and learn more about email security.

## Screenshots

### 1. Automated Tests Passed
![Automated Tests](screenshots/01-tests-passed.png)

### 2. Email Analysis
![Email Analysis](screenshots/02-email-analysis.png)

### 3. Inbox Summary
![Inbox Summary](screenshots/03-inbox-summary.png)
