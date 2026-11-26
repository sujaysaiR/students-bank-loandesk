# LoanDesk: a deliberately vulnerable loan-approval API

LoanDesk is the test target for an authorised academic penetration test
(MACS903 Penetration Testing and Information Gathering, University of
Wollongong in Dubai, Assessment Task 3). It was built to be attacked by its own
authors in an isolated local lab, then fixed and tested again.

**It is deliberately insecure. Do not deploy it or expose it to a network.**

## Safety and rules of engagement

- The app binds to `127.0.0.1` only, so no other machine can reach it.
- All data is invented: test users and made-up amounts. There are no real
  personal details or credentials.
- "Releasing funds" only changes a status value in a local SQLite file
  (`loan_lab.db`). No money moves.
- The two keys in `app.py` are labelled lab-only placeholders, not real secrets.

## Run it

Python 3.9 or later.

```
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in a browser and sign in with one of the accounts
below. Deleting `loan_lab.db`, or pressing **Clear sandbox** in the dashboard,
resets the lab.

| Username | Password       | Role      |
| -------- | -------------- | --------- |
| alice    | alice-lab-pw   | applicant |
| bob      | bob-lab-pw     | applicant |
| sujay    | sujay-lab-pw   | applicant |
| shambu   | shambu-lab-pw  | applicant |
| manager  | manager-lab-pw | manager   |

New applicant accounts can be created from the sign-up form or with
`POST /register`.

## How the loan workflow works

A loan is meant to move through four steps in order:

```
APPLIED  ->  RISK_CHECKED  ->  APPROVED  ->  FUNDED
```

A manager can also deny an application, which sets it to `DENIED`.

## The three builds

The dropdown in the dashboard (or `POST /mode`) switches the server between
three builds, so the same attack can be run before and after the fix:

- `vulnerable`: all eight findings are present.
- `basic`: the server reads the loan's saved status before each step and
  refuses one that is out of order. It also checks the caller's role, checks
  who owns a loan, rate-limits logins, and returns generic errors with the
  standard security headers.
- `ticket`: everything in `basic`, plus an AES-256-GCM encrypted next-step
  ticket. After each step the server issues a ticket naming the only step
  allowed next, and the next request must present it.

## Findings

Each finding is present in the vulnerable build and refused in the fixed
builds. The numbering matches the report and the Postman collection.

| ID   | Finding                               | OWASP API 2023 | CWE     | CVSS 3.1 |
| ---- | ------------------------------------- | -------------- | ------- | -------- |
| F-01 | Workflow authorization bypass         | API6           | CWE-841 | 6.5      |
| F-02 | Broken function-level authorization   | API5           | CWE-285 | 6.5      |
| F-03 | Broken object-level authorization     | API1           | CWE-639 | 6.5      |
| F-04 | Excessive data exposure               | API3           | CWE-213 | 4.3      |
| F-05 | Mass assignment                       | API3           | CWE-915 | 9.1      |
| F-06 | Username enumeration                  | API2           | CWE-204 | 5.3      |
| F-07 | Missing login rate limiting           | API4           | CWE-307 | 5.3      |
| F-08 | Security misconfiguration             | API8           | CWE-16  | 5.3      |

## Files

| File | What it is |
| ---- | ---------- |
| `app.py` | The Flask API: the workflow, login and sign-up, the three builds and the fixes |
| `templates/index.html` | The dashboard: applicant and manager views, and the Attacks panel |
| `evidence_suite.py` | Runs all eight findings against the vulnerable and fixed builds and saves a before-and-after transcript to `evidence_all_findings.txt` |
| `smart_skip_ranker.py` | The original contribution: scores each possible out-of-order skip by how dangerous it is and tests the worst first |
| `demo_workflow_bypass.py` | Automated demonstration of F-01: applies for a loan, skips straight to release, and confirms it is funded |
| `view_db.py` | Prints the contents of `loan_lab.db` |
| `LoanDesk.postman_collection.json` | Postman collection with one folder per finding, for manual re-testing |
| `activity_log.md` | Log of the work, with dates and tools |

The scripts talk only to `127.0.0.1:5000`. Start `app.py` first, then run any
script with `python <script>.py`. To use the Postman collection, import the
JSON file in Postman and run the requests in folder 0 first.
