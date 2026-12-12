# X.509 Certificate Information Viewer

A local Python desktop prototype for inspecting X.509 digital certificates. The application supports PEM and DER encoded certificates, displays selected certificate metadata, checks the certificate's date validity, calculates its SHA-256 fingerprint, and exports a JSON report.

## Requirements
- Python 3.10+
- `cryptography` Python package
- Tkinter (normally included with standard Windows Python installations)

## Installation
```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

python -m pip install -r requirements.txt
```

## Run
```bash
python main.py
```

## Features
- Load PEM and DER X.509 certificate files.
- Display subject, issuer, common names, serial number, version and validity dates.
- Display public-key algorithm and key size.
- Display signature algorithm and signature hash where available.
- Calculate and display the SHA-256 certificate fingerprint.
- Display selected extensions such as Subject Alternative Name, Basic Constraints and Key Usage.
- Classify date status as not yet valid, within date validity, or expired.
- Export the extracted information as JSON.
- Handle missing, empty, unreadable and unsupported certificate files with clear errors.

## Important security limitation
The application is an information viewer, not a full certificate path validator. A certificate shown as `WITHIN DATE VALIDITY` has passed only the date comparison. This application does **not** verify the certificate's cryptographic signature, build or validate an issuer chain, check Certificate Revocation Lists (CRLs) or OCSP, or establish trust in a Certificate Authority. Do not interpret the date status as proof that a certificate is trusted or safe.

## Project scope
This project implements the approved topic "Simple Certificate Information Viewer" (Project 24). It uses the `cryptography` library rather than implementing cryptographic primitives from scratch.

## Academic-use note
The team should review, test, understand, and document all code. Disclose substantial AI assistance in accordance with the course guideline and retain evidence of the team's own testing and contributions.
