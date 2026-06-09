# Contact List API Security Test Suite

This repository contains an automated security verification test suite built using **Cypress**. It performs back-end security testing against the Contact List API to ensure user accounts are strictly protected, authentication credentials are securely checked, and customer personal data remains private.

Unlike standard UI tests, this suite interacts directly with the application's API network endpoints. This ensures that the application's data protection rules are bulletproof even if a malicious actor bypasses the web interface entirely.

---

## 🔒 What These Security Tests Do

The test suite is divided into three major security boundaries:

### 1. Authentication & Brute-Force Defense
* **What it simulates:** An attacker trying to guess passwords or access accounts using partial data.
* **The check:** It creates a temporary test account and runs a complete matrix of invalid login combinations (blank fields, incorrect passwords, incorrect capitalization, and wrong emails).
* **Expected Result:** The system must strictly reject all 11 bad credential combinations with a `401 Unauthorized` status.

### 2. Access Key & Token Enforcement
* **What it simulates:** A bad actor trying to sneak past the login gate to read or manipulate database records.
* **The check:** It attempts to perform actions (creating, viewing, updating, and deleting contact information) under three conditions: missing security keys entirely, using realistic but forged keys, and using complete gibberish keys.
* **Expected Result:** The system must intercept and block every unauthorized action with a `401 Unauthorized` error.

### 3. Data Privacy & Cross-User Isolation (BOLA / IDOR)
* **What it simulates:** A legitimate user (User B) attempting to spy on, modify, or delete the private data belonging to another user (User A) by guessing or targeting their unique record ID. This is known as *Broken Object Level Authorization (BOLA)*.
* **The check:** It generates two completely isolated user accounts simultaneously. User 2 then systematically tries to read, update, and delete User 1's private contacts.
* **Expected Result:** The system must safeguard the data boundary, thwarting User 2's interference by hiding the record and returning a `404 Not Found` error.

---

## 📂 Project Structure

```text
C:\Contact_List_Security_Tests\
 ├── 📁 cypress/
 │    └── 📁 e2e/
 │         └── 📄 security_tests.cy.js   # The security test suite with Gherkin scenarios
 ├── 📄 cypress.config.js               # Cypress configuration file (bypasses UI support files)
 ├── 📄 package.json                    # Project dependencies tracker