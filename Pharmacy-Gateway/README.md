# Medical Prescription Management System

A blockchain-based platform for secure prescription lifecycle management built on the Stacks blockchain using Clarity smart contracts.

## Overview

This smart contract enables healthcare providers to issue digital prescriptions, pharmacies to verify and dispense medications, and system administrators to monitor prescription activity with built-in fraud detection and compliance tracking capabilities.

## Features

- Digital prescription issuance and management
- Healthcare provider credential verification
- Pharmacy authorization and tracking
- Patient enrollment and medical history
- Medication formulary with safety parameters
- Prescription dispensing audit trail
- Fraud detection and security alerts
- Access control and authorization management

## Core Entities

### Healthcare Providers (Physicians)
Registered physicians can issue prescriptions to enrolled patients. Each physician record contains:
- Full name
- Medical license number
- Medical specialty
- Active status
- Registration timestamp

### Pharmacies
Authorized pharmacies can verify and dispense prescriptions. Each pharmacy record contains:
- Business name
- Pharmacy license number
- Physical address
- Active status
- Registration timestamp

### Patients
Enrolled patients can receive prescriptions. Each patient record contains:
- Full name
- Date of birth
- Insurance provider ID
- Known allergies
- Active status
- Registration timestamp

### Prescriptions
Digital prescriptions with complete medication details:
- Prescribing physician
- Patient
- Medication name
- Dosage instructions
- Quantity prescribed
- Number of refills
- Issue and expiration dates
- Dispensing status
- Clinical notes

## Administrative Functions

### Register Healthcare Provider
```clarity
(register-healthcare-provider physician-principal full-name license-id specialty-area)
```
Registers a new physician with licensing information. Requires admin privileges.

### Register Pharmacy
```clarity
(register-dispensing-pharmacy pharmacy-principal business-name license-id street-address)
```
Registers a new pharmacy in the dispensing network. Requires admin privileges.

### Enroll Patient
```clarity
(enroll-new-patient patient-principal full-name birth-date insurance-id allergy-information)
```
Enrolls a new patient in the prescription system. Requires admin privileges.

### Add Medication to Formulary
```clarity
(add-medication-to-formulary brand-name generic-name drug-classification needs-authorization max-daily-dosage controlled-substance-flag)
```
Adds a medication to the approved formulary with safety parameters. Requires admin privileges.

### Revoke Privileges
```clarity
(revoke-physician-privileges physician-to-deactivate)
(revoke-pharmacy-authorization pharmacy-to-deactivate)
```
Deactivates physician or pharmacy accounts. Requires admin privileges.

## Physician Functions

### Issue Prescription
```clarity
(issue-new-prescription patient-principal medication-name dosage-amount quantity-to-dispense number-of-refills validity-period-blocks clinical-instructions)
```
Issues a new prescription to a registered patient. Requires active physician status.

Parameters:
- patient-principal: Patient's blockchain address
- medication-name: Name of prescribed medication
- dosage-amount: Dosage instructions
- quantity-to-dispense: Quantity to be dispensed
- number-of-refills: Number of allowed refills
- validity-period-blocks: Prescription validity in blocks
- clinical-instructions: Additional clinical notes

### Deactivate Prescription
```clarity
(deactivate-prescription prescription-id-to-suspend)
```
Cancels an active prescription. Can be called by prescribing physician or admin.

## Pharmacy Functions

### Dispense Medication
```clarity
(dispense-medication prescription-id-to-fill pharmacist-on-duty quantity-being-dispensed dispensing-comments)
```
Records medication dispensing and updates prescription refills. Requires active pharmacy status.

Validations:
- Prescription must be active and not expired
- Refills must be available
- Quantity must not exceed prescribed amount
- Pharmacy must be registered and active

### Submit Security Alert
```clarity
(submit-security-alert suspicious-prescription-id alert-classification incident-details)
```
Reports suspicious prescription activity for investigation. Available to pharmacies and admins.

## Read-Only Functions

### Verify Prescription Validity
```clarity
(verify-prescription-validity prescription-id-to-check)
```
Returns comprehensive validation data including:
- Valid status
- Expiration status
- Remaining refills
- Authorization status for physician, patient, and medication

### Fetch Records
```clarity
(fetch-prescription-details prescription-id-to-retrieve)
(fetch-physician-profile physician-address-to-query)
(fetch-pharmacy-profile pharmacy-address-to-query)
(fetch-patient-profile patient-address-to-query)
(fetch-dispensing-record prescription-id-to-query sequence-number-to-query)
(fetch-security-alert alert-id-to-query)
(fetch-medication-details medication-name-to-query)
(fetch-system-configuration)
```
Retrieve detailed information about various entities and records in the system.

## Error Codes

- ERR-UNAUTHORIZED-ACCESS (u1001): Caller lacks required permissions
- ERR-PRESCRIPTION-NOT-FOUND (u1002): Prescription ID does not exist
- ERR-PRESCRIPTION-EXPIRED (u1003): Prescription validity period has ended
- ERR-PRESCRIPTION-ALREADY-FILLED (u1004): No refills remaining
- ERR-INVALID-DOCTOR (u1005): Physician not found or inactive
- ERR-INVALID-PHARMACY (u1006): Pharmacy not found or inactive
- ERR-INSUFFICIENT-REFILLS (u1007): Refills exhausted
- ERR-INVALID-PATIENT (u1008): Patient not found or inactive
- ERR-PRESCRIPTION-ALREADY-EXISTS (u1009): Entity already registered
- ERR-INVALID-DOSAGE (u1010): Dosage validation failed
- ERR-INVALID-QUANTITY (u1011): Quantity validation failed
- ERR-DOCTOR-NOT-REGISTERED (u1012): Physician must be registered
- ERR-PHARMACY-NOT-REGISTERED (u1013): Pharmacy must be registered
- ERR-PATIENT-NOT-REGISTERED (u1014): Patient must be registered
- ERR-INVALID-MEDICATION (u1015): Medication not in formulary
- ERR-PRESCRIPTION-SUSPENDED (u1016): Prescription has been deactivated
- ERR-INVALID-INPUT (u1017): Input validation failed

## Security Features

### Access Control
- Contract owner has full administrative rights
- System administrator has delegated admin privileges
- Physicians can only issue prescriptions when active
- Pharmacies can only dispense when authorized
- Prescription modifications restricted to issuing physician or admin

### Validation
- Principal address validation prevents zero addresses
- String length validation ensures data integrity
- Positive number validation for quantities and IDs
- Entity registration verification before operations
- Medication formulary validation

### Audit Trail
- Complete dispensing history with timestamps
- Security alert system for fraud detection
- Immutable record of all prescription activities
- Block height tracking for temporal validation

## Data Privacy Considerations

While blockchain provides transparency, this contract stores sensitive medical information on-chain. In production environments, consider:
- Encrypting sensitive patient data
- Storing only hashes of medical information
- Implementing off-chain storage with on-chain verification
- Compliance with healthcare privacy regulations (HIPAA, GDPR)