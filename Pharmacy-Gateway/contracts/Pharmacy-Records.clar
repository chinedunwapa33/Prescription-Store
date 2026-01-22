;; Medical Prescription Management System Smart Contract
;; A blockchain-based platform for secure prescription lifecycle management
;; Enables healthcare providers to issue digital prescriptions, pharmacies to verify
;; and dispense medications, and system administrators to monitor prescription activity
;; with built-in fraud detection and compliance tracking capabilities

;; Access control and validation error codes
(define-constant ERR-UNAUTHORIZED-ACCESS (err u1001))
(define-constant ERR-PRESCRIPTION-NOT-FOUND (err u1002))
(define-constant ERR-PRESCRIPTION-EXPIRED (err u1003))
(define-constant ERR-PRESCRIPTION-ALREADY-FILLED (err u1004))
(define-constant ERR-INVALID-DOCTOR (err u1005))
(define-constant ERR-INVALID-PHARMACY (err u1006))
(define-constant ERR-INSUFFICIENT-REFILLS (err u1007))
(define-constant ERR-INVALID-PATIENT (err u1008))
(define-constant ERR-PRESCRIPTION-ALREADY-EXISTS (err u1009))
(define-constant ERR-INVALID-DOSAGE (err u1010))
(define-constant ERR-INVALID-QUANTITY (err u1011))
(define-constant ERR-DOCTOR-NOT-REGISTERED (err u1012))
(define-constant ERR-PHARMACY-NOT-REGISTERED (err u1013))
(define-constant ERR-PATIENT-NOT-REGISTERED (err u1014))
(define-constant ERR-INVALID-MEDICATION (err u1015))
(define-constant ERR-PRESCRIPTION-SUSPENDED (err u1016))
(define-constant ERR-INVALID-INPUT (err u1017))

;; System administrator addresses for contract governance
(define-data-var contract-owner principal tx-sender)
(define-data-var system-administrator principal tx-sender)

;; Auto-incrementing identifiers for tracking entities
(define-data-var prescription-counter uint u1)
(define-data-var security-alert-counter uint u1)
(define-data-var dispensing-record-counter uint u1)

;; Core prescription data structure containing all medication order details
(define-map prescription-records
  { prescription-identifier: uint }
  {
    prescribing-physician: principal,
    patient-address: principal,
    medication-name: (string-ascii 100),
    dosage-instructions: (string-ascii 50),
    quantity-prescribed: uint,
    remaining-refills: uint,
    issue-block-height: uint,
    expiration-block-height: uint,
    has-been-dispensed: bool,
    dispensing-pharmacy: (optional principal),
    dispensed-block-height: (optional uint),
    is-active-status: bool,
    prescription-notes: (string-ascii 200)
  }
)

;; Registry of authorized healthcare providers with credentials
(define-map licensed-physicians
  { physician-address: principal }
  {
    physician-full-name: (string-ascii 100),
    medical-license-number: (string-ascii 50),
    medical-specialty: (string-ascii 100),
    is-currently-active: bool,
    registration-block-height: uint
  }
)

;; Registry of authorized pharmacies with location data
(define-map registered-pharmacies
  { pharmacy-address: principal }
  {
    pharmacy-business-name: (string-ascii 100),
    pharmacy-license-number: (string-ascii 50),
    physical-address: (string-ascii 200),
    is-currently-active: bool,
    registration-block-height: uint
  }
)

;; Patient registry with medical history and insurance information
(define-map enrolled-patients
  { patient-address: principal }
  {
    patient-full-name: (string-ascii 100),
    date-of-birth: uint,
    insurance-provider-id: (string-ascii 50),
    known-allergies: (string-ascii 200),
    is-currently-active: bool,
    registration-block-height: uint
  }
)

;; Formulary database of approved medications with safety parameters
(define-map approved-medication-list
  { drug-name: (string-ascii 100) }
  {
    generic-drug-name: (string-ascii 100),
    therapeutic-class: (string-ascii 50),
    requires-prior-authorization: bool,
    maximum-daily-dose: uint,
    is-controlled-substance: bool
  }
)

;; Audit trail of all prescription dispensing events
(define-map dispensing-history-log
  { prescription-identifier: uint, dispensing-sequence-number: uint }
  {
    dispensing-pharmacy-address: principal,
    dispensing-timestamp: uint,
    quantity-dispensed: uint,
    dispensing-pharmacist: principal,
    dispensing-notes: (string-ascii 200)
  }
)

;; Security alerts for suspicious activity and fraud detection
(define-map fraud-detection-alerts
  { alert-identifier: uint }
  {
    related-prescription-id: uint,
    alert-category: (string-ascii 50),
    alert-description: (string-ascii 200),
    reporting-party: principal,
    alert-timestamp: uint,
    is-resolved-status: bool
  }
)

;; Validates that a 100-character string contains data
(define-private (validate-string-length-100 (input-text (string-ascii 100)))
  (> (len input-text) u0)
)

;; Validates that a 50-character string contains data
(define-private (validate-string-length-50 (input-text (string-ascii 50)))
  (> (len input-text) u0)
)

;; Validates that a 200-character string contains data
(define-private (validate-string-length-200 (input-text (string-ascii 200)))
  (> (len input-text) u0)
)

;; Ensures principal address is valid and not the zero address
(define-private (validate-principal-address (address-to-check principal))
  (not (is-eq address-to-check 'SP000000000000000000002Q6VF78))
)

;; Confirms a numeric value is greater than zero
(define-private (validate-positive-number (number-to-check uint))
  (> number-to-check u0)
)

;; Verifies transaction sender is the contract owner
(define-private (verify-contract-owner)
  (is-eq tx-sender (var-get contract-owner))
)

;; Verifies transaction sender has administrative privileges
(define-private (verify-admin-privileges)
  (or (verify-contract-owner) (is-eq tx-sender (var-get system-administrator)))
)

;; Checks if physician is registered and currently active
(define-private (verify-physician-active (physician-to-check principal))
  (match (map-get? licensed-physicians { physician-address: physician-to-check })
    physician-record (get is-currently-active physician-record)
    false
  )
)

;; Checks if pharmacy is registered and currently active
(define-private (verify-pharmacy-active (pharmacy-to-check principal))
  (match (map-get? registered-pharmacies { pharmacy-address: pharmacy-to-check })
    pharmacy-record (get is-currently-active pharmacy-record)
    false
  )
)

;; Checks if patient is registered and currently active
(define-private (verify-patient-active (patient-to-check principal))
  (match (map-get? enrolled-patients { patient-address: patient-to-check })
    patient-record (get is-currently-active patient-record)
    false
  )
)

;; Verifies medication exists in the approved formulary
(define-private (verify-medication-approved (medication-to-check (string-ascii 100)))
  (is-some (map-get? approved-medication-list { drug-name: medication-to-check }))
)

;; Comprehensive validation that prescription is active, unexpired, and has refills
(define-private (validate-prescription-status (prescription-id-to-check uint))
  (match (map-get? prescription-records { prescription-identifier: prescription-id-to-check })
    prescription-data
      (and
        (get is-active-status prescription-data)
        (< block-height (get expiration-block-height prescription-data))
        (> (get remaining-refills prescription-data) u0)
      )
    false
  )
)

;; Determines if prescription has exceeded its validity period
(define-private (check-prescription-expired (prescription-id-to-check uint))
  (match (map-get? prescription-records { prescription-identifier: prescription-id-to-check })
    prescription-data (>= block-height (get expiration-block-height prescription-data))
    true
  )
)

;; Registers a new physician in the system with licensing information
(define-public (register-healthcare-provider 
  (physician-principal principal)
  (full-name (string-ascii 100))
  (license-id (string-ascii 50))
  (specialty-area (string-ascii 100))
)
  (begin
    (asserts! (verify-admin-privileges) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (validate-principal-address physician-principal) ERR-INVALID-INPUT)
    (asserts! (validate-string-length-100 full-name) ERR-INVALID-INPUT)
    (asserts! (validate-string-length-50 license-id) ERR-INVALID-INPUT)
    (asserts! (validate-string-length-100 specialty-area) ERR-INVALID-INPUT)
    (asserts! (is-none (map-get? licensed-physicians { physician-address: physician-principal })) ERR-PRESCRIPTION-ALREADY-EXISTS)
    (ok (map-set licensed-physicians
      { physician-address: physician-principal }
      {
        physician-full-name: full-name,
        medical-license-number: license-id,
        medical-specialty: specialty-area,
        is-currently-active: true,
        registration-block-height: block-height
      }
    ))
  )
)

;; Revokes a physician's prescribing privileges
(define-public (revoke-physician-privileges (physician-to-deactivate principal))
  (begin
    (asserts! (verify-admin-privileges) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (validate-principal-address physician-to-deactivate) ERR-INVALID-INPUT)
    (match (map-get? licensed-physicians { physician-address: physician-to-deactivate })
      physician-record
        (ok (map-set licensed-physicians
          { physician-address: physician-to-deactivate }
          (merge physician-record { is-currently-active: false })
        ))
      ERR-INVALID-DOCTOR
    )
  )
)

;; Registers a new pharmacy in the dispensing network
(define-public (register-dispensing-pharmacy
  (pharmacy-principal principal)
  (business-name (string-ascii 100))
  (license-id (string-ascii 50))
  (street-address (string-ascii 200))
)
  (begin
    (asserts! (verify-admin-privileges) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (validate-principal-address pharmacy-principal) ERR-INVALID-INPUT)
    (asserts! (validate-string-length-100 business-name) ERR-INVALID-INPUT)
    (asserts! (validate-string-length-50 license-id) ERR-INVALID-INPUT)
    (asserts! (validate-string-length-200 street-address) ERR-INVALID-INPUT)
    (asserts! (is-none (map-get? registered-pharmacies { pharmacy-address: pharmacy-principal })) ERR-PRESCRIPTION-ALREADY-EXISTS)
    (ok (map-set registered-pharmacies
      { pharmacy-address: pharmacy-principal }
      {
        pharmacy-business-name: business-name,
        pharmacy-license-number: license-id,
        physical-address: street-address,
        is-currently-active: true,
        registration-block-height: block-height
      }
    ))
  )
)

;; Revokes a pharmacy's dispensing authorization
(define-public (revoke-pharmacy-authorization (pharmacy-to-deactivate principal))
  (begin
    (asserts! (verify-admin-privileges) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (validate-principal-address pharmacy-to-deactivate) ERR-INVALID-INPUT)
    (match (map-get? registered-pharmacies { pharmacy-address: pharmacy-to-deactivate })
      pharmacy-record
        (ok (map-set registered-pharmacies
          { pharmacy-address: pharmacy-to-deactivate }
          (merge pharmacy-record { is-currently-active: false })
        ))
      ERR-INVALID-PHARMACY
    )
  )
)

;; Enrolls a new patient in the prescription system
(define-public (enroll-new-patient
  (patient-principal principal)
  (full-name (string-ascii 100))
  (birth-date uint)
  (insurance-id (string-ascii 50))
  (allergy-information (string-ascii 200))
)
  (begin
    (asserts! (verify-admin-privileges) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (validate-principal-address patient-principal) ERR-INVALID-INPUT)
    (asserts! (validate-string-length-100 full-name) ERR-INVALID-INPUT)
    (asserts! (validate-positive-number birth-date) ERR-INVALID-INPUT)
    (asserts! (validate-string-length-50 insurance-id) ERR-INVALID-INPUT)
    (asserts! (validate-string-length-200 allergy-information) ERR-INVALID-INPUT)
    (asserts! (is-none (map-get? enrolled-patients { patient-address: patient-principal })) ERR-PRESCRIPTION-ALREADY-EXISTS)
    (ok (map-set enrolled-patients
      { patient-address: patient-principal }
      {
        patient-full-name: full-name,
        date-of-birth: birth-date,
        insurance-provider-id: insurance-id,
        known-allergies: allergy-information,
        is-currently-active: true,
        registration-block-height: block-height
      }
    ))
  )
)

;; Adds a new medication to the approved formulary with safety limits
(define-public (add-medication-to-formulary
  (brand-name (string-ascii 100))
  (generic-name (string-ascii 100))
  (drug-classification (string-ascii 50))
  (needs-authorization bool)
  (max-daily-dosage uint)
  (controlled-substance-flag bool)
)
  (begin
    (asserts! (verify-admin-privileges) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (validate-string-length-100 brand-name) ERR-INVALID-INPUT)
    (asserts! (validate-string-length-100 generic-name) ERR-INVALID-INPUT)
    (asserts! (validate-string-length-50 drug-classification) ERR-INVALID-INPUT)
    (asserts! (validate-positive-number max-daily-dosage) ERR-INVALID-INPUT)
    (ok (map-set approved-medication-list
      { drug-name: brand-name }
      {
        generic-drug-name: generic-name,
        therapeutic-class: drug-classification,
        requires-prior-authorization: needs-authorization,
        maximum-daily-dose: max-daily-dosage,
        is-controlled-substance: controlled-substance-flag
      }
    ))
  )
)

;; Issues a new prescription with complete medication details and validity period
(define-public (issue-new-prescription
  (patient-principal principal)
  (medication-name (string-ascii 100))
  (dosage-amount (string-ascii 50))
  (quantity-to-dispense uint)
  (number-of-refills uint)
  (validity-period-blocks uint)
  (clinical-instructions (string-ascii 200))
)
  (let
    (
      (new-prescription-id (var-get prescription-counter))
      (expiration-block (+ block-height validity-period-blocks))
    )
    (begin
      (asserts! (verify-physician-active tx-sender) ERR-DOCTOR-NOT-REGISTERED)
      (asserts! (validate-principal-address patient-principal) ERR-INVALID-INPUT)
      (asserts! (verify-patient-active patient-principal) ERR-PATIENT-NOT-REGISTERED)
      (asserts! (validate-string-length-100 medication-name) ERR-INVALID-INPUT)
      (asserts! (verify-medication-approved medication-name) ERR-INVALID-MEDICATION)
      (asserts! (validate-string-length-50 dosage-amount) ERR-INVALID-INPUT)
      (asserts! (validate-positive-number quantity-to-dispense) ERR-INVALID-QUANTITY)
      (asserts! (>= number-of-refills u0) ERR-INVALID-INPUT)
      (asserts! (validate-positive-number validity-period-blocks) ERR-PRESCRIPTION-EXPIRED)
      (asserts! (validate-string-length-200 clinical-instructions) ERR-INVALID-INPUT)
      (map-set prescription-records
        { prescription-identifier: new-prescription-id }
        {
          prescribing-physician: tx-sender,
          patient-address: patient-principal,
          medication-name: medication-name,
          dosage-instructions: dosage-amount,
          quantity-prescribed: quantity-to-dispense,
          remaining-refills: number-of-refills,
          issue-block-height: block-height,
          expiration-block-height: expiration-block,
          has-been-dispensed: false,
          dispensing-pharmacy: none,
          dispensed-block-height: none,
          is-active-status: true,
          prescription-notes: clinical-instructions
        }
      )
      (var-set prescription-counter (+ new-prescription-id u1))
      (ok new-prescription-id)
    )
  )
)

;; Validates prescription status and returns comprehensive verification data
(define-read-only (verify-prescription-validity (prescription-id-to-check uint))
  (begin
    (asserts! (validate-positive-number prescription-id-to-check) ERR-INVALID-INPUT)
    (match (map-get? prescription-records { prescription-identifier: prescription-id-to-check })
      prescription-data
        (ok {
          is-valid: (validate-prescription-status prescription-id-to-check),
          is-expired: (check-prescription-expired prescription-id-to-check),
          refills-remaining: (get remaining-refills prescription-data),
          physician-authorized: (verify-physician-active (get prescribing-physician prescription-data)),
          patient-authorized: (verify-patient-active (get patient-address prescription-data)),
          medication-authorized: (verify-medication-approved (get medication-name prescription-data))
        })
      ERR-PRESCRIPTION-NOT-FOUND
    )
  )
)

;; Dispenses medication and records the transaction in the audit trail
(define-public (dispense-medication 
  (prescription-id-to-fill uint)
  (pharmacist-on-duty principal)
  (quantity-being-dispensed uint)
  (dispensing-comments (string-ascii 200))
)
  (let
    (
      (dispensing-sequence (var-get dispensing-record-counter))
    )
    (begin
      (asserts! (validate-positive-number prescription-id-to-fill) ERR-INVALID-INPUT)
      (asserts! (validate-principal-address pharmacist-on-duty) ERR-INVALID-INPUT)
      (asserts! (validate-positive-number quantity-being-dispensed) ERR-INVALID-INPUT)
      (asserts! (validate-string-length-200 dispensing-comments) ERR-INVALID-INPUT)
      (match (map-get? prescription-records { prescription-identifier: prescription-id-to-fill })
        prescription-data
          (begin
            (asserts! (verify-pharmacy-active tx-sender) ERR-PHARMACY-NOT-REGISTERED)
            (asserts! (get is-active-status prescription-data) ERR-PRESCRIPTION-SUSPENDED)
            (asserts! (< block-height (get expiration-block-height prescription-data)) ERR-PRESCRIPTION-EXPIRED)
            (asserts! (> (get remaining-refills prescription-data) u0) ERR-INSUFFICIENT-REFILLS)
            (asserts! (<= quantity-being-dispensed (get quantity-prescribed prescription-data)) ERR-INVALID-QUANTITY)
            (map-set prescription-records
              { prescription-identifier: prescription-id-to-fill }
              (merge prescription-data {
                has-been-dispensed: true,
                dispensing-pharmacy: (some tx-sender),
                dispensed-block-height: (some block-height),
                remaining-refills: (- (get remaining-refills prescription-data) u1)
              })
            )
            (map-set dispensing-history-log
              { prescription-identifier: prescription-id-to-fill, dispensing-sequence-number: dispensing-sequence }
              {
                dispensing-pharmacy-address: tx-sender,
                dispensing-timestamp: block-height,
                quantity-dispensed: quantity-being-dispensed,
                dispensing-pharmacist: pharmacist-on-duty,
                dispensing-notes: dispensing-comments
              }
            )
            (var-set dispensing-record-counter (+ dispensing-sequence u1))
            (ok dispensing-sequence)
          )
        ERR-PRESCRIPTION-NOT-FOUND
      )
    )
  )
)

;; Submits a security alert for suspicious prescription activity
(define-public (submit-security-alert
  (suspicious-prescription-id uint)
  (alert-classification (string-ascii 50))
  (incident-details (string-ascii 200))
)
  (let
    (
      (new-alert-identifier (var-get security-alert-counter))
    )
    (begin
      (asserts! (or (verify-pharmacy-active tx-sender) (verify-admin-privileges)) ERR-UNAUTHORIZED-ACCESS)
      (asserts! (validate-positive-number suspicious-prescription-id) ERR-INVALID-INPUT)
      (asserts! (validate-string-length-50 alert-classification) ERR-INVALID-INPUT)
      (asserts! (validate-string-length-200 incident-details) ERR-INVALID-INPUT)
      (asserts! (is-some (map-get? prescription-records { prescription-identifier: suspicious-prescription-id })) ERR-PRESCRIPTION-NOT-FOUND)
      (map-set fraud-detection-alerts
        { alert-identifier: new-alert-identifier }
        {
          related-prescription-id: suspicious-prescription-id,
          alert-category: alert-classification,
          alert-description: incident-details,
          reporting-party: tx-sender,
          alert-timestamp: block-height,
          is-resolved-status: false
        }
      )
      (var-set security-alert-counter (+ new-alert-identifier u1))
      (ok new-alert-identifier)
    )
  )
)

;; Closes a security alert after investigation and remediation
(define-public (close-security-alert (alert-id-to-resolve uint))
  (begin
    (asserts! (verify-admin-privileges) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (validate-positive-number alert-id-to-resolve) ERR-INVALID-INPUT)
    (match (map-get? fraud-detection-alerts { alert-identifier: alert-id-to-resolve })
      alert-record
        (ok (map-set fraud-detection-alerts
          { alert-identifier: alert-id-to-resolve }
          (merge alert-record { is-resolved-status: true })
        ))
      ERR-PRESCRIPTION-NOT-FOUND
    )
  )
)

;; Deactivates a prescription to prevent further dispensing
(define-public (deactivate-prescription (prescription-id-to-suspend uint))
  (begin
    (asserts! (validate-positive-number prescription-id-to-suspend) ERR-INVALID-INPUT)
    (match (map-get? prescription-records { prescription-identifier: prescription-id-to-suspend })
      prescription-data
        (begin
          (asserts! (or (is-eq tx-sender (get prescribing-physician prescription-data)) (verify-admin-privileges)) ERR-UNAUTHORIZED-ACCESS)
          (ok (map-set prescription-records
            { prescription-identifier: prescription-id-to-suspend }
            (merge prescription-data { is-active-status: false })
          ))
        )
      ERR-PRESCRIPTION-NOT-FOUND
    )
  )
)

;; Retrieves full prescription details for authorized parties
(define-read-only (fetch-prescription-details (prescription-id-to-retrieve uint))
  (begin
    (asserts! (validate-positive-number prescription-id-to-retrieve) ERR-INVALID-INPUT)
    (ok (map-get? prescription-records { prescription-identifier: prescription-id-to-retrieve }))
  )
)

;; Retrieves physician registration and credential information
(define-read-only (fetch-physician-profile (physician-address-to-query principal))
  (begin
    (asserts! (validate-principal-address physician-address-to-query) ERR-INVALID-INPUT)
    (ok (map-get? licensed-physicians { physician-address: physician-address-to-query }))
  )
)

;; Retrieves pharmacy registration and location information
(define-read-only (fetch-pharmacy-profile (pharmacy-address-to-query principal))
  (begin
    (asserts! (validate-principal-address pharmacy-address-to-query) ERR-INVALID-INPUT)
    (ok (map-get? registered-pharmacies { pharmacy-address: pharmacy-address-to-query }))
  )
)

;; Retrieves patient enrollment and medical information
(define-read-only (fetch-patient-profile (patient-address-to-query principal))
  (begin
    (asserts! (validate-principal-address patient-address-to-query) ERR-INVALID-INPUT)
    (ok (map-get? enrolled-patients { patient-address: patient-address-to-query }))
  )
)

;; Retrieves a specific dispensing event from the audit trail
(define-read-only (fetch-dispensing-record (prescription-id-to-query uint) (sequence-number-to-query uint))
  (begin
    (asserts! (validate-positive-number prescription-id-to-query) ERR-INVALID-INPUT)
    (asserts! (validate-positive-number sequence-number-to-query) ERR-INVALID-INPUT)
    (ok (map-get? dispensing-history-log { prescription-identifier: prescription-id-to-query, dispensing-sequence-number: sequence-number-to-query }))
  )
)

;; Retrieves security alert details for investigation
(define-read-only (fetch-security-alert (alert-id-to-query uint))
  (begin
    (asserts! (validate-positive-number alert-id-to-query) ERR-INVALID-INPUT)
    (ok (map-get? fraud-detection-alerts { alert-identifier: alert-id-to-query }))
  )
)

;; Retrieves medication formulary entry with safety parameters
(define-read-only (fetch-medication-details (medication-name-to-query (string-ascii 100)))
  (begin
    (asserts! (validate-string-length-100 medication-name-to-query) ERR-INVALID-INPUT)
    (ok (map-get? approved-medication-list { drug-name: medication-name-to-query }))
  )
)

;; Updates the system administrator with proper authorization
(define-public (update-system-administrator (new-administrator-address principal))
  (begin
    (asserts! (verify-contract-owner) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (validate-principal-address new-administrator-address) ERR-INVALID-INPUT)
    (ok (var-set system-administrator new-administrator-address))
  )
)

;; Retrieves system configuration and current state counters
(define-read-only (fetch-system-configuration)
  (ok {
    owner: (var-get contract-owner),
    admin: (var-get system-administrator),
    next-prescription: (var-get prescription-counter),
    next-alert: (var-get security-alert-counter),
    next-fill: (var-get dispensing-record-counter)
  })
)