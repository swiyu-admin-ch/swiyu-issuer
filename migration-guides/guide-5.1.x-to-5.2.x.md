# Migration Guide: v5.1.x to v5.2.x

This guide helps you migrate from **v5.1.x** to **v5.2.x** of the Swiyu Issuer Service.
It is based on the **[5.2.0]** section in `CHANGELOG.md`.

## Compatibility summary

- **Issuance clients / OID4VCI wallets:**
    - Error response bodies now follow the `Accept` header. To receive structured JSON errors, send
      `Accept: application/json` or `Accept: */*`.
    - Invalid Holder Key Binding still fails issuance with the existing credential request error.

- **Business issuers:**
    - The issuer no longer sends an `ISSUANCE_ERROR` callback with `KEY_BINDING_ERROR` when Holder Key Binding
      validation fails. Other error callbacks, including `STATUS_LIST_UPDATE_FAILED`, remain available.

- **Operators / DevOps:**
    - No database migration or new environment configuration is required for this release.

## Changes requiring attention

### 1. `KEY_BINDING_ERROR` callback removed

Business issuers must not rely on a webhook callback for invalid Holder Key Binding. The request continues to fail;
the failure is logged by the issuer.

- **Before:** The issuer sent an `ISSUANCE_ERROR` callback with `KEY_BINDING_ERROR`.
- **After:** No callback is sent for this failure; the issuance request still returns its credential error.

### 2. Error response bodies follow `Accept`

Common API error handlers previously returned a JSON error object regardless of `Accept`. They now return the structured
JSON error body only when the header is absent or accepts `application/json` / `*/*`; otherwise, the body is a plain
error-description string. Clients that parse error responses as JSON should advertise an accepted JSON media type.
