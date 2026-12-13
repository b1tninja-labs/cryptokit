# Changelog

## Unreleased

- Weekly mutation testing and Miri runs, and tests for the gaps the first mutation run found.

## 0.1.0 - 2026-12-12

- Scaffold: plan, obligation matrix, inventory and sources.
- The primitives of `tlskit` `3e0632a`, one feature each, with their unit tests, integration tests and vectors.
  `Error` carries no TLS alert; the TLS 1.2 CBC padding and the TLS HKDF labels stayed in `tlskit`.
- Every Wycheproof file at `c0cfeee` run or listed with its reason, and a weekly drift check.
