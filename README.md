# SpamShield

A lightweight, self-hosted registration-abuse detection library for .NET applications. No mandatory paid services, hosted API, or customer data collection.

## Status

Initial development. The detector is advisory by default; enforcement is explicitly enabled in the host application after evaluating legitimate and abusive traffic.

## Goals

- Detect invalid contact fields and known disposable email domains.
- Capture behavioral signals without assuming that a shared IP or a new email proves abuse.
- Produce explainable decisions for the host application.
- Offer a small, stable integration interface with testable, replaceable components.

See [requirements](docs/requirements.md) and [security](SECURITY.md).
