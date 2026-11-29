"""Aegis Research AI — read-only web dashboard.

A thin Flask UI over the engine's SQLite store. It never mutates research data:
it opens the database read-only and renders sessions, targets, findings, evidence
and the generated report. All analysis is still performed by the CLI/engine.
"""
