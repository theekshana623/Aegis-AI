"""Aegis Research AI — functional platform (multi-user, job-driven).

A Flask application that lets authenticated users submit authorized web targets or
upload firmware/source archives, run real analysis as tracked background jobs, review
and validate findings, and export reports. It reuses the CLI engine, SQLite store,
evidence model, Clang AST analyzer and fuzzing pipeline; it does not replace them.
The read-only `aegis.webui` dashboard remains available and unchanged.
"""
