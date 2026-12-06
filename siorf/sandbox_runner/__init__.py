"""Isolated runners for code the server must not execute itself (project builds, PoC scripts).

The same package runs on both sides of a shared-volume exchange:

* API side: ``protocol.run_job`` (siorf.sast.codeql_adapter, siorf.exploitation.poc_runner).
* Runner side: ``worker`` and ``egress_proxy``, copied into the ``sandbox-runner``
  image as the top-level package ``sandbox_runner``.

It therefore uses only the standard library and relative imports.
"""
