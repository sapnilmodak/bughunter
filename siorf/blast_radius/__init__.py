"""Malware Blast-Radius Correlation.

Takes a completed binary-analysis result (siorf.binary_analysis: static findings, sandbox
crash/fuzz replay, dynamic emulation trace) plus a target asset in the existing Identity
graph, extracts malware *behaviors* with heuristic MITRE ATT&CK tags (behaviors.py), then
reuses the existing Phase-3 attack-path reasoning engine (siorf.reasoning) to compute what an
attacker/malware could actually reach from that asset in this org's real environment
(service.py). No new path-finding algorithm is implemented here.
"""
