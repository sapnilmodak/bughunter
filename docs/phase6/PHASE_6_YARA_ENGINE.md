# YARA engine (yara-python 4.5.4)

* Compile and scan run in a separate Python process (`-I`, empty environment) with CPU, memory (1 GB) and file-size limits plus a scan timeout (10 s).
* `include` directives and the `cuckoo`, `console` and `magic` modules are refused. Rules up to 100 KB, samples up to 5 MB.
* Test cases are text or base64 bytes supplied by an authorized user. Submitted binaries are never executed; nothing scans hosts or generates samples.
* Matches report rule name, tags and string identifiers.
* The test corpus is the rule's case list (at most 50). There is no shared corpus across rules, and scanning stored evidence artifacts is not wired up.
* The child process is not a container sandbox: it runs as the API user.
