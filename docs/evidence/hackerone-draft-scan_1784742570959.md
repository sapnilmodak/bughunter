# Bug bounty submission draft (SIORF workbench)

**Scan ID:** `scan_1784742570959`

_This is a draft. Remove internal IDs, follow program disclosure rules, and verify every claim._

## [0] security_misconfiguration

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/login`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'exploitdb_guided_verification': {'confirmed': False, 'tests_sent': 4, 'family': 'security_misconfiguration', 'endpoint': 'https://taskdna.himitsu8.ai/login', 'parameter': 'q', 'observations': [{'payload_kind': 'exploitdb-script-payload', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.03165483474731445, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:52 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"pyn0z92oqr7r0"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}, {'payload_kind': 'exploitdb-script-payload', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.03579306602478027, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:52 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"pyn0z92oqr7r0"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}, {'payload_kind': 'exploitdb-script-payload', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.035352468490600586, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:52 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"pyn0z92oqr7r0"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}], 'baseline': {'status_code': 200, 'elapsed_time': 0.40272045135498047, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9b
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:0', 'template_key': 'sql_injection', 'poc_type': 'http_resend', 'title': 'SQLi reproduction', 'description': 'Resend the vulnerable request with the reported payload.', 'payload': 'Use the generated curl/python PoC from the scanner for the exact parameter.', 'notes': 'Pair with sqlmap or manual boolean/time-based tests only in scope.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/login'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/login?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/login?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/login?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/login` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [1] ddos_protection_bypass

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/login`

### Description
_No description._

### Evidence (truncated)
```
{'exploitdb_guided_verification': {'confirmed': False, 'tests_sent': 4, 'family': 'ddos_protection_bypass', 'endpoint': 'https://taskdna.himitsu8.ai/login', 'parameter': 'q', 'observations': [{'payload_kind': 'exploitdb-script-payload', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.0472412109375, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:52 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"pyn0z92oqr7r0"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}, {'payload_kind': 'exploitdb-script-payload', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.03647661209106445, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:52 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"pyn0z92oqr7r0"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}, {'payload_kind': 'exploitdb-script-payload', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.03444838523864746, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:52 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"pyn0z92oqr7r0"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}], 'baseline': {'status_code': 200, 'elapsed_time': 0.031179189682006836, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:1', 'template_key': 'sql_injection', 'poc_type': 'http_resend', 'title': 'SQLi reproduction', 'description': 'Resend the vulnerable request with the reported payload.', 'payload': 'Use the generated curl/python PoC from the scanner for the exact parameter.', 'notes': 'Pair with sqlmap or manual boolean/time-based tests only in scope.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/login'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/login?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/login?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/login?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/login` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [2] content_spoofing

**Severity (scanner):** Low

### Affected asset
`https://taskdna.himitsu8.ai/auth/forgot-password`

### Description
_No description._

### Evidence (truncated)
```
{'exploitdb_guided_verification': {'confirmed': False, 'tests_sent': 3, 'family': 'content_spoofing', 'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'parameter': 'id', 'observations': [{'payload_kind': 'nvd-playbook-reflection_marker', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.03318643569946289, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}, {'payload_kind': 'reflection-marker', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.03674578666687012, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}], 'baseline': {'status_code': 200, 'elapsed_time': 0.031882524490356445, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:52 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}, 'selected_exploitdb_candidate': {'edb_id': '48353', 'title': 'Unraid 6.8.0 - Auth Bypass PHP Code Execution (Metasploit)', 'type': 'remote', 'platform': 'linux', 'cve_ids': ['CVE-2020-5847', 'CVE-2020-5849'], 'verified': True, 'score': 0.982, 'selection_source': 'exploit_intel', 'selection_reason': 'highest local ExploitDB/Exploit Intel score with CVE, family, and verification weighting'}, 'tested_at': 1784748593.1800456, 'safety': {'public_poc_executed': False, 'exploitdb_payloads_extracted': 0, 'playbook_payloads_extracted': 1, 'destructive_payloads': False, 'authorized_target_required': True}}, 'ai_selec
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:2', 'template_key': 'sql_injection', 'poc_type': 'http_resend', 'title': 'SQLi reproduction', 'description': 'Resend the vulnerable request with the reported payload.', 'payload': 'Use the generated curl/python PoC from the scanner for the exact parameter.', 'notes': 'Pair with sqlmap or manual boolean/time-based tests only in scope.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/auth/forgot-password?id='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/auth/forgot-password?id="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/auth/forgot-password?id=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/auth/forgot-password` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [3] content_spoofing

**Severity (scanner):** Low

### Affected asset
`https://taskdna.himitsu8.ai/auth/forgot-password`

### Description
_No description._

### Evidence (truncated)
```
{'exploitdb_guided_verification': {'confirmed': False, 'tests_sent': 3, 'family': 'content_spoofing', 'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'parameter': 'q', 'observations': [{'payload_kind': 'nvd-playbook-reflection_marker', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.035060882568359375, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}, {'payload_kind': 'reflection-marker', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.0319981575012207, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}], 'baseline': {'status_code': 200, 'elapsed_time': 0.03440737724304199, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}, 'selected_exploitdb_candidate': {'edb_id': '48353', 'title': 'Unraid 6.8.0 - Auth Bypass PHP Code Execution (Metasploit)', 'type': 'remote', 'platform': 'linux', 'cve_ids': ['CVE-2020-5847', 'CVE-2020-5849'], 'verified': True, 'score': 0.982, 'selection_source': 'exploit_intel', 'selection_reason': 'highest local ExploitDB/Exploit Intel score with CVE, family, and verification weighting'}, 'tested_at': 1784748593.2876782, 'safety': {'public_poc_executed': False, 'exploitdb_payloads_extracted': 0, 'playbook_payloads_extracted': 1, 'destructive_payloads': False, 'authorized_target_required': True}}, 'ai_selecte
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:3', 'template_key': 'sql_injection', 'poc_type': 'http_resend', 'title': 'SQLi reproduction', 'description': 'Resend the vulnerable request with the reported payload.', 'payload': 'Use the generated curl/python PoC from the scanner for the exact parameter.', 'notes': 'Pair with sqlmap or manual boolean/time-based tests only in scope.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/auth/forgot-password?q='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/auth/forgot-password?q="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/auth/forgot-password?q=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/auth/forgot-password` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [4] content_spoofing

**Severity (scanner):** Low

### Affected asset
`https://taskdna.himitsu8.ai/auth/forgot-password`

### Description
_No description._

### Evidence (truncated)
```
{'exploitdb_guided_verification': {'confirmed': False, 'tests_sent': 3, 'family': 'content_spoofing', 'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'parameter': 'search', 'observations': [{'payload_kind': 'nvd-playbook-reflection_marker', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.033306121826171875, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}, {'payload_kind': 'reflection-marker', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.03295612335205078, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}], 'baseline': {'status_code': 200, 'elapsed_time': 0.032213687896728516, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}, 'selected_exploitdb_candidate': {'edb_id': '36415', 'title': 'ElasticSearch - Search Groovy Sandbox Bypass (Metasploit)', 'type': 'remote', 'platform': 'java', 'cve_ids': ['CVE-2015-1427'], 'verified': True, 'score': 0.982, 'selection_source': 'exploit_intel', 'selection_reason': 'highest local ExploitDB/Exploit Intel score with CVE, family, and verification weighting'}, 'tested_at': 1784748593.3919291, 'safety': {'public_poc_executed': False, 'exploitdb_payloads_extracted': 0, 'playbook_payloads_extracted': 1, 'destructive_payloads': False, 'authorized_target_required': True}}, 'ai_selected_exploitdb_
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:4', 'template_key': 'sql_injection', 'poc_type': 'http_resend', 'title': 'SQLi reproduction', 'description': 'Resend the vulnerable request with the reported payload.', 'payload': 'Use the generated curl/python PoC from the scanner for the exact parameter.', 'notes': 'Pair with sqlmap or manual boolean/time-based tests only in scope.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/auth/forgot-password?search='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/auth/forgot-password?search="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/auth/forgot-password?search=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/auth/forgot-password` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [5] content_spoofing

**Severity (scanner):** Low

### Affected asset
`https://taskdna.himitsu8.ai/auth/forgot-password`

### Description
_No description._

### Evidence (truncated)
```
{'exploitdb_guided_verification': {'confirmed': False, 'tests_sent': 3, 'family': 'content_spoofing', 'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'parameter': 'query', 'observations': [{'payload_kind': 'nvd-playbook-reflection_marker', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.03332209587097168, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}, {'payload_kind': 'reflection-marker', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.03130173683166504, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}], 'baseline': {'status_code': 200, 'elapsed_time': 0.032568931579589844, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}, 'selected_exploitdb_candidate': {'edb_id': '48353', 'title': 'Unraid 6.8.0 - Auth Bypass PHP Code Execution (Metasploit)', 'type': 'remote', 'platform': 'linux', 'cve_ids': ['CVE-2020-5847', 'CVE-2020-5849'], 'verified': True, 'score': 0.982, 'selection_source': 'exploit_intel', 'selection_reason': 'highest local ExploitDB/Exploit Intel score with CVE, family, and verification weighting'}, 'tested_at': 1784748593.4947314, 'safety': {'public_poc_executed': False, 'exploitdb_payloads_extracted': 0, 'playbook_payloads_extracted': 1, 'destructive_payloads': False, 'authorized_target_required': True}}, 'ai_se
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:5', 'template_key': 'sql_injection', 'poc_type': 'http_resend', 'title': 'SQLi reproduction', 'description': 'Resend the vulnerable request with the reported payload.', 'payload': 'Use the generated curl/python PoC from the scanner for the exact parameter.', 'notes': 'Pair with sqlmap or manual boolean/time-based tests only in scope.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/auth/forgot-password?query='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/auth/forgot-password?query="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/auth/forgot-password?query=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/auth/forgot-password` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [6] content_spoofing

**Severity (scanner):** Low

### Affected asset
`https://taskdna.himitsu8.ai/auth/forgot-password`

### Description
_No description._

### Evidence (truncated)
```
{'exploitdb_guided_verification': {'confirmed': False, 'tests_sent': 3, 'family': 'content_spoofing', 'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'parameter': 'page', 'observations': [{'payload_kind': 'nvd-playbook-reflection_marker', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.03332328796386719, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}, {'payload_kind': 'reflection-marker', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.033187150955200195, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}], 'baseline': {'status_code': 200, 'elapsed_time': 0.03185558319091797, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}, 'selected_exploitdb_candidate': {'edb_id': '31576', 'title': 'Microsoft Windows - TrackPopupMenuEx Win32k NULL Page (MS13-081) (Metasploit)', 'type': 'local', 'platform': 'windows', 'cve_ids': ['CVE-2013-3881'], 'verified': True, 'score': 1.226, 'selection_source': 'exploit_intel', 'selection_reason': 'highest local ExploitDB/Exploit Intel score with CVE, family, and verification weighting'}, 'tested_at': 1784748593.5985289, 'safety': {'public_poc_executed': False, 'exploitdb_payloads_extracted': 0, 'playbook_payloads_extracted': 1, 'destructive_payloads': False, 'authorized_target_required': True}}, 'ai_
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:6', 'template_key': 'sql_injection', 'poc_type': 'http_resend', 'title': 'SQLi reproduction', 'description': 'Resend the vulnerable request with the reported payload.', 'payload': 'Use the generated curl/python PoC from the scanner for the exact parameter.', 'notes': 'Pair with sqlmap or manual boolean/time-based tests only in scope.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/auth/forgot-password?page='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/auth/forgot-password?page="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/auth/forgot-password?page=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/auth/forgot-password` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [7] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/auth/forgot-password`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'exploitdb_guided_verification': {'confirmed': False, 'tests_sent': 3, 'family': 'security_misconfiguration', 'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'parameter': 'q', 'observations': [{'payload_kind': 'nvd-playbook-reflection_marker', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.03565049171447754, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}, {'payload_kind': 'reflection-marker', 'matched': False, 'reflected': False, 'sql_error': False, 'status_delta': False, 'body_length_delta': 0, 'response': {'status_code': 200, 'elapsed_time': 0.0326237678527832, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}}], 'baseline': {'status_code': 200, 'elapsed_time': 0.03178286552429199, 'body_sample': '<!DOCTYPE html><!--2ZPFXmIGfQUTSr5wRZNv1--><html lang="en" class="dark"><head><meta charSet="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><link rel="stylesheet" href="/_next/static/chunks/1fe4e7af20ff9bfc.css" data-precedence="next"/><link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/b26666e590016f42.js"/><script src="/_next/static/chunks/fc6c73d9a171af2b.js" async=""></script><script src="/_next/static/chunks/0a95ae24cfc18416.js" async=""></script><script src="/_next/static/chunks/972711467236aa04.js" async=""></script><script src="/_next/static/chunks/turbopack-edb282d96d739509.js" async=""></script><script src="/_next/static/chunks/d5fc36e2d5a8407b.js" async=""></script><script src="/_next/static/chunks/b27c6160db0a66dd.js" async=""></script><script src="/_next/static/chunks/59cf5837f1c85079.js" async=""></script><script src="/_next/static/chunks/df1a75fce7d27630.js" async=""></script><script src="/_next/static/chunks/a0504', 'headers': {'Date': 'Wed, 22 Jul 2026 19:29:53 GMT', 'Content-Type': 'text/html; charset=utf-8', 'Transfer-Encoding': 'chunked', 'Connection': 'keep-alive', 'Vary': 'rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding', 'x-nextjs-cache': 'HIT', 'x-nextjs-prerender': '1', 'x-nextjs-stale-time': '300', 'X-Powered-By': 'Next.js', 'Cache-Control': 's-maxage=31536000', 'Etag': '"161ru14i8nu7ye"', 'Content-Encoding': 'gzip', 'Strict-Transport-Security': 'max-age=15724800; includeSubDomains'}}, 'selected_exploitdb_candidate': {'edb_id': '48353', 'title': 'Unraid 6.8.0 - Auth Bypass PHP Code Execution (Metasploit)', 'type': 'remote', 'platform': 'linux', 'cve_ids': ['CVE-2020-5847', 'CVE-2020-5849'], 'verified': True, 'score': 0.982, 'selection_source': 'exploit_intel', 'selection_reason': 'highest local ExploitDB/Exploit Intel score with CVE, family, and verification weighting'}, 'tested_at': 1784748593.7047973, 'safety': {'public_poc_execute
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:7', 'template_key': 'sql_injection', 'poc_type': 'http_resend', 'title': 'SQLi reproduction', 'description': 'Resend the vulnerable request with the reported payload.', 'payload': 'Use the generated curl/python PoC from the scanner for the exact parameter.', 'notes': 'Pair with sqlmap or manual boolean/time-based tests only in scope.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/auth/forgot-password?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/auth/forgot-password?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/auth/forgot-password?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/auth/forgot-password` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [8] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/auth/forgot-password`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '74a931f9ad484272', 'generated_at': 1784748593.7219515, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/auth/forgot-password'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:8', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/auth/forgot-password?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/auth/forgot-password?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/auth/forgot-password?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/auth/forgot-password` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [9] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '6cc54d590773b1ae', 'generated_at': 1784748593.7219696, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/', 'parameter': 'id', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:9', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/?id='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/?id="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/?id=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [10] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '315282fe86a56b35', 'generated_at': 1784748593.7219846, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/', 'parameter': 'q', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:10', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/?q='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/?q="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/?q=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [11] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'e0bddb63c5c55735', 'generated_at': 1784748593.722001, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/', 'parameter': 'search', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:11', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/?search='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/?search="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/?search=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [12] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '2c942470c897a020', 'generated_at': 1784748593.722018, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/', 'parameter': 'query', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:12', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/?query='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/?query="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/?query=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [13] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '2664033cd701f6ab', 'generated_at': 1784748593.722065, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/', 'parameter': 'page', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:13', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/?page='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/?page="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/?page=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [14] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '3970de964732b7b1', 'generated_at': 1784748593.7220836, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:14', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [15] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '4a536fbf975abf37', 'generated_at': 1784748593.7221007, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:15', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [16] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/register`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'a35132e41a569dba', 'generated_at': 1784748593.722114, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/register', 'parameter': 'id', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:16', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/register'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/register?id='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/register?id="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/register?id=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/register` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [17] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/register`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '5f82de980421d680', 'generated_at': 1784748593.7221286, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/register', 'parameter': 'q', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:17', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/register'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/register?q='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/register?q="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/register?q=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/register` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [18] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/register`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '44b189fcdb4a08ba', 'generated_at': 1784748593.722144, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/register', 'parameter': 'search', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:18', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/register'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/register?search='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/register?search="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/register?search=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/register` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [19] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/register`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '4df6df426c5d2a82', 'generated_at': 1784748593.7221582, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/register', 'parameter': 'query', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:19', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/register'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/register?query='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/register?query="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/register?query=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/register` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [20] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/register`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'fd1346b5006388a1', 'generated_at': 1784748593.722172, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/register', 'parameter': 'page', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:20', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/register'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/register?page='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/register?page="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/register?page=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/register` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [21] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/register`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '7cbd1a1e8c23c59b', 'generated_at': 1784748593.722186, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/register', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:21', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/register'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/register?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/register?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/register?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/register` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [22] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/register`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '595fc23c89f07759', 'generated_at': 1784748593.7222002, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/register', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/register', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:22', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/register'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/register?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/register?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/register?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/register` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [23] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/canvas`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '186e27799d3ed27d', 'generated_at': 1784748593.7222152, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/canvas', 'parameter': 'id', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:23', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/canvas'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/canvas?id='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/canvas?id="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/canvas?id=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/canvas` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [24] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/canvas`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'de4d65746366e73b', 'generated_at': 1784748593.7222319, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/canvas', 'parameter': 'q', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:24', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/canvas'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/canvas?q='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/canvas?q="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/canvas?q=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/canvas` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [25] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/canvas`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '1a0a8086e2b91b8f', 'generated_at': 1784748593.7222445, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/canvas', 'parameter': 'search', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:25', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/canvas'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/canvas?search='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/canvas?search="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/canvas?search=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/canvas` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [26] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/canvas`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'a27fa31765cc01eb', 'generated_at': 1784748593.7222736, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/canvas', 'parameter': 'query', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:26', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/canvas'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/canvas?query='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/canvas?query="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/canvas?query=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/canvas` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [27] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/canvas`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '5881db81c0c7be2e', 'generated_at': 1784748593.72229, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/canvas', 'parameter': 'page', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:27', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/canvas'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/canvas?page='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/canvas?page="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/canvas?page=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/canvas` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [28] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/canvas`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'cafea7faa224c43a', 'generated_at': 1784748593.7226932, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/canvas', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:28', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/canvas'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/canvas?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/canvas?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/canvas?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/canvas` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [29] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/canvas`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '07bf66aa1444ebe1', 'generated_at': 1784748593.722727, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/canvas', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/canvas', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:29', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/canvas'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/canvas?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/canvas?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/canvas?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/canvas` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [30] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'fb3b4c97be85cc3e', 'generated_at': 1784748593.7227423, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:30', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [31] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '917e4054a7ebde16', 'generated_at': 1784748593.722756, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:31', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/api/v1/tasks/{param}/attachments/upload` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [32] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '06e6250572209e09', 'generated_at': 1784748593.7227695, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css', 'parameter': 'id', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:32', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css?id='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css?id="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css?id=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [33] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '3405ed6ffa928c80', 'generated_at': 1784748593.7227821, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css', 'parameter': 'q', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:33', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css?q='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css?q="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css?q=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [34] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '94d1941512828833', 'generated_at': 1784748593.7227945, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:34', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [35] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'a579f368a70507da', 'generated_at': 1784748593.7228076, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:35', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/1fe4e7af20ff9bfc.css` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [36] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '6f42e6592221df0c', 'generated_at': 1784748593.722819, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'parameter': 'id', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:36', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?id='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?id="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?id=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [37] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '333c9f284bada960', 'generated_at': 1784748593.7228298, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'parameter': 'q', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:37', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?q='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?q="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?q=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [38] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'b76c88a043e26fc0', 'generated_at': 1784748593.722874, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'parameter': 'search', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:38', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?search='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?search="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?search=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [39] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '0ebaa5219841e9d6', 'generated_at': 1784748593.72289, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'parameter': 'url', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:39', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?url='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?url="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?url=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [40] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'be6e354bd116816c', 'generated_at': 1784748593.7229042, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'parameter': 'redirect', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:40', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?redirect='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?redirect="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?redirect=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [41] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'd29725371037969a', 'generated_at': 1784748593.7229187, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:41', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [42] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '608b5f9d139bc9f7', 'generated_at': 1784748593.72293, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:42', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b26666e590016f42.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [43] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'f19f1b6f15c1819f', 'generated_at': 1784748593.7229419, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:43', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [44] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '5026ad6f21782898', 'generated_at': 1784748593.7229536, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:44', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/fc6c73d9a171af2b.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [45] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '46e92cc53d3d99db', 'generated_at': 1784748593.7229664, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:45', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [46] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'aec12e8a26db2c9a', 'generated_at': 1784748593.7229776, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:46', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/0a95ae24cfc18416.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [47] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'c97fa3d57fd398b1', 'generated_at': 1784748593.7229896, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'parameter': 'id', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:47', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?id='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?id="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?id=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [48] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '2f1629b4cacea092', 'generated_at': 1784748593.7230008, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'parameter': 'q', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:48', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?q='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?q="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?q=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [49] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'e6c9db660627e82b', 'generated_at': 1784748593.7230108, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'parameter': 'search', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:49', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?search='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?search="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?search=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [50] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '32e13a65062ccfa3', 'generated_at': 1784748593.7230227, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'parameter': 'url', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:50', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?url='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?url="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?url=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [51] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '56a5251f8ff50c79', 'generated_at': 1784748593.7230344, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'parameter': 'redirect', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:51', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?redirect='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?redirect="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?redirect=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [52] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '8b3c910efec19080', 'generated_at': 1784748593.7230475, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:52', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [53] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '81e0b816cb8a470a', 'generated_at': 1784748593.7230592, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:53', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/972711467236aa04.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [54] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'de0a257823c79eb6', 'generated_at': 1784748593.7230706, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'parameter': 'id', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:54', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?id='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?id="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?id=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [55] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'fed0d7c198445d33', 'generated_at': 1784748593.7230825, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'parameter': 'q', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:55', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?q='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?q="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?q=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [56] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '68bab5907b98dab5', 'generated_at': 1784748593.7230942, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'parameter': 'search', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:56', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?search='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?search="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?search=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [57] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'fb7fb2101644a6ae', 'generated_at': 1784748593.7231052, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'parameter': 'url', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:57', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?url='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?url="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?url=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [58] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '66c9353357e988b6', 'generated_at': 1784748593.7231176, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'parameter': 'redirect', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:58', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?redirect='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?redirect="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?redirect=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [59] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '5870289f89b6573c', 'generated_at': 1784748593.7231305, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:59', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [60] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '53d65364a7b18d2f', 'generated_at': 1784748593.7231436, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:60', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/turbopack-edb282d96d739509.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [61] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '02efd643cbf1649b', 'generated_at': 1784748593.7231548, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'parameter': 'id', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:61', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?id='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?id="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?id=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [62] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '44ba45c5ee760a39', 'generated_at': 1784748593.723166, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'parameter': 'q', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:62', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?q='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?q="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?q=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [63] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '21c9340f97fd7d8e', 'generated_at': 1784748593.7231774, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'parameter': 'search', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:63', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?search='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?search="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?search=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [64] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '16041d7aee6a5f8d', 'generated_at': 1784748593.7231896, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'parameter': 'url', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:64', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?url='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?url="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?url=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [65] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '587d714857d10cc3', 'generated_at': 1784748593.723201, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'parameter': 'redirect', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:65', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?redirect='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?redirect="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?redirect=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [66] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '03b1432a82347b6c', 'generated_at': 1784748593.723215, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:66', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [67] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '89fcd4991bc50de8', 'generated_at': 1784748593.7232616, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:67', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/d5fc36e2d5a8407b.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [68] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '44c6b000ac78fca5', 'generated_at': 1784748593.7232742, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'parameter': 'id', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:68', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?id='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?id="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?id=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [69] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '84aa18b86f88b621', 'generated_at': 1784748593.7232857, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'parameter': 'q', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:69', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?q='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?q="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?q=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [70] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '505b57e715cf54d8', 'generated_at': 1784748593.723298, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'parameter': 'search', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:70', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?search='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?search="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?search=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [71] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '4d58d2c47bb7e5ff', 'generated_at': 1784748593.7233093, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'parameter': 'url', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:71', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?url='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?url="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?url=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [72] ssrf

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js`

### Description
_No description._

### Evidence (truncated)
```
{'proof_type': 'ssrf_safe_simulation', 'safe_canary': 'http://127.0.0.1:1/siorf-ssrf-simulation', 'detector': {'is_ssrf': True, 'severity': 'high', 'confidence': 0.85, 'category': 'internal_ip', 'indicators': ['internal_ip:172.17.0.1'], 'matched_pattern': '172.17.0.1'}, 'baseline_status': 200, 'test_status': 200, 'baseline_elapsed': 0.12935090065002441, 'test_elapsed': 0.039745330810546875, 'public_exploit_execution': 'blocked_by_default', 'metadata_endpoints_tested': False, 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'e167e961c32bf2c1', 'generated_at': 1784748593.7233229, 'attack': {'family': 'ssrf', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'parameter': 'url', 'payload_hash': '837b0325b164493c'}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'headers': {}, 'body_sample': 'http://127.0.0.1:1/siorf-ssrf-simulation'}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'payload_sample': 'http://127.0.0.1:1/siorf-ssrf-simulation'}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:72', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?url=http%3A%2F%2F127.0.0.1%3A1%2Fsiorf-ssrf-simulation'", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?url=http%3A%2F%2F127.0.0.1%3A1%2Fsiorf-ssrf-simulation"\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?url=http%3A%2F%2F127.0.0.1%3A1%2Fsiorf-ssrf-simulation', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [73] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'c97f8ff727bff6f5', 'generated_at': 1784748593.723339, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'parameter': 'redirect', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:73', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?redirect='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?redirect="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?redirect=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [74] ssrf

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js`

### Description
_No description._

### Evidence (truncated)
```
{'proof_type': 'ssrf_safe_simulation', 'safe_canary': 'http://127.0.0.1:1/siorf-ssrf-simulation', 'detector': {'is_ssrf': True, 'severity': 'high', 'confidence': 0.85, 'category': 'internal_ip', 'indicators': ['internal_ip:172.17.0.1'], 'matched_pattern': '172.17.0.1'}, 'baseline_status': 200, 'test_status': 200, 'baseline_elapsed': 0.13338780403137207, 'test_elapsed': 0.03929543495178223, 'public_exploit_execution': 'blocked_by_default', 'metadata_endpoints_tested': False, 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '5eb590b8aa8ee018', 'generated_at': 1784748593.7233515, 'attack': {'family': 'ssrf', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'parameter': 'redirect', 'payload_hash': '837b0325b164493c'}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'headers': {}, 'body_sample': 'http://127.0.0.1:1/siorf-ssrf-simulation'}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'payload_sample': 'http://127.0.0.1:1/siorf-ssrf-simulation'}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:74', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?redirect=http%3A%2F%2F127.0.0.1%3A1%2Fsiorf-ssrf-simulation'", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?redirect=http%3A%2F%2F127.0.0.1%3A1%2Fsiorf-ssrf-simulation"\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?redirect=http%3A%2F%2F127.0.0.1%3A1%2Fsiorf-ssrf-simulation', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [75] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'a9e62c156dacdc0f', 'generated_at': 1784748593.7233675, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:75', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [76] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '6d713b4d0eda9580', 'generated_at': 1784748593.723379, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:76', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b27c6160db0a66dd.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [77] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '1992014af0639b7c', 'generated_at': 1784748593.7233922, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:77', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [78] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'aa4507f0e069b964', 'generated_at': 1784748593.7234025, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:78', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/59cf5837f1c85079.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [79] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '15567e5961fb8e85', 'generated_at': 1784748593.7234123, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'parameter': 'id', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:79', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?id='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?id="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?id=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [80] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'd38ebbc08198b71f', 'generated_at': 1784748593.7234228, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'parameter': 'q', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:80', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?q='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?q="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?q=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [81] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'e6b591f25ae48dea', 'generated_at': 1784748593.7234323, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'parameter': 'search', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:81', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?search='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?search="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?search=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [82] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '4b0433e860ae43dc', 'generated_at': 1784748593.7234411, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'parameter': 'url', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:82', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?url='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?url="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?url=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [83] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '1589f9b6d1737691', 'generated_at': 1784748593.723452, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'parameter': 'redirect', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:83', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?redirect='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?redirect="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?redirect=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [84] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'c87328df42e92fdb', 'generated_at': 1784748593.723463, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:84', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [85] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'f6b4930e7becc0d0', 'generated_at': 1784748593.7234728, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:85', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/df1a75fce7d27630.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [86] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '282be64e37017d9c', 'generated_at': 1784748593.7234843, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:86', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [87] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '8b2d374e650cca60', 'generated_at': 1784748593.723494, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:87', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/a050426fe083ba4a.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [88] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'd8e5addef8f27d36', 'generated_at': 1784748593.723503, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'parameter': 'id', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:88', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?id='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?id="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?id=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [89] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'e894e0c8aba67ce6', 'generated_at': 1784748593.7235124, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'parameter': 'q', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:89', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?q='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?q="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?q=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [90] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'dfa013928e7d4fdc', 'generated_at': 1784748593.723522, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'parameter': 'search', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:90', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?search='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?search="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?search=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [91] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '40b7361c21369e3c', 'generated_at': 1784748593.7235317, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'parameter': 'url', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:91', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?url='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?url="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?url=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [92] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'ff1a3eccc0aea467', 'generated_at': 1784748593.7235415, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'parameter': 'redirect', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:92', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?redirect='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?redirect="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?redirect=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [93] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '7d87510c00873212', 'generated_at': 1784748593.7235534, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:93', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [94] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'fe86e945fe128576', 'generated_at': 1784748593.7235627, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:94', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/57b78898103e9d53.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [95] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'a3cb1de882cca528', 'generated_at': 1784748593.7235723, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:95', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [96] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'ae50a887d7e91644', 'generated_at': 1784748593.7235818, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:96', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/d6d9016e931f7336.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [97] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'e3370898cf3d6f6d', 'generated_at': 1784748593.7235916, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'parameter': 'id', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:97', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?id='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?id="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?id=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [98] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'ff1a4a2f652c025c', 'generated_at': 1784748593.7236018, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'parameter': 'q', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:98', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?q='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?q="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?q=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [99] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'bc4b8d03f6294657', 'generated_at': 1784748593.723611, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'parameter': 'search', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:99', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?search='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?search="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?search=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [100] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '350bd7bfbcdf305d', 'generated_at': 1784748593.72362, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'parameter': 'url', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:100', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?url='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?url="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?url=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [101] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '4f286c0681f2218a', 'generated_at': 1784748593.7236292, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'parameter': 'redirect', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:101', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?redirect='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?redirect="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?redirect=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [102] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '09e51cb1edd82f0a', 'generated_at': 1784748593.723639, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:102', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [103] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '01bbc64434b9d1c1', 'generated_at': 1784748593.7236485, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:103', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/a6dad97d9634a72d.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [104] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/login`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'befd12c57754b4cf', 'generated_at': 1784748593.7236595, 'attack': {'family': 'content_spoofing', 'method': 'POST', 'endpoint': 'https://taskdna.himitsu8.ai/login', 'parameter': 'data', 'payload_hash': None}, 'request': {'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/login', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/login'}, {'step': 'Send probe request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/login', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:104', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/login'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  POST \\\n  'https://taskdna.himitsu8.ai/login' \\\n  -d \\\n  'data='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/login"\nheaders = {}\ndata = {\n  "data": ""\n}\nresponse = requests.post(url, headers=headers, data=data)\nprint(response.text)', 'javascript': 'fetch(\'https://taskdna.himitsu8.ai/login\', {\n    method: \'POST\',\n    headers: {},\n    body: JSON.stringify({\n  "data": ""\n})\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error(\'Error:\', error));'}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/login` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [105] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/login`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '28e51e8018ce19d9', 'generated_at': 1784748593.7236693, 'attack': {'family': 'content_spoofing', 'method': 'POST', 'endpoint': 'https://taskdna.himitsu8.ai/login', 'parameter': 'input', 'payload_hash': None}, 'request': {'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/login', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/login'}, {'step': 'Send probe request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/login', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:105', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/login'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  POST \\\n  'https://taskdna.himitsu8.ai/login' \\\n  -d \\\n  'input='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/login"\nheaders = {}\ndata = {\n  "input": ""\n}\nresponse = requests.post(url, headers=headers, data=data)\nprint(response.text)', 'javascript': 'fetch(\'https://taskdna.himitsu8.ai/login\', {\n    method: \'POST\',\n    headers: {},\n    body: JSON.stringify({\n  "input": ""\n})\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error(\'Error:\', error));'}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/login` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [106] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/login`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '676608eace571194', 'generated_at': 1784748593.7237072, 'attack': {'family': 'security_misconfiguration', 'method': 'POST', 'endpoint': 'https://taskdna.himitsu8.ai/login', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/login', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/login'}, {'step': 'Send probe request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/login', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:106', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/login'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  POST \\\n  'https://taskdna.himitsu8.ai/login' \\\n  -d \\\n  'None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/login"\nheaders = {}\ndata = {\n  "null": ""\n}\nresponse = requests.post(url, headers=headers, data=data)\nprint(response.text)', 'javascript': 'fetch(\'https://taskdna.himitsu8.ai/login\', {\n    method: \'POST\',\n    headers: {},\n    body: JSON.stringify({\n  "null": ""\n})\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error(\'Error:\', error));'}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/login` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [107] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/login`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'f979b5847c4d7c2f', 'generated_at': 1784748593.723717, 'attack': {'family': 'ddos_protection_bypass', 'method': 'POST', 'endpoint': 'https://taskdna.himitsu8.ai/login', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/login', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/login'}, {'step': 'Send probe request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/login', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:107', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/login'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  POST \\\n  'https://taskdna.himitsu8.ai/login' \\\n  -d \\\n  'None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/login"\nheaders = {}\ndata = {\n  "null": ""\n}\nresponse = requests.post(url, headers=headers, data=data)\nprint(response.text)', 'javascript': 'fetch(\'https://taskdna.himitsu8.ai/login\', {\n    method: \'POST\',\n    headers: {},\n    body: JSON.stringify({\n  "null": ""\n})\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error(\'Error:\', error));'}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/login` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [108] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'cea0f90f1096b689', 'generated_at': 1784748593.7237267, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:108', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [109] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '91a623e85705a179', 'generated_at': 1784748593.7237465, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:109', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/2cc39613a72d2ffb.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [110] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/auth/forgot-password`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'ff1c60cfa0ae6e65', 'generated_at': 1784748593.7237568, 'attack': {'family': 'content_spoofing', 'method': 'POST', 'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'parameter': 'data', 'payload_hash': None}, 'request': {'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/auth/forgot-password'}, {'step': 'Send probe request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:110', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  POST \\\n  'https://taskdna.himitsu8.ai/auth/forgot-password' \\\n  -d \\\n  'data='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/auth/forgot-password"\nheaders = {}\ndata = {\n  "data": ""\n}\nresponse = requests.post(url, headers=headers, data=data)\nprint(response.text)', 'javascript': 'fetch(\'https://taskdna.himitsu8.ai/auth/forgot-password\', {\n    method: \'POST\',\n    headers: {},\n    body: JSON.stringify({\n  "data": ""\n})\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error(\'Error:\', error));'}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/auth/forgot-password` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [111] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/auth/forgot-password`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '866998598f7639c4', 'generated_at': 1784748593.7237659, 'attack': {'family': 'content_spoofing', 'method': 'POST', 'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'parameter': 'input', 'payload_hash': None}, 'request': {'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/auth/forgot-password'}, {'step': 'Send probe request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:111', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  POST \\\n  'https://taskdna.himitsu8.ai/auth/forgot-password' \\\n  -d \\\n  'input='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/auth/forgot-password"\nheaders = {}\ndata = {\n  "input": ""\n}\nresponse = requests.post(url, headers=headers, data=data)\nprint(response.text)', 'javascript': 'fetch(\'https://taskdna.himitsu8.ai/auth/forgot-password\', {\n    method: \'POST\',\n    headers: {},\n    body: JSON.stringify({\n  "input": ""\n})\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error(\'Error:\', error));'}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/auth/forgot-password` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [112] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/auth/forgot-password`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '031161d62fd2fd74', 'generated_at': 1784748593.7237768, 'attack': {'family': 'security_misconfiguration', 'method': 'POST', 'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/auth/forgot-password'}, {'step': 'Send probe request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:112', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  POST \\\n  'https://taskdna.himitsu8.ai/auth/forgot-password' \\\n  -d \\\n  'None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/auth/forgot-password"\nheaders = {}\ndata = {\n  "null": ""\n}\nresponse = requests.post(url, headers=headers, data=data)\nprint(response.text)', 'javascript': 'fetch(\'https://taskdna.himitsu8.ai/auth/forgot-password\', {\n    method: \'POST\',\n    headers: {},\n    body: JSON.stringify({\n  "null": ""\n})\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error(\'Error:\', error));'}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/auth/forgot-password` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [113] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/auth/forgot-password`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '74a931f9ad484272', 'generated_at': 1784748593.7237866, 'attack': {'family': 'ddos_protection_bypass', 'method': 'POST', 'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/auth/forgot-password'}, {'step': 'Send probe request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/auth/forgot-password', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:113', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/auth/forgot-password'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  POST \\\n  'https://taskdna.himitsu8.ai/auth/forgot-password' \\\n  -d \\\n  'None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/auth/forgot-password"\nheaders = {}\ndata = {\n  "null": ""\n}\nresponse = requests.post(url, headers=headers, data=data)\nprint(response.text)', 'javascript': 'fetch(\'https://taskdna.himitsu8.ai/auth/forgot-password\', {\n    method: \'POST\',\n    headers: {},\n    body: JSON.stringify({\n  "null": ""\n})\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error(\'Error:\', error));'}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/auth/forgot-password` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [114] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'c8d1f27b382f1e03', 'generated_at': 1784748593.7237968, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:114', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [115] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '22553381fbd5cc93', 'generated_at': 1784748593.723806, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:115', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/34ea87c1f1b72773.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [116] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '952c13792e0881f0', 'generated_at': 1784748593.7238157, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:116', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [117] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'b115ed496feedf6c', 'generated_at': 1784748593.7238245, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:117', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/994d707a0e1aa770.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [118] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/register`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '89650300c690eed8', 'generated_at': 1784748593.723834, 'attack': {'family': 'content_spoofing', 'method': 'POST', 'endpoint': 'https://taskdna.himitsu8.ai/register', 'parameter': 'data', 'payload_hash': None}, 'request': {'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/register', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/register'}, {'step': 'Send probe request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/register', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:118', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/register'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  POST \\\n  'https://taskdna.himitsu8.ai/register' \\\n  -d \\\n  'data='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/register"\nheaders = {}\ndata = {\n  "data": ""\n}\nresponse = requests.post(url, headers=headers, data=data)\nprint(response.text)', 'javascript': 'fetch(\'https://taskdna.himitsu8.ai/register\', {\n    method: \'POST\',\n    headers: {},\n    body: JSON.stringify({\n  "data": ""\n})\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error(\'Error:\', error));'}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/register` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [119] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/register`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'a225f616c75f6301', 'generated_at': 1784748593.7238436, 'attack': {'family': 'content_spoofing', 'method': 'POST', 'endpoint': 'https://taskdna.himitsu8.ai/register', 'parameter': 'input', 'payload_hash': None}, 'request': {'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/register', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/register'}, {'step': 'Send probe request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/register', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:119', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/register'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  POST \\\n  'https://taskdna.himitsu8.ai/register' \\\n  -d \\\n  'input='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/register"\nheaders = {}\ndata = {\n  "input": ""\n}\nresponse = requests.post(url, headers=headers, data=data)\nprint(response.text)', 'javascript': 'fetch(\'https://taskdna.himitsu8.ai/register\', {\n    method: \'POST\',\n    headers: {},\n    body: JSON.stringify({\n  "input": ""\n})\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error(\'Error:\', error));'}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/register` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [120] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/register`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '7cbd1a1e8c23c59b', 'generated_at': 1784748593.7238545, 'attack': {'family': 'security_misconfiguration', 'method': 'POST', 'endpoint': 'https://taskdna.himitsu8.ai/register', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/register', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/register'}, {'step': 'Send probe request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/register', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:120', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/register'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  POST \\\n  'https://taskdna.himitsu8.ai/register' \\\n  -d \\\n  'None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/register"\nheaders = {}\ndata = {\n  "null": ""\n}\nresponse = requests.post(url, headers=headers, data=data)\nprint(response.text)', 'javascript': 'fetch(\'https://taskdna.himitsu8.ai/register\', {\n    method: \'POST\',\n    headers: {},\n    body: JSON.stringify({\n  "null": ""\n})\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error(\'Error:\', error));'}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/register` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [121] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/register`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '595fc23c89f07759', 'generated_at': 1784748593.7238638, 'attack': {'family': 'ddos_protection_bypass', 'method': 'POST', 'endpoint': 'https://taskdna.himitsu8.ai/register', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/register', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/register'}, {'step': 'Send probe request', 'method': 'POST', 'url': 'https://taskdna.himitsu8.ai/register', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:121', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/register'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  POST \\\n  'https://taskdna.himitsu8.ai/register' \\\n  -d \\\n  'None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/register"\nheaders = {}\ndata = {\n  "null": ""\n}\nresponse = requests.post(url, headers=headers, data=data)\nprint(response.text)', 'javascript': 'fetch(\'https://taskdna.himitsu8.ai/register\', {\n    method: \'POST\',\n    headers: {},\n    body: JSON.stringify({\n  "null": ""\n})\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error(\'Error:\', error));'}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/register` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [122] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '82f2c70ce15a0484', 'generated_at': 1784748593.723874, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:122', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [123] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '6cebe60849282734', 'generated_at': 1784748593.7238832, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:123', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/4311c54f10a43081.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [124] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '7fc06d2d5b4e92a0', 'generated_at': 1784748593.7238927, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:124', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [125] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '304290373dda5153', 'generated_at': 1784748593.723903, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:125', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/b8829733795c6f34.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [126] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/${t}`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '52ea6c78bdeb8995', 'generated_at': 1784748593.7239134, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/${t}', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/${t}', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/${t}'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/${t}', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:126', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/${t}'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/${t}?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/${t}?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/${t}?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/${t}` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [127] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/${t}`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '84debe6e143e1843', 'generated_at': 1784748593.7239227, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/${t}', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/${t}', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/${t}'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/${t}', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:127', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/${t}'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/${t}?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/${t}?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/${t}?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/${t}` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [128] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/${e}`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'de5d50ba79af25e6', 'generated_at': 1784748593.7239347, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/${e}', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/${e}', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/${e}'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/${e}', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:128', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/${e}'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/${e}?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/${e}?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/${e}?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/${e}` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [129] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/${e}`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '6c011f6d5bc8cea4', 'generated_at': 1784748593.7239466, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/${e}', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/${e}', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/${e}'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/${e}', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:129', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/${e}'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/${e}?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/${e}?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/${e}?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/${e}` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [130] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/dashboard`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '1dd811d7d0479e78', 'generated_at': 1784748593.7239573, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/dashboard', 'parameter': 'id', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:130', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/dashboard'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/dashboard?id='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/dashboard?id="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/dashboard?id=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/dashboard` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [131] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/dashboard`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '2cf46484fcc18575', 'generated_at': 1784748593.7240496, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/dashboard', 'parameter': 'q', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:131', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/dashboard'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/dashboard?q='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/dashboard?q="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/dashboard?q=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/dashboard` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [132] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/dashboard`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'd793608d46053ebd', 'generated_at': 1784748593.7240796, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/dashboard', 'parameter': 'search', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:132', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/dashboard'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/dashboard?search='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/dashboard?search="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/dashboard?search=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/dashboard` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [133] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/dashboard`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '0563134e0fa4ed1c', 'generated_at': 1784748593.724093, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/dashboard', 'parameter': 'url', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:133', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/dashboard'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/dashboard?url='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/dashboard?url="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/dashboard?url=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/dashboard` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [134] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/dashboard`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '1ce25a684dee7d92', 'generated_at': 1784748593.7241051, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/dashboard', 'parameter': 'redirect', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:134', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/dashboard'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/dashboard?redirect='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/dashboard?redirect="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/dashboard?redirect=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/dashboard` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [135] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/dashboard`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'a779485350353dbd', 'generated_at': 1784748593.7241175, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/dashboard', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:135', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/dashboard'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/dashboard?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/dashboard?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/dashboard?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/dashboard` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [136] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/dashboard`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'b684328f83b197d4', 'generated_at': 1784748593.7241292, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/dashboard', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/dashboard', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:136', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/dashboard'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/dashboard?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/dashboard?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/dashboard?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/dashboard` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [137] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/none`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '1d3a183c3e06486f', 'generated_at': 1784748593.7241414, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/none', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/none', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/none'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/none', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:137', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/none'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/none?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/none?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/none?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/none` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [138] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/none`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '1ef399d4806d8b40', 'generated_at': 1784748593.7241523, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/none', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/none', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/none'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/none', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:138', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/none'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/none?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/none?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/none?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/none` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [139] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/auto`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '7e6c2e464a7cdbf0', 'generated_at': 1784748593.7241638, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/auto', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/auto', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/auto'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/auto', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:139', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/auto'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/auto?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/auto?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/auto?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/auto` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [140] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/auto`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '19b312dd76de3786', 'generated_at': 1784748593.7241762, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/auto', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/auto', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/auto'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/auto', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:140', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/auto'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/auto?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/auto?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/auto?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/auto` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [141] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '901555dbccd0b6ed', 'generated_at': 1784748593.7241871, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:141', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [142] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'f6fde1910a1d6509', 'generated_at': 1784748593.724198, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:142', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/ec1c77f24c644864.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [143] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '713172940d60de4a', 'generated_at': 1784748593.7242084, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'parameter': 'id', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:143', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?id='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?id="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?id=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [144] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '93987b77e006ea6c', 'generated_at': 1784748593.7242212, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'parameter': 'q', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:144', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?q='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?q="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?q=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [145] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '593905a7011d754e', 'generated_at': 1784748593.7242746, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'parameter': 'search', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:145', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?search='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?search="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?search=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [146] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '381ef424399e7bef', 'generated_at': 1784748593.7242873, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'parameter': 'url', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:146', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?url='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?url="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?url=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [147] content_spoofing

**Severity (scanner):** Medium

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'c01a888dcded0de7', 'generated_at': 1784748593.7242982, 'attack': {'family': 'content_spoofing', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'parameter': 'redirect', 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.85, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:147', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?redirect='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?redirect="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?redirect=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [148] security_misconfiguration

**Severity (scanner):** None

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js`

### Description
_No description._

### Evidence (truncated)
```
{'issue': 'missing_security_headers', 'missing_headers': ['X-Content-Type-Options', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'], 'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': '9cc1876a2ce6aca7', 'generated_at': 1784748593.7243092, 'attack': {'family': 'security_misconfiguration', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.9, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:148', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---

## [149] ddos_protection_bypass

**Severity (scanner):** Critical

### Affected asset
`https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js`

### Description
_No description._

### Evidence (truncated)
```
{'attack_proof': {'schema_version': 'attack-proof/v1', 'proof_id': 'bd83ba1499d7ced1', 'generated_at': 1784748593.724322, 'attack': {'family': 'ddos_protection_bypass', 'method': 'GET', 'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'parameter': None, 'payload_hash': None}, 'request': {'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'headers': {}, 'body_sample': ''}, 'response': {'status_code': None, 'headers': {}, 'body_sample': '', 'elapsed_time': None}, 'baseline_diff': {'available': False, 'reason': 'baseline not captured'}, 'replay_steps': [{'step': 'Send baseline request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js'}, {'step': 'Send probe request', 'method': 'GET', 'url': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js', 'payload_sample': ''}, {'step': 'Compare response', 'checks': ['status', 'body diff', 'reflection/error/timing markers']}], 'confidence': {'score': 0.75, 'reason': 'Matched scanner validation evidence.'}, 'attack_chain': [], 'safety': {'airgapped': True, 'destructive_actions': False, 'public_exploit_execution': 'blocked_by_default'}}}
```

### Workbench / PoC hints
```json
{'finding_ref': 'scan_1784742570959:149', 'template_key': 'default', 'poc_type': 'manual', 'title': 'Generic finding follow-up', 'description': None, 'payload': 'Review scanner evidence, reproduce manually, and attach request/response pairs to the report.', 'notes': 'Map to CWE and program severity guidelines.', 'context': {'endpoint': 'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js'}, 'unresolved_template_vars': [], 'payload_complete': True, 'http_poc': {'curl': "curl \\\n  -X \\\n  GET \\\n  'https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?None='", 'python': 'import requests\n\nurl = "https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?None="\nheaders = {}\n\nresponse = requests.get(url, headers=headers)\nprint(response.text)', 'javascript': "fetch('https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js?None=', {\n    method: 'GET',\n    headers: {}\n})\n.then(response => response.text())\n.then(data => console.log(data))\n.catch(error => console.error('Error:', error));"}}
```

### Steps to reproduce
1. Ensure you are in program scope and have authorization.
2. Interact with `https://taskdna.himitsu8.ai/_next/static/chunks/45a66621248f6095.js` as described in scanner output.
3. Confirm behavior matches the evidence above.

### Impact
Depends on program rules; treat as a candidate until manually confirmed.

---
