"""Offline, evidence-first AI/ML source assurance scanner.

It never executes submitted code or loads model artifacts.
"""
from __future__ import annotations
import io, re, zipfile
from typing import Any, Dict, List

FRAMEWORKS={"PyTorch":r"\b(torch|pytorch)\b","TensorFlow":r"\btensorflow\b","Keras":r"\bkeras\b","Transformers":r"\b(transformers|huggingface_hub)\b","LangChain":r"\blangchain\b","LlamaIndex":r"\bllama_index\b","scikit-learn":r"\b(scikit-learn|sklearn)\b","ONNX":r"\bonnx(runtime)?\b","OpenAI SDK":r"\bopenai\b"}
RULES=[
 ("AI-LOAD-001",r"pickle\.load|joblib\.load","Unsafe deserialization", "high", "OWASP ML: model serialization", "Use signed SafeTensors or a restricted loader."),
 ("AI-LOAD-002",r"torch\.load\(","PyTorch model loading requires review", "medium", "OWASP ML: supply chain", "Use weights_only=True where supported and verify an artifact hash."),
 ("AI-SUPPLY-001",r"from_pretrained\(","Remote model download requires provenance", "medium", "OWASP LLM: supply chain", "Pin revision, validate SHA-256/signature, and use an approved registry."),
 ("AI-PROMPT-001",r"(eval|exec)\s*\(.*(response|output|completion)","Model output may be executed", "critical", "OWASP LLM01", "Never execute model output; use a strict allow-list parser."),
 ("AI-TOOL-001",r"(subprocess|os\.system|shell=True)","Potential untrusted agent tool execution", "high", "OWASP LLM08", "Use allow-listed tools, approval gates, and parameter validation."),
 ("AI-DATA-001",r"(email|phone|ssn|passport|api[_-]?key|secret)","Potential PII or secret handling", "medium", "NIST AI RMF: data governance", "Classify, redact and retain only approved data."),
]
MAX_FILES=5000
MAX_TOTAL_UNCOMPRESSED_BYTES=200_000_000

class AIMLAssuranceEngine:
 def analyze_zip(self, data: bytes) -> Dict[str,Any]:
  files={}; findings=[]; frameworks=set(); governance={"model_card":False,"owner":False,"intended_use":False,"evaluation":False,"drift":False,"human_approval":False,"retention":False}
  scanned=0; total_bytes=0
  with zipfile.ZipFile(io.BytesIO(data)) as z:
   for name in z.namelist():
    info=z.getinfo(name)
    if info.file_size>2_000_000 or name.endswith("/"): continue
    if scanned>=MAX_FILES: break
    total_bytes+=info.file_size
    if total_bytes>MAX_TOTAL_UNCOMPRESSED_BYTES: break
    scanned+=1
    try: text=z.read(name).decode("utf-8",errors="ignore")
    except Exception: continue
    files[name]=text
    low=text.lower()
    for framework, pattern in FRAMEWORKS.items():
     if re.search(pattern,low): frameworks.add(framework)
    for rid,pattern,title,severity,mapping,remediation in RULES:
     if re.search(pattern,text,re.I): findings.append({"rule_id":rid,"title":title,"severity":severity,"file":name,"mapping":{"owasp_or_nist":mapping,"mitre_atlas":"AML.T0043"},"remediation":remediation})
    for k,words in {"model_card":["model card"],"owner":["model_owner","model owner"],"intended_use":["intended use"],"evaluation":["evaluation dataset","f1_score","accuracy"],"drift":["drift"],"human_approval":["human approval","human_in_the_loop"],"retention":["retention","redact"]}.items(): governance[k]|=any(w in low for w in words)
  for key,ok in governance.items():
   if not ok: findings.append({"rule_id":"AI-GOV-"+key.upper(),"title":f"Missing AI governance evidence: {key.replace('_',' ')}","severity":"medium","mapping":{"nist_ai_rmf":"GOVERN/MAP/MEASURE/MANAGE","owasp_llm":"governance"},"remediation":f"Document and test {key.replace('_',' ')} in the model release record."})
  return {"frameworks":sorted(frameworks),"findings":findings,"governance":governance,"standards":["OWASP LLM Top 10","OWASP ML Security","NIST AI RMF","MITRE ATLAS","MITRE ATT&CK"],"safe_analysis":True}
