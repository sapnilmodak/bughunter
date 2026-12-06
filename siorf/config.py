"""
Configuration Management

Manages SIORF configuration with support for environment variables,
config files, and intelligent defaults. Zero hardcoded values.
"""

import os
from typing import Optional, Dict, Any
from pathlib import Path


class Config:
    """
    Configuration manager for SIORF.
    
    Supports environment variables, config files, and intelligent defaults.
    All values are adaptive - no hardcoded configurations.
    """
    
    def __init__(self, config_file: Optional[str] = None):
        """
        Initialize configuration.
        
        Args:
            config_file: Optional path to config file
        """
        self.config: Dict[str, Any] = {}
        self._load_defaults()
        
        if config_file:
            self._load_file(config_file)
        
        self._load_environment()
        
        # Validate production configuration
        self._validate_production_config()
    
    def _load_defaults(self) -> None:
        """Load intelligent default configurations (all adaptive)."""
        import secrets
        
        # Dummy password hash - required in production, auto-generated in development
        environment = os.getenv("ENVIRONMENT", "development")
        is_production = environment == "production"
        dummy_hash = os.getenv("SIORF_DUMMY_PASSWORD_HASH")
        
        if not dummy_hash:
            if is_production:
                # In production, require env var
                raise ValueError(
                    "SIORF_DUMMY_PASSWORD_HASH environment variable is required in production. "
                    "Set it to a secure random hex string (e.g., 64 characters)."
                )
            else:
                # In development, auto-generate
                dummy_hash = secrets.token_hex(32)
        
        # Load content spoofing test texts from env var
        content_spoofing_test_texts_str = os.getenv("SIORF_CONTENT_SPOOFING_TEST_TEXTS", "")
        content_spoofing_test_texts = (
            [text.strip() for text in content_spoofing_test_texts_str.split(",") if text.strip()]
            if content_spoofing_test_texts_str
            else ["TEST", "INJECTION", "PAYLOAD"]  # Minimal default fallback
        )
        
        # Load dev CORS origins
        dev_cors_origins_str = os.getenv("ANAVESHAK_DEV_CORS_ORIGINS", "")
        dev_cors_origins = [origin.strip() for origin in dev_cors_origins_str.split(",") if origin.strip()] if dev_cors_origins_str else []
        
        self.config = {
            # Controller settings
            "controller": {
                "worker_pool_size": "auto",
                "max_concurrent": "auto",
                "checkpoint_interval": "adaptive"
            },
            
            # Rate limiting
            "rate_limiter": {
                "default_rps": "adaptive",
                "default_burst": "adaptive",
                "adaptive": True,
                "min_rps": 0.1,
                "max_rps": "unlimited"
            },
            
            # Session management
            "session": {
                "cookie_jar": True,
                "auto_auth": "adaptive",
                "session_timeout": "adaptive"
            },
            
            # Job queue
            "job_queue": {
                "max_retries": "adaptive",
                "retry_delay": "adaptive",
                "concurrency": "auto"
            },
            
            # Discovery
            "discovery": {
                "max_depth": "unlimited",
                "max_pages": "unlimited",
                "politeness_delay": "adaptive",
                "fallback_endpoints": True,
                "endpoint_inference": True,
                "selenium_enabled": False,  # Optional JS execution
                "browser_crawl": {
                    # Real headless-browser (Playwright) crawling for
                    # JS-rendered SPA routes an HTTP-only crawler can't see.
                    # Off by default - same opt-in convention as
                    # attack_engine.dom_verification, requires
                    # `playwright install chromium` to have been run.
                    "enabled": os.getenv("SIORF_BROWSER_CRAWL_ENABLED", "false").lower() == "true",
                    "headless": os.getenv("SIORF_BROWSER_CRAWL_HEADLESS", "true").lower() == "true",
                    "timeout_ms": int(os.getenv("SIORF_BROWSER_CRAWL_TIMEOUT_MS", "15000")),
                    # Browser rendering is far more expensive per-page than
                    # an HTTP fetch, so this cap is deliberately its own
                    # (lower) knob rather than reusing max_pages/max_depth
                    # above, which assume cheap HTTP requests.
                    "max_pages": int(os.getenv("SIORF_BROWSER_CRAWL_MAX_PAGES", "40")),
                    "max_depth": int(os.getenv("SIORF_BROWSER_CRAWL_MAX_DEPTH", "3")),
                    "avoid_logout_patterns": os.getenv("SIORF_BROWSER_CRAWL_AVOID_LOGOUT", "true").lower() == "true",
                    "block_destructive_methods": os.getenv("SIORF_BROWSER_CRAWL_BLOCK_DESTRUCTIVE", "true").lower() == "true",
                },
            },
            
            # Attack engine
            "attack_engine": {
                "max_iterations": "dynamic",
                "mutation_depth": "unlimited",
                "payload_diversity": "high",
                "payloads_file": os.getenv("SIORF_PAYLOADS_FILE", None),
                "test_ips": [],  # Will be loaded from env or generated dynamically
                "max_payloads": None,  # None = unlimited
                "max_fuzz_inputs": None,  # None = unlimited
                "dom_verification": {
                    # Real headless-browser (Playwright) confirmation of
                    # reflected XSS via the alert/confirm/prompt dialog
                    # signal. On by default: it only ever re-navigates to a
                    # URL/request that already passed the existing
                    # reflection+indicator heuristic (a confirmation step on
                    # a request already sent, not a new probe), never
                    # raises, and degrades cleanly to heuristic-only
                    # confidence if `playwright install chromium` hasn't
                    # been run (DOMXSSVerifier.available gates on the
                    # import). Set SIORF_XSS_DOM_VERIFICATION_ENABLED=false
                    # to disable if Playwright/Chromium can't be provisioned
                    # in a given deployment and the added per-finding
                    # latency isn't wanted even in heuristic-only fallback.
                    "enabled": os.getenv("SIORF_XSS_DOM_VERIFICATION_ENABLED", "true").lower() == "true",
                    "timeout_ms": int(os.getenv("SIORF_XSS_DOM_VERIFICATION_TIMEOUT_MS", "8000")),
                },
                "payloads": {
                    "content_spoofing": {
                        # Payloads are now generated dynamically, not hardcoded
                        "confidence_scores": {
                            "html_injection": 0.9,
                            "css_injection": 0.85,
                            "meta_injection": 0.8
                        },
                        "test_texts": content_spoofing_test_texts
                    }
                }
            },
            
            # Attack configuration (bounded by default for responsive production scans)
            "attack": {
                "max_endpoints": int(os.getenv("SIORF_ATTACK_MAX_ENDPOINTS", "25")),
                "max_parameters": int(os.getenv("SIORF_ATTACK_MAX_PARAMETERS", "5")),
                "max_yaml_tests": int(os.getenv("SIORF_ATTACK_MAX_YAML_TESTS", "20")),
                # Applied instead of the defaults above when the scan's
                # profile has scan_profile.deep == True and the caller
                # hasn't set an explicit override (see orchestrator
                # _run_attacks: deep-profile coverage bump).
                "max_endpoints_deep": int(os.getenv("SIORF_ATTACK_MAX_ENDPOINTS_DEEP", "150")),
                "max_parameters_deep": int(os.getenv("SIORF_ATTACK_MAX_PARAMETERS_DEEP", "15")),
                "max_yaml_tests_deep": int(os.getenv("SIORF_ATTACK_MAX_YAML_TESTS_DEEP", "100")),
                "intelligent_prioritization": True,
                "continuous_queue_enabled": os.getenv("SIORF_CONTINUOUS_QUEUE_ENABLED", "true").lower() == "true",
                "continuous_queue_max_depth": int(os.getenv("SIORF_CONTINUOUS_QUEUE_MAX_DEPTH", "3")),
                "continuous_queue_max_new_endpoints": int(os.getenv("SIORF_CONTINUOUS_QUEUE_MAX_NEW_ENDPOINTS", "200")),
                "continuous_queue_new_endpoint_limit": int(os.getenv("SIORF_CONTINUOUS_QUEUE_NEW_ENDPOINT_LIMIT", "25")),
                "ssrf_simulation_enabled": os.getenv("SIORF_SSRF_SIMULATION_ENABLED", "true").lower() == "true",
                "ssrf_simulation_canary": os.getenv("SIORF_SSRF_SIMULATION_CANARY", "http://127.0.0.1:1/siorf-ssrf-simulation"),
            },

            # External SIORF-compatible YAML rulepacks. Sync is opt-in so
            # air-gapped deployments stay deterministic by default.
            "rulepacks": {
                "sync_enabled": os.getenv("SIORF_RULEPACK_SYNC_ENABLED", "false").lower() == "true",
                "auto_sync": os.getenv("SIORF_RULEPACK_AUTO_SYNC", "false").lower() == "true",
                "git_urls": [
                    item.strip()
                    for item in os.getenv("SIORF_RULEPACK_GIT_URLS", "").split(",")
                    if item.strip()
                ],
                "root_dir": os.getenv("SIORF_RULEPACK_ROOT", "storage/rulepacks"),
                "active_dir": os.getenv("SIORF_RULEPACK_ACTIVE_DIR", "storage/rulepacks/active"),
                "git_timeout_seconds": int(os.getenv("SIORF_RULEPACK_GIT_TIMEOUT_SECONDS", "180")),
            },
            
            # Limitless mutator configuration
            "limitless": {
                "enabled": True,
                "strategy": "intelligent-evolution",
                "diversity": "high",
                "noise_injection": True,
                "intelligent_evolution_enabled": True,
                "polyglot_enabled": True,
                "context_aware_enabled": True,
                "ml_prioritization": True,
                "streaming_mutations": True,
                "mutation_caching": True,
                "adaptive_depth": True,
                "lazy_generation": True,
                "batch_size": 1000,
                "max_memory_mutations": 100000,
                "progress_tracking": True,
                "adaptive_stopping": True,
                "stop_on_no_progress": 100,
                "max_mutation_depth": "unlimited",
                "max_payload_length": 4096,
                "max_unique_mutations": 100000,
                "memory_optimization": "lru",
                "effectiveness_tracking": True,
                "cache_size": 10000
            },
            
            # Detection
            "detection": {
                "baseline_samples": "dynamic",
                "min_confidence": float(os.getenv("SIORF_MIN_CONFIDENCE", "0.6")),
                "required_metrics": int(os.getenv("SIORF_REQUIRED_METRICS", "1")),
                "allow_single_high_confidence": os.getenv("SIORF_ALLOW_SINGLE_HIGH_CONFIDENCE", "true").lower() == "true",
                "single_signal_confidence": float(os.getenv("SIORF_SINGLE_SIGNAL_CONFIDENCE", "0.75")),
                "unknown_metric_weight": float(os.getenv("SIORF_UNKNOWN_METRIC_WEIGHT", "0.2")),
                "adaptive_thresholds": True,
                "confidence_defaults": {
                    "disabled": 0.0,
                    "default": 0.5,
                    "min": 0.7,
                    "high": 0.8,
                    "very_high": 0.9,
                    "llm_confidence": float(os.getenv("SIORF_LLM_CONFIDENCE", "0.8")),
                    "heuristic_boost": 0.2
                }
            },

            # Exploitation / PoC generation. PoCs are generated during scans;
            # live-replay verification runs by default now that every scan
            # target is already gated behind authorized_targets before any
            # attack traffic is sent - verification is just one more request
            # against a target that's already being actively attacked, not a
            # new category of risk, so there is no reason to leave real
            # findings unconfirmed by default.
            "exploitation": {
                "verify_generated_pocs": os.getenv("SIORF_VERIFY_GENERATED_POCS", "true").lower() == "true",
                "verification_timeout_seconds": float(os.getenv("SIORF_POC_VERIFICATION_TIMEOUT_SECONDS", "15")),
                # Deep exploitation (siorf/exploitation/deep_exploiter.py) - once
                # a PoC is live-replay CONFIRMED on an authorized target, go one
                # step past "yes this is exploitable" into "here is what it
                # actually exposes" (e.g. run one bounded, read-only extraction
                # query for a confirmed SQLi, echo back a benign command-execution
                # signal for a confirmed command injection). Requires BOTH an
                # authorized target and an already-confirmed PoC - never runs
                # against an unconfirmed finding or an unauthorized target.
                "deep_exploitation_enabled": os.getenv("SIORF_DEEP_EXPLOITATION_ENABLED", "true").lower() == "true",
                "deep_exploitation_timeout_seconds": float(os.getenv("SIORF_DEEP_EXPLOITATION_TIMEOUT_SECONDS", "15")),
                # Cross-finding chain planning (siorf/exploitation/chain_planner.py) -
                # pure reasoning over already-produced findings, no network
                # requests, so it's on by default unlike live-replay verification.
                "chain_planning_enabled": os.getenv("SIORF_CHAIN_PLANNING_ENABLED", "true").lower() == "true",
                "chain_planning_min_edge_confidence": float(os.getenv("SIORF_CHAIN_PLANNING_MIN_CONFIDENCE", "0.4")),
                "chain_planning_max_chains": int(os.getenv("SIORF_CHAIN_PLANNING_MAX_CHAINS", "25")),
            },

            "exploitdb": {
                "auto_sync": os.getenv("EXPLOITDB_AUTO_SYNC", "false").lower() in {"1", "true", "yes"},
                "max_entries": (
                    int(os.getenv("EXPLOITDB_SYNC_MAX_ENTRIES"))
                    if os.getenv("EXPLOITDB_SYNC_MAX_ENTRIES")
                    else None
                ),
                # Separate from auto_sync above (which runs once per scan
                # job that opts in). This runs ExploitDBSync.sync() on a
                # fixed wall-clock interval independent of scan activity -
                # see exploitation/exploitdb_sync_loop.py. Off by default;
                # still subject to EXPLOITDB_SYNC_ENABLED as the underlying
                # kill switch either way.
                "scheduled_sync": {
                    "enabled": os.getenv("SIORF_EXPLOITDB_SCHEDULED_SYNC_ENABLED", "false").lower() == "true",
                    "interval_seconds": float(os.getenv("SIORF_EXPLOITDB_SCHEDULED_SYNC_INTERVAL", "86400")),
                },
            },

            # Out-of-band callback infrastructure for blind SSRF/XXE/OOB-RCE
            # detection. Off by default - enabling the HTTP listener needs
            # its port reachable from the target; enabling the DNS listener
            # additionally needs the operator to delegate a sub-domain they
            # control to this instance for the engagement (this scanner
            # cannot arrange DNS delegation itself).
            "oob": {
                "live_listeners_enabled": os.getenv("SIORF_OOB_LIVE_LISTENERS_ENABLED", "false").lower() == "true",
                "http_bind_host": os.getenv("SIORF_OOB_HTTP_HOST", "0.0.0.0"),
                "http_bind_port": int(os.getenv("SIORF_OOB_HTTP_PORT", "8888")),
                "dns_bind_host": os.getenv("SIORF_OOB_DNS_HOST", "0.0.0.0"),
                "dns_bind_port": int(os.getenv("SIORF_OOB_DNS_PORT", "15353")),
                "dns_suffix": os.getenv("SIORF_OOB_DNS_SUFFIX", "oob.local"),
                "dns_answer_ip": os.getenv("SIORF_OOB_DNS_ANSWER_IP", "127.0.0.1"),
                "smtp_bind_host": os.getenv("SIORF_OOB_SMTP_HOST", "0.0.0.0"),
                "smtp_bind_port": int(os.getenv("SIORF_OOB_SMTP_PORT", "2525")),
                "ldap_bind_host": os.getenv("SIORF_OOB_LDAP_HOST", "0.0.0.0"),
                "ldap_bind_port": int(os.getenv("SIORF_OOB_LDAP_PORT", "3890")),
                "storage_path": os.getenv("SIORF_OOB_STORAGE_PATH", "storage/oob_collaborator.jsonl"),
            },

            # Interactsh-compatible OOB client (siorf/attack_engine/
            # interactsh_client.py) - unlike the self-hosted "oob" listener
            # pair above, this genuinely requires outbound internet access
            # to a public or self-hosted Interactsh server, so it stays
            # empty/off by default rather than pointing at a public pool
            # implicitly.
            "interactsh": {
                "server_url": os.getenv("SIORF_INTERACTSH_SERVER_URL", ""),
            },

            "feed_intel": {
                "sync_enabled": os.getenv("SIORF_FEED_INTEL_SYNC_ENABLED", "false").lower() == "true",
                "auto_sync": os.getenv("SIORF_FEED_INTEL_AUTO_SYNC", "false").lower() == "true",
                "root_dir": os.getenv("SIORF_FEED_INTEL_ROOT", "storage/intel_feeds"),
                "normalized_path": os.getenv(
                    "SIORF_FEED_INTEL_NORMALIZED_PATH",
                    "storage/intel_feeds/normalized/vulnerability_intel.json",
                ),
                "timeout_seconds": float(os.getenv("SIORF_FEED_INTEL_TIMEOUT_SECONDS", "120")),
                "max_records": int(os.getenv("SIORF_FEED_INTEL_MAX_RECORDS", "50000")),
                "custom_json_urls": [
                    item.strip()
                    for item in os.getenv("SIORF_FEED_CUSTOM_JSON_URLS", "").split(",")
                    if item.strip()
                ],
                "sources": {
                    "cisa_kev": {
                        "enabled": os.getenv("SIORF_FEED_CISA_KEV_ENABLED", "true").lower() == "true",
                    },
                    "nvd_recent": {
                        "enabled": os.getenv("SIORF_FEED_NVD_RECENT_ENABLED", "false").lower() == "true",
                    },
                    "osv_all": {
                        "enabled": os.getenv("SIORF_FEED_OSV_ALL_ENABLED", "false").lower() == "true",
                    },
                },
            },
            
            # Plan entitlements (siorf/billing/entitlements.py). Off by default: when on, scan
            # creation needs the workspace's module pack and quota; platform admins are exempt.
            "billing": {
                "enforcement_enabled": os.getenv("SIORF_BILLING_ENFORCEMENT_ENABLED", "false").strip().lower()
                in ("1", "true", "yes", "on"),
                # Scan quota given to an active subscription that has none yet ("unlimited" for no limit).
                "default_max_scans": None
                if os.getenv("SIORF_BILLING_DEFAULT_MAX_SCANS", "").strip().lower() == "unlimited"
                else int(os.getenv("SIORF_BILLING_DEFAULT_MAX_SCANS", "").strip() or "100"),
            },

            # Logging
            "logging": {
                "level": os.getenv("SIORF_LOG_LEVEL", "INFO"),
                "file": os.getenv("SIORF_LOG_FILE", None),
                "console": True
            },
            
            # Storage
            "storage": {
                "database_path": os.getenv("SIORF_DB_PATH", "siorf.db"),
                "cache_enabled": True,
                "cache_size": "adaptive"
            },
            
            # Web server
            "web": {
                "host": os.getenv("SIORF_HOST", "0.0.0.0"),
                "port": int(os.getenv("SIORF_PORT", "8000")),
                "cors_origins": ["*"],
                "dev_cors_origins": dev_cors_origins,
                "reload": os.getenv("SIORF_RELOAD", "false").lower() == "true"
            },
            
            # API configuration
            "api": {
                "version": os.getenv("SIORF_VERSION", "1.0.0"),
                "anonymous_access": os.getenv("SIORF_ANONYMOUS_ACCESS", "false").lower() == "true",
                "dev_user_enabled": os.getenv("ANAVESHAK_ENABLE_DEV_USER", os.getenv("SIORF_ENABLE_DEV_USER", "false")).lower() == "true",
                "dev_user_id": os.getenv("ANAVESHAK_DEV_USER_ID", os.getenv("SIORF_DEV_USER_ID", None)),
                "dev_username": os.getenv("ANAVESHAK_DEV_USERNAME", os.getenv("SIORF_DEV_USERNAME", None)),
                "dummy_password_hash": dummy_hash  # None in production, auto-generated in development
            },
            
            # ML Pattern Recognition
            "ml": {
                "enabled": True,
                "model_path": os.getenv("SIORF_ML_MODEL_PATH", "models/ml_model.pkl"),
                "retrain_interval": int(os.getenv("SIORF_ML_RETRAIN_INTERVAL", "86400")),  # 24 hours
                "anomaly_threshold": float(os.getenv("SIORF_ML_ANOMALY_THRESHOLD", "0.7")),
                "learning_rate": float(os.getenv("SIORF_ML_LEARNING_RATE", "0.1")),
                "auto_train": {
                    "enabled": os.getenv("SIORF_ML_AUTO_TRAIN_ENABLED", "true").lower() == "true",
                    "min_training_samples": int(os.getenv("SIORF_ML_MIN_TRAINING_SAMPLES", "100")),
                    "scan_lookback": int(os.getenv("SIORF_ML_SCAN_LOOKBACK", "500")),
                },
                "local_llm": {
                    "enabled": os.getenv("SIORF_LOCAL_LLM_ENABLED", "true").lower() == "true",
                    "provider": os.getenv("SIORF_LOCAL_LLM_PROVIDER", "ollama"),
                    "base_url": os.getenv("SIORF_LOCAL_LLM_BASE_URL", "http://localhost:11434").rstrip("/"),
                    "model": os.getenv("SIORF_LOCAL_LLM_MODEL", "qwen2.5-coder:7b"),
                    "cpu_only": os.getenv("SIORF_LOCAL_LLM_CPU_ONLY", "true").lower() == "true",
                    "quantization": os.getenv("SIORF_LOCAL_LLM_QUANTIZATION", "q4_K_M"),
                    "timeout": float(os.getenv("SIORF_LOCAL_LLM_TIMEOUT", "60.0")),
                    "context_tokens": int(os.getenv("SIORF_LOCAL_LLM_CONTEXT_TOKENS", "4096")),
                    "max_tokens": int(os.getenv("SIORF_LOCAL_LLM_MAX_TOKENS", "900")),
                    "temperature": float(os.getenv("SIORF_LOCAL_LLM_TEMPERATURE", "0.1")),
                },
                # AI-assisted payload generation for attack_engine modules
                # (SQLi/XSS/CSRF/etc.) - additive to PayloadGenerator's
                # deterministic output, never a replacement. Disabled by
                # default: this generates payloads that get fired
                # automatically (no manual approval step, unlike PoC
                # execution) against whatever authorized_targets/scope the
                # scan is already gated on, so it is opt-in per deployment.
                "ai_fuzzing": {
                    "enabled": os.getenv("SIORF_AI_FUZZING_ENABLED", "false").lower() == "true",
                    "backend": os.getenv("SIORF_AI_FUZZING_BACKEND", "ollama"),
                    "max_payloads": int(os.getenv("SIORF_AI_FUZZING_MAX_PAYLOADS", "6")),
                    "timeout": float(os.getenv("SIORF_AI_FUZZING_TIMEOUT", "30.0")),
                    # Scan-wide cap on total AI generation calls across every
                    # engine (SQLi/XSS/ExploitDB-guided/etc combined) - see
                    # attack_engine.ai_payload_generator.AIFuzzingBudget.
                    "max_calls_per_scan": int(os.getenv("SIORF_AI_FUZZING_MAX_CALLS_PER_SCAN", "200")),
                    "ollama_base_url": os.getenv("SIORF_LOCAL_LLM_BASE_URL", "http://localhost:11434").rstrip("/"),
                    "ollama_model": os.getenv("SIORF_LOCAL_LLM_MODEL", "qwen2.5-coder:7b"),
                    "openrouter_api_key": os.getenv("OPENROUTER_API_KEY", ""),
                    "openrouter_model": os.getenv("OPENROUTER_MODEL", "qwen/qwen-2.5-coder-32b-instruct"),
                    "openrouter_base_url": os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"),
                },
                # GenAI auto-remediation (siorf/remediation/code_fixer.py) -
                # generates a corrected file version for one finding and
                # proposes it as a GitHub pull request (never auto-merged).
                # Disabled by default: this is one of the most consequential
                # actions in the system (writes a branch/PR to the
                # operator's real repository) and separately requires
                # AUTO_REMEDIATION_PR_ENABLED + the auto_remediation:create
                # RBAC permission (ADMIN-only, not granted to OPERATOR).
                "auto_remediation": {
                    "enabled": os.getenv("SIORF_AUTO_REMEDIATION_ENABLED", "false").lower() == "true",
                    "backend": os.getenv("SIORF_AUTO_REMEDIATION_BACKEND", "ollama"),
                    "timeout": float(os.getenv("SIORF_AUTO_REMEDIATION_TIMEOUT", "90.0")),
                    "max_output_tokens": int(os.getenv("SIORF_AUTO_REMEDIATION_MAX_OUTPUT_TOKENS", "4000")),
                    "ollama_base_url": os.getenv("SIORF_LOCAL_LLM_BASE_URL", "http://localhost:11434").rstrip("/"),
                    "ollama_model": os.getenv("SIORF_LOCAL_LLM_MODEL", "qwen2.5-coder:7b"),
                    "openrouter_api_key": os.getenv("OPENROUTER_API_KEY", ""),
                    "openrouter_model": os.getenv("OPENROUTER_MODEL", "qwen/qwen-2.5-coder-32b-instruct"),
                    "openrouter_base_url": os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"),
                }
            },

            # Reporting (includes optional triage scoring, which folds in
            # the airgapped local LLM as a second opinion on ambiguous
            # findings - mirrors ml.local_llm.enabled so there's one switch)
            "reporting": {
                "triage": {
                    "enabled": os.getenv("SIORF_TRIAGE_ENABLED", "true").lower() == "true",
                    "llm_enabled": os.getenv(
                        "SIORF_TRIAGE_LLM_ENABLED",
                        os.getenv("SIORF_LOCAL_LLM_ENABLED", "true"),
                    ).lower() == "true",
                    "llm_ambiguous_band_low": float(os.getenv("SIORF_TRIAGE_LLM_BAND_LOW", "0.4")),
                    "llm_ambiguous_band_high": float(os.getenv("SIORF_TRIAGE_LLM_BAND_HIGH", "0.75")),
                }
            },

            # Real-Time Intelligence
            "realtime": {
                "monitoring_enabled": True,
                "monitoring_interval": int(os.getenv("SIORF_REALTIME_INTERVAL", "3600")),  # 1 hour
                "change_threshold": float(os.getenv("SIORF_REALTIME_CHANGE_THRESHOLD", "0.1")),  # 10%
                "max_history": int(os.getenv("SIORF_REALTIME_MAX_HISTORY", "1000")),
                "max_snapshots": int(os.getenv("SIORF_REALTIME_MAX_SNAPSHOTS", "100"))
            },
            
            # Extensions Ecosystem
            "extensions": {
                "enabled": True,
                "plugin_directory": os.getenv("SIORF_PLUGIN_DIR", "plugins"),
                # Space/comma separated SHA-256 hashes. When set, only these plugin files are executed.
                "sha256_allowlist": os.getenv("SIORF_PLUGIN_SHA256_ALLOWLIST") or None,
                "api_enabled": True,
                "marketplace_url": os.getenv("SIORF_MARKETPLACE_URL", None)
            },
            
            # Resource Manager
            "resource_manager": {
                "memory_warning_threshold": float(os.getenv("SIORF_MEMORY_WARNING", "0.75")),
                "memory_critical_threshold": float(os.getenv("SIORF_MEMORY_CRITICAL", "0.90")),
                "cpu_warning_threshold": float(os.getenv("SIORF_CPU_WARNING", "0.80")),
                "cpu_critical_threshold": float(os.getenv("SIORF_CPU_CRITICAL", "0.95")),
                "max_scan_duration": int(os.getenv("SIORF_MAX_SCAN_DURATION", "86400")) if os.getenv("SIORF_MAX_SCAN_DURATION") else None,  # 24 hours or unlimited
                "max_task_duration": int(os.getenv("SIORF_MAX_TASK_DURATION", "300")),  # 5 minutes
                "max_queue_size": int(os.getenv("SIORF_MAX_QUEUE_SIZE", "0")) if os.getenv("SIORF_MAX_QUEUE_SIZE") else None,  # 0 = unlimited
                "priority_threshold": float(os.getenv("SIORF_PRIORITY_THRESHOLD", "0.5"))
            },
            
            # Web scans (orchestrator / scan service)
            "scans": {
                "max_concurrent_per_target": int(os.getenv("SIORF_MAX_CONCURRENT_SCANS_PER_TARGET", "1")),
            },

            # Timeouts
            "timeouts": {
                "request": float(os.getenv("SIORF_REQUEST_TIMEOUT", "30.0")),
                "scan": float(os.getenv("SIORF_SCAN_TIMEOUT", "10.0")),
                "worker": float(os.getenv("SIORF_WORKER_TIMEOUT", "300.0")),
                "database": float(os.getenv("SIORF_DATABASE_TIMEOUT", "60.0")),
                "database_command": float(os.getenv("SIORF_DATABASE_COMMAND_TIMEOUT", "60.0")),
                "http_client": float(os.getenv("SIORF_HTTP_CLIENT_TIMEOUT", "30.0")),
                "circuit_breaker": float(os.getenv("SIORF_CIRCUIT_BREAKER_TIMEOUT", "60.0"))
            },
            
            # Binary Analysis
            "binary_analysis": {
                "enabled": os.getenv("SIORF_BINARY_ANALYSIS_ENABLED", "true").lower() == "true",
                "profile": os.getenv("SIORF_BINARY_ANALYSIS_PROFILE", "deep"),
                # Real execution in a hardened container (siorf/binary_analysis/sandbox).
                # Needs a Docker daemon reachable from the API and the image built from
                # docker/binary-sandbox/Dockerfile. When the API itself runs in a container,
                # SIORF_SANDBOX_HOST_WORK_ROOT must be the host path of SIORF_SANDBOX_WORK_ROOT.
                "sandbox": {
                    "image": os.getenv("SIORF_SANDBOX_IMAGE", "siorf/binary-sandbox:1"),
                    "work_root": os.getenv("SIORF_SANDBOX_WORK_ROOT", ""),
                    "host_work_root": os.getenv("SIORF_SANDBOX_HOST_WORK_ROOT", ""),
                    "memory": os.getenv("SIORF_SANDBOX_MEMORY", "1g"),
                    "cpus": os.getenv("SIORF_SANDBOX_CPUS", "1"),
                    "pids_limit": int(os.getenv("SIORF_SANDBOX_PIDS_LIMIT", "256")),
                    "exec_timeout_ms": int(os.getenv("SIORF_SANDBOX_EXEC_TIMEOUT_MS", "2000")),
                    "max_crashes_replayed": int(os.getenv("SIORF_SANDBOX_MAX_CRASHES_REPLAYED", "50")),
                },
                "recursive_unpacking": {
                    "enabled": os.getenv("SIORF_BINARY_ANALYSIS_RECURSIVE_UNPACK", "true").lower() == "true",
                    "max_depth": int(os.getenv("SIORF_BINARY_ANALYSIS_MAX_DEPTH", "3")),
                    "max_children": int(os.getenv("SIORF_BINARY_ANALYSIS_MAX_CHILDREN", "40")),
                },
                "universal_artifacts": {
                    "enabled": os.getenv("SIORF_BINARY_ANALYSIS_UNIVERSAL", "true").lower() == "true",
                    "extract_urls": True,
                    "extract_secrets": True,
                    "extract_capabilities": True,
                },
                "static_analysis": {
                    "enabled": os.getenv("SIORF_BINARY_ANALYSIS_STATIC_ENABLED", "true").lower() == "true",
                    "depth": os.getenv("SIORF_BINARY_ANALYSIS_STATIC_DEPTH", "unlimited"),
                    "vulnerability_scanning": os.getenv("SIORF_BINARY_ANALYSIS_VULN_SCAN", "true").lower() == "true",
                    "rop_gadget_finding": os.getenv("SIORF_BINARY_ANALYSIS_ROP_FINDING", "true").lower() == "true",
                    "platform_posture": os.getenv("SIORF_BINARY_ANALYSIS_PLATFORM_POSTURE", "true").lower() == "true",
                    "ioc_scanning": os.getenv("SIORF_BINARY_ANALYSIS_IOC_SCAN", "true").lower() == "true",
                    "correlation": os.getenv("SIORF_BINARY_ANALYSIS_CORRELATION", "true").lower() == "true",
                    "taint_inference": os.getenv("SIORF_BINARY_ANALYSIS_TAINT", "false").lower() == "true",
                },
                "dynamic_analysis": {
                    "enabled": os.getenv("SIORF_BINARY_ANALYSIS_DYNAMIC_ENABLED", "true").lower() == "true",
                    "emulation_timeout": float(os.getenv("SIORF_BINARY_ANALYSIS_EMULATION_TIMEOUT", "60.0")),
                    "max_instructions": int(os.getenv("SIORF_BINARY_ANALYSIS_MAX_INSTRUCTIONS", "0")) if os.getenv("SIORF_BINARY_ANALYSIS_MAX_INSTRUCTIONS") and os.getenv("SIORF_BINARY_ANALYSIS_MAX_INSTRUCTIONS") != "0" else None,
                    "trace_execution": os.getenv("SIORF_BINARY_ANALYSIS_TRACE", "true").lower() == "true"
                },
                "fuzzing": {
                    "enabled": os.getenv("SIORF_BINARY_ANALYSIS_FUZZING_ENABLED", "true").lower() == "true",
                    "register_fuzzing": os.getenv("SIORF_BINARY_ANALYSIS_REGISTER_FUZZING", "true").lower() == "true",
                    "instruction_breaking": os.getenv("SIORF_BINARY_ANALYSIS_INSTRUCTION_BREAKING", "true").lower() == "true",
                    "mutation_strategy": os.getenv("SIORF_BINARY_ANALYSIS_MUTATION_STRATEGY", "intelligent")
                },
                "exploit_development": {
                    "enabled": os.getenv("SIORF_BINARY_ANALYSIS_EXPLOIT_ENABLED", "true").lower() == "true",
                    "auto_generate_poc": os.getenv("SIORF_BINARY_ANALYSIS_AUTO_POC", "true").lower() == "true",
                    "shellcode_generation": os.getenv("SIORF_BINARY_ANALYSIS_SHELLCODE", "true").lower() == "true",
                    "rop_chain_building": os.getenv("SIORF_BINARY_ANALYSIS_ROP_CHAIN", "true").lower() == "true"
                }
            },

            # Code Audit - static "honesty" scan of uploaded source zips
            # (mock/dummy/hardcoded/fabricated-verdict/external-LLM-usage detection)
            # The uploaded zip is held (and extracted) in memory during
            # analysis, so these caps protect the API process from running out
            # of RAM. Raise them (same env names) on hosts sized for it.
            "code_audit": {
                "enabled": os.getenv("SIORF_CODE_AUDIT_ENABLED", "true").lower() == "true",
                "max_zip_size_bytes": int(os.getenv("SIORF_CODE_AUDIT_MAX_ZIP_SIZE", str(500 * 1024 * 1024))),
                "max_workbook_size_bytes": int(os.getenv("SIORF_CODE_AUDIT_MAX_WORKBOOK_SIZE", str(50 * 1024 * 1024))),
                "max_total_uncompressed_bytes": int(os.getenv("SIORF_CODE_AUDIT_MAX_UNCOMPRESSED", str(1024 * 1024 * 1024))),
                "max_file_count": int(os.getenv("SIORF_CODE_AUDIT_MAX_FILE_COUNT", "100000")),
                "max_file_size_bytes": int(os.getenv("SIORF_CODE_AUDIT_MAX_FILE_SIZE", str(10 * 1024 * 1024))),
                "max_depth": int(os.getenv("SIORF_CODE_AUDIT_MAX_DEPTH", "60")),
                "max_findings": int(os.getenv("SIORF_CODE_AUDIT_MAX_FINDINGS", "50000")),
                "orphan_detection_enabled": os.getenv("SIORF_CODE_AUDIT_ORPHAN_DETECTION", "true").lower() == "true",
                "timeout_seconds": float(os.getenv("SIORF_CODE_AUDIT_TIMEOUT", "7200.0")),
                "git_enabled": os.getenv("SIORF_CODE_AUDIT_GIT_ENABLED", "true").lower() == "true",
                "git_timeout_seconds": float(os.getenv("SIORF_CODE_AUDIT_GIT_TIMEOUT", "900.0")),
                "git_max_zip_size_bytes": int(os.getenv("SIORF_CODE_AUDIT_GIT_MAX_ZIP_SIZE", str(500 * 1024 * 1024))),
                # Git URLs must resolve to public hosts. Internal git servers are
                # listed in SIORF_CODE_AUDIT_GIT_PRIVATE_HOSTS (host names and/or
                # CIDRs, comma separated; read by siorf/code_audit/git_source.py).
                "git_allow_local_paths": os.getenv("SIORF_CODE_AUDIT_GIT_ALLOW_LOCAL_PATHS", "false").lower() == "true"
            },

            # SaaS intake auto-discovery - pre-populates a SaaS intake
            # profile from a URL/domain (via the recon engine, gated on
            # authorized_targets like recon itself) or an uploaded codebase
            # zip (via the same in-memory zip extraction code_audit uses).
            # Results are always a reviewable "candidate" a user must
            # explicitly apply - never a silent write into an intake.
            "saas_intake_discovery": {
                "enabled": os.getenv("SIORF_SAAS_INTAKE_DISCOVERY_ENABLED", "true").lower() == "true",
                "url_timeout_seconds": float(os.getenv("SIORF_SAAS_INTAKE_DISCOVERY_URL_TIMEOUT", "1800.0")),
                "max_zip_size_bytes": int(os.getenv("SIORF_SAAS_INTAKE_DISCOVERY_MAX_ZIP_SIZE", str(100 * 1024 * 1024))),
                "max_total_uncompressed_bytes": int(os.getenv("SIORF_SAAS_INTAKE_DISCOVERY_MAX_UNCOMPRESSED", str(200 * 1024 * 1024))),
                "max_file_count": int(os.getenv("SIORF_SAAS_INTAKE_DISCOVERY_MAX_FILE_COUNT", "5000")),
                "max_file_size_bytes": int(os.getenv("SIORF_SAAS_INTAKE_DISCOVERY_MAX_FILE_SIZE", str(2 * 1024 * 1024))),
                "max_depth": int(os.getenv("SIORF_SAAS_INTAKE_DISCOVERY_MAX_DEPTH", "20")),
                "zip_timeout_seconds": float(os.getenv("SIORF_SAAS_INTAKE_DISCOVERY_ZIP_TIMEOUT", "300.0")),
            },

            # Recon - subdomain/IP/port/API-endpoint/directory discovery.
            # Every scan is gated on the target being an active row in
            # authorized_targets before any network I/O is issued.
            "recon": {
                "enabled": os.getenv("SIORF_RECON_ENABLED", "true").lower() == "true",
                "max_recursion_depth": int(os.getenv("SIORF_RECON_MAX_DEPTH", "2")),
                "max_subdomains_total": int(os.getenv("SIORF_RECON_MAX_SUBDOMAINS", "500")),
                "subdomain_concurrency": int(os.getenv("SIORF_RECON_SUBDOMAIN_CONCURRENCY", "20")),
                "port_scan_enabled": os.getenv("SIORF_RECON_PORT_SCAN_ENABLED", "true").lower() == "true",
                "port_list": os.getenv("SIORF_RECON_PORT_LIST", "top100"),
                "port_scan_concurrency": int(os.getenv("SIORF_RECON_PORT_CONCURRENCY", "50")),
                "port_connect_timeout": float(os.getenv("SIORF_RECON_PORT_TIMEOUT", "2.0")),
                "endpoint_discovery_enabled": os.getenv("SIORF_RECON_ENDPOINT_ENABLED", "true").lower() == "true",
                "dir_bruteforce_enabled": os.getenv("SIORF_RECON_DIRBRUTE_ENABLED", "true").lower() == "true",
                "timeout_seconds": float(os.getenv("SIORF_RECON_TIMEOUT", "1800.0")),
                # Passive sources (siorf/recon/passive_sources.py) - never
                # touch the target, only query independent third-party
                # registries. ASN (RIPEstat) and WHOIS/RDAP are free/keyless
                # so they're on by default; DNS-history has no equivalent
                # free source and only activates with an API key configured.
                "passive": {
                    "asn_lookup_enabled": os.getenv("SIORF_RECON_ASN_LOOKUP_ENABLED", "true").lower() == "true",
                    "whois_rdap_enabled": os.getenv("SIORF_RECON_WHOIS_RDAP_ENABLED", "true").lower() == "true",
                    "dns_history_enabled": os.getenv("SIORF_RECON_DNS_HISTORY_ENABLED", "false").lower() == "true",
                    "dns_history_api_key": os.getenv("SIORF_RECON_DNS_HISTORY_API_KEY", ""),
                    "dns_history_api_url": os.getenv("SIORF_RECON_DNS_HISTORY_API_URL", ""),
                },
            },

            # Network Discovery - CIDR/IP-range host discovery + TCP/UDP
            # port and service scan. Gated by NETWORK_SCAN_EXECUTION_ENABLED
            # (default OFF, unlike recon's default-on) because it sweeps a
            # whole address range with live TCP connects/ICMP pings rather
            # than resolving one named domain, plus the same
            # authorized_targets gate (IP/CIDR-aware) that recon uses for
            # domains - see AuthorizedTargetsRepository.is_network_authorized.
            "network_discovery": {
                "enabled": os.getenv("NETWORK_SCAN_EXECUTION_ENABLED", "false").lower() == "true",
                "max_hosts": int(os.getenv("SIORF_NETWORK_DISCOVERY_MAX_HOSTS", "256")),
                "discovery_concurrency": int(os.getenv("SIORF_NETWORK_DISCOVERY_CONCURRENCY", "100")),
                "ping_timeout_seconds": float(os.getenv("SIORF_NETWORK_DISCOVERY_PING_TIMEOUT", "1.0")),
                "tcp_probe_timeout_seconds": float(os.getenv("SIORF_NETWORK_DISCOVERY_TCP_PROBE_TIMEOUT", "1.0")),
                "port_scan_enabled": os.getenv("SIORF_NETWORK_DISCOVERY_PORT_SCAN_ENABLED", "true").lower() == "true",
                "port_list": os.getenv("SIORF_NETWORK_DISCOVERY_PORT_LIST", "top100"),
                "port_scan_concurrency": int(os.getenv("SIORF_NETWORK_DISCOVERY_PORT_CONCURRENCY", "50")),
                "port_connect_timeout": float(os.getenv("SIORF_NETWORK_DISCOVERY_PORT_TIMEOUT", "2.0")),
                "banner_grab_enabled": os.getenv("SIORF_NETWORK_DISCOVERY_BANNER_GRAB_ENABLED", "true").lower() == "true",
                "banner_grab_timeout": float(os.getenv("SIORF_NETWORK_DISCOVERY_BANNER_TIMEOUT", "1.5")),
                "udp_probe_enabled": os.getenv("SIORF_NETWORK_DISCOVERY_UDP_PROBE_ENABLED", "false").lower() == "true",
                "udp_probe_timeout": float(os.getenv("SIORF_NETWORK_DISCOVERY_UDP_TIMEOUT", "1.5")),
                # Hard per-stage ceilings (independent of any individual
                # connect's own timeout) - see NetworkDiscoveryEngine's
                # constructor docstring/comment for why these exist: a
                # routable-but-silently-dropped destination can leave
                # connections outliving their nominal per-connect timeout on
                # some platform/network combinations, and without a stage-
                # level ceiling that wedges the whole scan instead of
                # completing with a partial, truncated result.
                "host_discovery_stage_timeout_seconds": float(os.getenv("SIORF_NETWORK_DISCOVERY_HOST_STAGE_TIMEOUT", "120.0")),
                "port_scan_stage_timeout_seconds": float(os.getenv("SIORF_NETWORK_DISCOVERY_PORT_STAGE_TIMEOUT", "180.0")),
                # Outer absolute ceiling for the whole run_discovery() call.
                # Lowered from the original 1800s now that the two stage-
                # level ceilings above bound the realistic worst case to
                # ~300s - this is a backstop, not the primary defense.
                "timeout_seconds": float(os.getenv("SIORF_NETWORK_DISCOVERY_TIMEOUT", "600.0")),
            },

            # Periodic dispatcher for due schedules. This is deliberately
            # disabled by default: each network_discovery schedule remains
            # subject to the live-network and authorized-targets gates above.
            "schedule_loop": {
                "enabled": os.getenv("SIORF_SCHEDULE_LOOP_ENABLED", "false").lower() == "true",
                "interval_seconds": float(os.getenv("SIORF_SCHEDULE_LOOP_INTERVAL", "60")),
            },

            # SCA - dependency manifest CVE scanning via the live OSV.dev API
            # (requirements.txt, pyproject.toml, package.json, package-lock.json,
            # go.mod, pom.xml, Gemfile.lock). No local/hardcoded CVE table.
            "sca": {
                "enabled": os.getenv("SIORF_SCA_ENABLED", "true").lower() == "true",
                "max_zip_size_bytes": int(os.getenv("SIORF_SCA_MAX_ZIP_SIZE", str(20 * 1024 * 1024))),
                "max_manifest_count": int(os.getenv("SIORF_SCA_MAX_MANIFEST_COUNT", "50")),
                "max_dependencies": int(os.getenv("SIORF_SCA_MAX_DEPENDENCIES", "5000")),
                "max_findings": int(os.getenv("SIORF_SCA_MAX_FINDINGS", "5000")),
                "timeout_seconds": float(os.getenv("SIORF_SCA_TIMEOUT", "300.0")),
                "osv_api": {
                    "base_url": os.getenv("SIORF_SCA_OSV_API_URL", "https://api.osv.dev"),
                    "timeout_seconds": float(os.getenv("SIORF_SCA_OSV_TIMEOUT_SECONDS", "30.0")),
                    "max_retries": int(os.getenv("SIORF_SCA_OSV_MAX_RETRIES", "3")),
                    "detail_fetch_concurrency": int(os.getenv("SIORF_SCA_OSV_DETAIL_CONCURRENCY", "10")),
                }
            },

            # Container/IaC scanning - Dockerfile linting (static), built-image
            # package/CVE scanning (parses a `docker save` tar export, no
            # daemon required, queries the live OSV.dev API), and Kubernetes
            # manifest misconfiguration + RBAC-over-permission scanning.
            "container": {
                "enabled": os.getenv("SIORF_CONTAINER_ENABLED", "true").lower() == "true",
                "max_dockerfile_size_bytes": int(
                    os.getenv("SIORF_CONTAINER_MAX_DOCKERFILE_SIZE", str(1 * 1024 * 1024))
                ),
                "max_k8s_manifest_size_bytes": int(
                    os.getenv("SIORF_CONTAINER_MAX_K8S_MANIFEST_SIZE", str(5 * 1024 * 1024))
                ),
                "max_image_tar_size_bytes": int(
                    os.getenv("SIORF_CONTAINER_MAX_IMAGE_TAR_SIZE", str(2 * 1024 * 1024 * 1024))
                ),
                "max_layer_bytes": int(
                    os.getenv("SIORF_CONTAINER_MAX_LAYER_SIZE", str(500 * 1024 * 1024))
                ),
                "max_findings": int(os.getenv("SIORF_CONTAINER_MAX_FINDINGS", "5000")),
                "timeout_seconds": float(os.getenv("SIORF_CONTAINER_TIMEOUT", "600.0")),
                "osv_api": {
                    "base_url": os.getenv("SIORF_CONTAINER_OSV_API_URL", "https://api.osv.dev"),
                    "timeout_seconds": float(
                        os.getenv("SIORF_CONTAINER_OSV_TIMEOUT_SECONDS", "30.0")
                    ),
                    "max_retries": int(os.getenv("SIORF_CONTAINER_OSV_MAX_RETRIES", "3")),
                    "detail_fetch_concurrency": int(
                        os.getenv("SIORF_CONTAINER_OSV_DETAIL_CONCURRENCY", "10")
                    ),
                }
            },

            # SAST - static vulnerability-pattern scan of uploaded source zips
            # (SQL injection, command injection, path traversal, SSRF, insecure
            # deserialization, XSS sinks, hardcoded/weak cryptography). Distinct
            # from code_audit, which flags mock/dummy/honesty patterns, not
            # real vulnerability classes.
            "sast": {
                "enabled": os.getenv("SIORF_SAST_ENABLED", "true").lower() == "true",
                "max_zip_size_bytes": int(os.getenv("SIORF_SAST_MAX_ZIP_SIZE", str(100 * 1024 * 1024))),
                "max_total_uncompressed_bytes": int(
                    os.getenv("SIORF_SAST_MAX_UNCOMPRESSED", str(200 * 1024 * 1024))
                ),
                "max_file_count": int(os.getenv("SIORF_SAST_MAX_FILE_COUNT", "5000")),
                "max_file_size_bytes": int(os.getenv("SIORF_SAST_MAX_FILE_SIZE", str(2 * 1024 * 1024))),
                "max_depth": int(os.getenv("SIORF_SAST_MAX_DEPTH", "20")),
                "max_findings": int(os.getenv("SIORF_SAST_MAX_FINDINGS", "5000")),
                # CodeQL gets 80% of this; one database per language needs minutes.
                "timeout_seconds": float(os.getenv("SIORF_SAST_TIMEOUT", "1800.0")),
                # Optional Semgrep AST/dataflow pass. Adds interprocedural
                # taint-tracking (source->sink, sanitizer-aware) on top of the
                # built-in pattern rules. Requires the `semgrep` CLI to be
                # runnable in the runtime environment (Linux container in
                # production; Semgrep does not support native Windows). When
                # unavailable the engine degrades gracefully to pattern-only.
                "enable_semgrep": os.getenv("SIORF_SAST_ENABLE_SEMGREP", "true").lower() == "true",
                "semgrep": {
                    # Comma-separated Semgrep --config values. Defaults to the
                    # maintained registry taint rulesets; override with
                    # SIORF_SAST_SEMGREP_RULESET (e.g. a local rules dir for
                    # air-gapped deploys, or "auto").
                    "ruleset": [
                        r.strip()
                        for r in os.getenv(
                            "SIORF_SAST_SEMGREP_RULESET",
                            "p/security-audit,p/owasp-top-ten,p/secrets",
                        ).split(",")
                        if r.strip()
                    ],
                    "timeout_seconds": float(os.getenv("SIORF_SAST_SEMGREP_TIMEOUT", "180.0")),
                    "semgrep_timeout": int(os.getenv("SIORF_SAST_SEMGREP_RULE_TIMEOUT", "120")),
                },
                # Optional CodeQL pass (deepest tier: full interprocedural
                # dataflow). Heavy per-language DB build; requires the `codeql`
                # CLI + query packs in the runtime. Off by default; degrades
                # gracefully when unavailable. The per-scan deep_scan flag also
                # enables it where present.
                "enable_codeql": os.getenv("SIORF_SAST_ENABLE_CODEQL", "true").lower() == "true",
                "codeql": {
                    "query_suite": os.getenv("SIORF_SAST_CODEQL_SUITE", "security-extended"),
                    "timeout_seconds": float(os.getenv("SIORF_SAST_CODEQL_TIMEOUT", "1800.0")),
                    # 0 = automatic (usable CPUs, at most 4).
                    "threads": int(os.getenv("SIORF_SAST_CODEQL_THREADS", "0")),
                    # C/C++, Java, C# and Go are analysed only by the isolated
                    # codeql-runner container (their builds execute uploaded code).
                    "runner_dir": os.getenv("SIORF_SANDBOX_CODEQL_DIR", ""),
                },

                # LLM enrichment (local Ollama only, air-gapped) for the "deep"
                # bug-class findings (integer_overflow, buffer_overflow,
                # use_after_free, race_condition_toctou, tainted_flow) -
                # explanation + exploitability estimate only, mirrors
                # LocalLLMService.judge_finding()'s degrade-gracefully
                # behavior. Capped and category-scoped so it cannot turn a
                # large scan into an LLM-bottlenecked one.
                "llm_enrichment_enabled": os.getenv("SIORF_SAST_LLM_ENRICHMENT_ENABLED", "true").lower() == "true",
                "llm_enrichment_max_findings": int(os.getenv("SIORF_SAST_LLM_ENRICHMENT_MAX_FINDINGS", "20")),
                "llm_enrichment_min_severity": os.getenv("SIORF_SAST_LLM_ENRICHMENT_MIN_SEVERITY", "medium"),
                "llm_enrichment_timeout_seconds": float(
                    os.getenv("SIORF_SAST_LLM_ENRICHMENT_TIMEOUT", "60.0")
                ),
            },

            # Secrets - standalone secrets scanning over an uploaded repository
            # zip: working-tree files (any extension) plus, if a .git directory
            # is present, full commit history (loose objects + packfiles, pure
            # stdlib parsing - no GitPython, no subprocess git, no network).
            "secrets": {
                "enabled": os.getenv("SIORF_SECRETS_ENABLED", "true").lower() == "true",
                "max_zip_size_bytes": int(
                    os.getenv("SIORF_SECRETS_MAX_ZIP_SIZE", str(300 * 1024 * 1024))
                ),
                "max_total_uncompressed_bytes": int(
                    os.getenv("SIORF_SECRETS_MAX_UNCOMPRESSED", str(500 * 1024 * 1024))
                ),
                "max_file_count": int(os.getenv("SIORF_SECRETS_MAX_FILE_COUNT", "10000")),
                "max_file_size_bytes": int(
                    os.getenv("SIORF_SECRETS_MAX_FILE_SIZE", str(5 * 1024 * 1024))
                ),
                "max_depth": int(os.getenv("SIORF_SECRETS_MAX_DEPTH", "20")),
                "max_findings": int(os.getenv("SIORF_SECRETS_MAX_FINDINGS", "5000")),
                "timeout_seconds": float(os.getenv("SIORF_SECRETS_TIMEOUT", "600.0")),
                "include_git_history": os.getenv(
                    "SIORF_SECRETS_INCLUDE_GIT_HISTORY", "true"
                ).lower() == "true",
                # Run the bundled gitleaks binary alongside the native
                # regex+entropy engine and merge its findings. On by default
                # (degrades gracefully to native-only if the binary is absent).
                "use_gitleaks": os.getenv("SIORF_SECRETS_USE_GITLEAKS", "true").lower() == "true",
                "gitleaks_timeout_seconds": float(os.getenv("SIORF_SECRETS_GITLEAKS_TIMEOUT", "1800.0")),
                "max_commits_scanned": int(os.getenv("SIORF_SECRETS_MAX_COMMITS", "2000")),
                "max_blobs_scanned": int(os.getenv("SIORF_SECRETS_MAX_BLOBS", "20000")),
                "max_tree_entries_per_commit": int(
                    os.getenv("SIORF_SECRETS_MAX_TREE_ENTRIES", "20000")
                ),
            },

            # CSPM - Terraform (.tf/.tf.json), CloudFormation (JSON/YAML), and
            # Helm chart misconfiguration scanning (public exposure, IAM
            # over-permission, encryption gaps, logging gaps).
            "cspm": {
                "enabled": os.getenv("SIORF_CSPM_ENABLED", "true").lower() == "true",
                "max_zip_size_bytes": int(
                    os.getenv("SIORF_CSPM_MAX_ZIP_SIZE", str(50 * 1024 * 1024))
                ),
                "max_file_count": int(os.getenv("SIORF_CSPM_MAX_FILE_COUNT", "2000")),
                "max_file_size_bytes": int(
                    os.getenv("SIORF_CSPM_MAX_FILE_SIZE", str(2 * 1024 * 1024))
                ),
                "max_findings": int(os.getenv("SIORF_CSPM_MAX_FINDINGS", "5000")),
                "timeout_seconds": float(os.getenv("SIORF_CSPM_TIMEOUT", "300.0")),
            },

            # Mobile - Android APK and iOS IPA static analysis (permissions,
            # exported components, transport security, binary hardening,
            # hardcoded secrets).
            "mobile": {
                "enabled": os.getenv("SIORF_MOBILE_ENABLED", "true").lower() == "true",
                "max_upload_bytes": int(
                    os.getenv("SIORF_MOBILE_MAX_UPLOAD_SIZE", str(250 * 1024 * 1024))
                ),
                "max_findings": int(os.getenv("SIORF_MOBILE_MAX_FINDINGS", "5000")),
                "timeout_seconds": float(os.getenv("SIORF_MOBILE_TIMEOUT", "300.0")),
                # Optional Frida dynamic instrumentation (list/attach). Off by
                # default. Requires the frida package when enabled.
                # Env: SIORF_MOBILE_DYNAMIC_ENABLED=true|1|yes|on
                "dynamic_enabled": os.getenv(
                    "SIORF_MOBILE_DYNAMIC_ENABLED", "false"
                ).lower()
                in {"1", "true", "yes", "on"},
            }
        }
    
    def _load_file(self, config_file: str) -> None:
        """
        Load configuration from file.
        
        Args:
            config_file: Path to config file
        """
        path = Path(config_file)
        if not path.exists():
            raise FileNotFoundError(f"Config file not found: {config_file}")

        suffix = path.suffix.lower()
        data: Optional[Dict[str, Any]] = None

        if suffix in (".yaml", ".yml"):
            try:
                import yaml
            except Exception as e:
                raise ImportError("pyyaml is required to load YAML config files") from e
            with path.open("r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
        elif suffix == ".json":
            import json
            with path.open("r", encoding="utf-8") as f:
                data = json.load(f)
        elif suffix == ".toml":
            try:
                import tomllib  # py3.11+
                with path.open("rb") as f:
                    data = tomllib.load(f)
            except Exception:
                try:
                    import importlib
                    toml = importlib.import_module("toml")
                except Exception as e:
                    raise ImportError("tomllib or toml is required to load TOML config files") from e
                with path.open("r", encoding="utf-8") as f:
                    data = toml.load(f)
        else:
            raise ValueError(f"Unsupported config file format: {suffix}")

        if not isinstance(data, dict):
            raise ValueError(f"Config file must contain a top-level object: {config_file}")

        self._deep_update(self.config, data)
    
    def _load_environment(self) -> None:
        """Load configuration from environment variables."""
        # Override with environment variables
        env_mappings = {
            "SIORF_WORKER_POOL_SIZE": ("controller", "worker_pool_size"),
            "SIORF_MAX_CONCURRENT": ("controller", "max_concurrent"),
            "SIORF_DEFAULT_RPS": ("rate_limiter", "default_rps"),
            "SIORF_LOG_LEVEL": ("logging", "level"),
            "SIORF_DB_PATH": ("storage", "database_path"),
            "SIORF_VERSION": ("api", "version"),
            "SIORF_ANONYMOUS_ACCESS": ("api", "anonymous_access"),
            "ANAVESHAK_ENABLE_DEV_USER": ("api", "dev_user_enabled"),
            "ANAVESHAK_DEV_USER_ID": ("api", "dev_user_id"),
            "ANAVESHAK_DEV_USERNAME": ("api", "dev_username"),
            # Backward compatibility
            "SIORF_ENABLE_DEV_USER": ("api", "dev_user_enabled"),
            "SIORF_DEV_USER_ID": ("api", "dev_user_id"),
            "SIORF_DEV_USERNAME": ("api", "dev_username"),
            "SIORF_DUMMY_PASSWORD_HASH": ("api", "dummy_password_hash"),
            "ANAVESHAK_DEV_CORS_ORIGINS": ("web", "dev_cors_origins"),
            "SIORF_PAYLOADS_FILE": ("attack_engine", "payloads_file"),
            "SIORF_TEST_IPS": ("attack_engine", "test_ips"),
            "SIORF_CONTENT_SPOOFING_TEST_TEXTS": ("attack_engine", "payloads", "content_spoofing", "test_texts"),
            "SIORF_CONTINUOUS_QUEUE_ENABLED": ("attack", "continuous_queue_enabled"),
            "SIORF_CONTINUOUS_QUEUE_MAX_DEPTH": ("attack", "continuous_queue_max_depth"),
            "SIORF_CONTINUOUS_QUEUE_MAX_NEW_ENDPOINTS": ("attack", "continuous_queue_max_new_endpoints"),
            "SIORF_CONTINUOUS_QUEUE_NEW_ENDPOINT_LIMIT": ("attack", "continuous_queue_new_endpoint_limit"),
            "SIORF_SSRF_SIMULATION_ENABLED": ("attack", "ssrf_simulation_enabled"),
            "SIORF_SSRF_SIMULATION_CANARY": ("attack", "ssrf_simulation_canary"),
            "SIORF_RULEPACK_SYNC_ENABLED": ("rulepacks", "sync_enabled"),
            "SIORF_RULEPACK_AUTO_SYNC": ("rulepacks", "auto_sync"),
            "SIORF_RULEPACK_GIT_URLS": ("rulepacks", "git_urls"),
            "SIORF_RULEPACK_ROOT": ("rulepacks", "root_dir"),
            "SIORF_RULEPACK_ACTIVE_DIR": ("rulepacks", "active_dir"),
            "SIORF_LLM_CONFIDENCE": ("detection", "confidence_defaults", "llm_confidence"),
            "SIORF_MIN_CONFIDENCE": ("detection", "min_confidence"),
            "SIORF_REQUIRED_METRICS": ("detection", "required_metrics"),
            "SIORF_SINGLE_SIGNAL_CONFIDENCE": ("detection", "single_signal_confidence"),
            "SIORF_UNKNOWN_METRIC_WEIGHT": ("detection", "unknown_metric_weight"),
            "EXPLOITDB_AUTO_SYNC": ("exploitdb", "auto_sync"),
            "EXPLOITDB_SYNC_MAX_ENTRIES": ("exploitdb", "max_entries"),
            "SIORF_FEED_INTEL_SYNC_ENABLED": ("feed_intel", "sync_enabled"),
            "SIORF_FEED_INTEL_AUTO_SYNC": ("feed_intel", "auto_sync"),
            "SIORF_FEED_INTEL_ROOT": ("feed_intel", "root_dir"),
            "SIORF_FEED_INTEL_NORMALIZED_PATH": ("feed_intel", "normalized_path"),
            "SIORF_FEED_INTEL_TIMEOUT_SECONDS": ("feed_intel", "timeout_seconds"),
            "SIORF_FEED_INTEL_MAX_RECORDS": ("feed_intel", "max_records"),
            "SIORF_FEED_CUSTOM_JSON_URLS": ("feed_intel", "custom_json_urls"),
            "SIORF_HIGH_CONFIDENCE_THRESHOLD": ("detection", "confidence_defaults", "high"),
            "SIORF_REQUEST_TIMEOUT": ("timeouts", "request"),
            "SIORF_SCAN_TIMEOUT": ("timeouts", "scan"),
            "SIORF_WORKER_TIMEOUT": ("timeouts", "worker"),
            "SIORF_DATABASE_TIMEOUT": ("timeouts", "database"),
            "SIORF_DATABASE_COMMAND_TIMEOUT": ("timeouts", "database_command"),
            "SIORF_HTTP_CLIENT_TIMEOUT": ("timeouts", "http_client"),
            "SIORF_CIRCUIT_BREAKER_TIMEOUT": ("timeouts", "circuit_breaker"),
            "SIORF_VERIFY_GENERATED_POCS": ("exploitation", "verify_generated_pocs"),
            "SIORF_POC_VERIFICATION_TIMEOUT_SECONDS": ("exploitation", "verification_timeout_seconds"),
            # Binary Analysis
            "SIORF_BINARY_ANALYSIS_ENABLED": ("binary_analysis", "enabled"),
            "SIORF_BINARY_ANALYSIS_STATIC_ENABLED": ("binary_analysis", "static_analysis", "enabled"),
            "SIORF_BINARY_ANALYSIS_DYNAMIC_ENABLED": ("binary_analysis", "dynamic_analysis", "enabled"),
            "SIORF_BINARY_ANALYSIS_FUZZING_ENABLED": ("binary_analysis", "fuzzing", "enabled"),
            "SIORF_BINARY_ANALYSIS_EXPLOIT_ENABLED": ("binary_analysis", "exploit_development", "enabled"),
            "SIORF_BINARY_ANALYSIS_EMULATION_TIMEOUT": ("binary_analysis", "dynamic_analysis", "emulation_timeout"),
            "SIORF_BINARY_ANALYSIS_MAX_INSTRUCTIONS": ("binary_analysis", "dynamic_analysis", "max_instructions"),
        }
        
        for env_var, path in env_mappings.items():
            value = os.getenv(env_var)
            if value:
                # Handle nested paths (e.g., ("detection", "confidence_defaults", "high"))
                section = path[0]
                if len(path) == 2:
                    key = path[1]
                    if section not in self.config:
                        self.config[section] = {}
                    # Handle comma-separated lists for dev_cors_origins and test_ips
                    if key in ["dev_cors_origins", "test_ips"]:
                        self.config[section][key] = [v.strip() for v in value.split(",") if v.strip()]
                    else:
                        self.config[section][key] = self._parse_value(value)
                elif len(path) == 3:
                    # Nested config like detection.confidence_defaults.high
                    if section not in self.config:
                        self.config[section] = {}
                    if path[1] not in self.config[section]:
                        self.config[section][path[1]] = {}
                    self.config[section][path[1]][path[2]] = self._parse_value(value)
                elif len(path) == 4:
                    # Deeply nested config like attack_engine.payloads.content_spoofing.test_texts
                    if section not in self.config:
                        self.config[section] = {}
                    if path[1] not in self.config[section]:
                        self.config[section][path[1]] = {}
                    if path[2] not in self.config[section][path[1]]:
                        self.config[section][path[1]][path[2]] = {}
                    # Handle comma-separated lists for test_texts
                    if path[3] == "test_texts":
                        self.config[section][path[1]][path[2]][path[3]] = [
                            v.strip() for v in value.split(",") if v.strip()
                        ]
                    else:
                        self.config[section][path[1]][path[2]][path[3]] = self._parse_value(value)
    
    def _parse_value(self, value: str) -> Any:
        """
        Parse string value to appropriate type.
        
        Args:
            value: String value
            
        Returns:
            Parsed value
        """
        # Try boolean
        if value.lower() in ("true", "false"):
            return value.lower() == "true"
        
        # Try integer
        try:
            return int(value)
        except ValueError:
            pass
        
        # Try float
        try:
            return float(value)
        except ValueError:
            pass
        
        # Return as string
        return value
    
    def get(self, key: str, default: Any = None) -> Any:
        """
        Get configuration value.
        
        Args:
            key: Configuration key (supports dot notation: "controller.worker_pool_size")
            default: Default value if not found
            
        Returns:
            Configuration value
        """
        keys = key.split(".")
        value = self.config
        
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        
        return value

    def _deep_update(self, base: Dict[str, Any], updates: Dict[str, Any]) -> None:
        """
        Deep merge updates into base config.
        """
        for key, value in updates.items():
            if isinstance(value, dict) and isinstance(base.get(key), dict):
                self._deep_update(base[key], value)
            else:
                base[key] = value
    
    def set(self, key: str, value: Any) -> None:
        """
        Set configuration value.
        
        Args:
            key: Configuration key (supports dot notation)
            value: Value to set
        """
        keys = key.split(".")
        config = self.config
        
        for k in keys[:-1]:
            if k not in config:
                config[k] = {}
            config = config[k]
        
        config[keys[-1]] = value
    
    def get_section(self, section: str) -> Dict[str, Any]:
        """
        Get entire configuration section.
        
        Args:
            section: Section name
            
        Returns:
            Section dictionary
        """
        return self.config.get(section, {})
    
    # Environment variables that must never carry an example value in production.
    _SECRET_ENV_VARS = (
        "JWT_SECRET_KEY", "CREDENTIAL_ENCRYPTION_KEY", "POSTGRES_PASSWORD", "REDIS_PASSWORD",
        "DATABASE_URL", "REDIS_URL", "SIORF_BOOTSTRAP_ADMIN_PASSWORD", "SIORF_OIDC_CLIENT_SECRET",
        "STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET", "SMTP_PASSWORD",
    )
    _PLACEHOLDER_MARKERS = (
        "change-this", "change_this", "changethis", "change-me", "change_me", "changeme",
        "replace-me", "replace_me", "replaceme", "placeholder", "your-secure", "your_secure",
        "your-secret", "your_secret", "your-jwt", "your_jwt", "example-secret",
    )

    @classmethod
    def is_placeholder_secret(cls, value: Optional[str]) -> bool:
        """True for a documented/example secret value (it is public, so it protects nothing)."""
        lowered = (value or "").lower()
        return any(marker in lowered for marker in cls._PLACEHOLDER_MARKERS)

    def _validate_production_config(self) -> None:
        """
        Validate required production configuration.
        
        Fails fast if critical production variables are missing.
        """
        environment = os.getenv("ENVIRONMENT", "development")
        is_production = environment == "production"
        
        if not is_production:
            return  # Skip validation in development

        # Names only: the offending values must not reach logs.
        placeholders = [n for n in self._SECRET_ENV_VARS if self.is_placeholder_secret(os.getenv(n))]
        if placeholders:
            raise ValueError(
                "Example/placeholder values are not allowed in production: "
                f"{', '.join(placeholders)}. Generate real secrets (python setup-env.py) before starting."
            )

        # Required production variables
        required_vars = []
        missing_vars = []
        
        # JWT secret key is required in production
        jwt_secret = os.getenv("JWT_SECRET_KEY")
        if not jwt_secret or jwt_secret == "change-me-in-production":
            missing_vars.append("JWT_SECRET_KEY")

        # Credential encryption key is required in production - without it,
        # auto-auth scan credentials (siorf/utils/credential_crypto.py)
        # cannot be encrypted before being persisted to scan_jobs.config.
        credential_key = os.getenv("CREDENTIAL_ENCRYPTION_KEY")
        if not credential_key or credential_key == "default-placeholder":
            missing_vars.append("CREDENTIAL_ENCRYPTION_KEY")

        # Database URL required if using PostgreSQL
        database_type = os.getenv("DATABASE_TYPE", "sqlite")
        if database_type == "postgresql" and not os.getenv("DATABASE_URL"):
            missing_vars.append("DATABASE_URL")
        
        # CORS origins should be set in production
        cors_origins = os.getenv("CORS_ORIGINS", "")
        if not cors_origins or cors_origins.strip() == "":
            # Warning, not error - will use empty list
            import warnings
            warnings.warn(
                "CORS_ORIGINS not set in production. API may not be accessible from frontend.",
                UserWarning
            )
        
        # Validate that dev user is disabled in production
        dev_user_enabled = os.getenv("ANAVESHAK_ENABLE_DEV_USER", os.getenv("SIORF_ENABLE_DEV_USER", "false")).lower() == "true"
        if dev_user_enabled:
            raise ValueError(
                "SIORF_ENABLE_DEV_USER must be false in production. "
                "Dev user access is not allowed in production mode."
            )
        
        # Validate JWT_SECRET_KEY strength
        if jwt_secret and len(jwt_secret) < 32:
            raise ValueError(
                f"JWT_SECRET_KEY is less than 32 characters (current: {len(jwt_secret)}). "
                "Set JWT_SECRET_KEY environment variable to a strong random string (minimum 32 characters)."
            )

        # Validate CREDENTIAL_ENCRYPTION_KEY is a well-formed Fernet key - a
        # real Fernet.generate_key() output is always 44-char urlsafe-base64,
        # so len() < 32 is a floor consistent with the JWT check above, and
        # constructing a real Fernet() instance catches a malformed
        # (non-base64, wrong-length) key at startup rather than at first use.
        if credential_key and credential_key != "default-placeholder":
            if len(credential_key) < 32:
                raise ValueError(
                    f"CREDENTIAL_ENCRYPTION_KEY is less than 32 characters (current: {len(credential_key)}). "
                    "Generate one with: python -c \"from cryptography.fernet import Fernet; "
                    "print(Fernet.generate_key().decode())\""
                )
            try:
                from cryptography.fernet import Fernet as _FernetCheck
                _FernetCheck(credential_key.encode("ascii"))
            except Exception as exc:
                raise ValueError(
                    f"CREDENTIAL_ENCRYPTION_KEY is not a valid Fernet key: {exc}. "
                    "Generate one with: python -c \"from cryptography.fernet import Fernet; "
                    "print(Fernet.generate_key().decode())\""
                ) from exc

        # Validate CORS_ORIGINS doesn't contain wildcards in production
        if cors_origins and "*" in cors_origins:
            import warnings
            warnings.warn(
                "CORS_ORIGINS contains wildcard (*) in production. "
                "This is insecure. Use specific domain names only.",
                UserWarning
            )
        
        # Validate POSTGRES_PASSWORD strength if using PostgreSQL
        if database_type == "postgresql":
            postgres_password = os.getenv("POSTGRES_PASSWORD")
            if not postgres_password:
                missing_vars.append("POSTGRES_PASSWORD")
            elif len(postgres_password) < 12:
                import warnings
                warnings.warn(
                    "POSTGRES_PASSWORD is less than 12 characters. "
                    "Consider using a stronger password in production.",
                    UserWarning
                )
        
        # Validate database connection string format
        if database_type == "postgresql":
            database_url = os.getenv("DATABASE_URL")
            if database_url and not database_url.startswith(("postgresql://", "postgres://")):
                import warnings
                warnings.warn(
                    "DATABASE_URL format may be incorrect. "
                    "Expected format: postgresql://user:password@host:port/database",
                    UserWarning
                )
        
        if missing_vars:
            raise ValueError(
                f"Missing required production environment variables: {', '.join(missing_vars)}. "
                f"Please set these variables before running in production mode."
            )


# Global config instance
_config: Optional[Config] = None


def get_config() -> Config:
    """
    Get global configuration instance.
    
    Returns:
        Config instance
    """
    global _config
    if _config is None:
        _config = Config()
    return _config


def set_config(config: Config) -> None:
    """
    Set global configuration instance.
    
    Args:
        config: Config instance
    """
    global _config
    _config = config
