"""Why each state-changing or websocket route does not need ``require_entitlement``.

A route that is neither gated nor listed here fails tests/api/test_billing_route_coverage.py:
gate it if it launches work, otherwise add it under the reason that is true for it.
"""

EXEMPT_BY_REASON = {
    "CORS preflight": """
        siorf.api.server:global_options_handler
    """,
    "GraphQL transport; createScan is charged in the resolver": """
        strawberry.fastapi.router:websocket_endpoint
    """,
    "accounts, sessions or sign-in; starts no scan": """
        api_keys:create_api_key auth:login auth:logout auth:refresh_token auth_mfa:mfa_disable
        auth_mfa:mfa_enable auth_mfa:mfa_enroll_confirm auth_mfa:mfa_enroll_start
        auth_mfa:mfa_new_recovery_codes auth_mfa:mfa_setup auth_mfa:mfa_verify auth_mfa:set_mfa_policy
        auth_saml:saml_acs scim:create_group scim:create_token scim:create_user scim:patch_group
        scim:patch_user scim:replace_group scim:replace_user scim:resync_roles sessions:refresh_session
        sessions:revoke_all_sessions users:create_user users:update_user
    """,
    "asks the plan without taking from the quota; starts nothing": """
        scan_pipelines:preflight
    """,
    "calls a service the user configured for notifications or ticketing; starts no scan": """
        integrations:create_integration integrations:create_jira_issue integrations:rotate_webhook_secret
        integrations:send_slack_notification integrations:test_integration integrations:update_integration
        notifications:create_alert_rule notifications:mark_all_notifications_read
        notifications:mark_notification_read notifications:mark_notifications_read
        notifications:send_test_notification notifications:update_notification_preferences
        webhooks:create_webhook webhooks:test_webhook webhooks:update_webhook
    """,
    "charged per node by scan_pipeline.runners.reserve_plan": """
        scan_pipelines:start_run
    """,
    "checked and charged inside the handler": """
        siorf.api.websocket.router:websocket_workbench_runtime
    """,
    "computes over data already stored; contacts no target": """
        analytics:compare_scans binary_analysis:add_bookmark binary_analysis:add_comment
        binary_analysis:annotate_instruction binary_analysis:bulk_delete_analyses
        binary_analysis:compare_analyses binary_analysis:encode_shellcode binary_analysis:generate_shellcode
        binary_analysis:internal_instrumentation_plan binary_analysis:internal_patch_export
        binary_analysis:internal_patch_preview blast_radius:correlate charts:get_custom_chart
        digital_twin:add_business_service_dependency digital_twin:ai_ask digital_twin:analyze_exposures
        digital_twin:cancel_simulation digital_twin:compare_snapshots digital_twin:create_blast_radius
        digital_twin:create_business_service digital_twin:create_evidence_link digital_twin:create_model
        digital_twin:create_remediation_impact digital_twin:create_report digital_twin:create_simulation
        digital_twin:create_snapshot digital_twin:create_twin_forecast digital_twin:designate_critical_asset
        digital_twin:propagate_twin_risk digital_twin:sync_model evidence_intel:apply_policy
        evidence_intel:create_checkpoint evidence_intel:create_export evidence_intel:create_policy
        evidence_intel:ingest_artifact evidence_intel:legal_hold evidence_intel:link_result
        evidence_intel:make_snapshot evidence_intel:reconcile evidence_intel:release_hold
        evidence_intel:replay_compare evidence_intel:replay_move evidence_intel:start_replay
        evidence_intel:sync_path evidence_intel:verify_all evidence_intel:verify_artifact
        exploit_intel:analyze_exploit_intel exploit_intel:build_exploit_playbook
        exploit_intel:rebuild_exploit_intel_index exploit_intel:test_ai_brain_with_exploitdb
        exploit_intel:train_ai_brain export:create_custom_export feed_intel:advisory_range_check
        feed_intel:lookup_feed_intel feed_intel:version_match identity:ai_explain identity:analyze
        identity:blast identity:cancel_task identity:create_connector identity:create_snapshot
        identity:evaluate identity:graph_query identity:simulate intelligence:change_finding_status
        intelligence:replay_event intelligence:retry_job intelligence:run_all_ingestion
        intelligence:run_ingestion intelligence_governance:activate_policy intelligence_governance:ai_ask
        intelligence_governance:assign_source intelligence_governance:create_policy
        intelligence_governance:decide_merge intelligence_governance:dispatch_now
        intelligence_governance:evidence_retention intelligence_governance:put_setting
        intelligence_governance:recalc_risk intelligence_governance:review_correlation
        intelligence_governance:run_correlation intelligence_governance:save_view
        intelligence_governance:set_criticality intelligence_governance:suggest_merges
        intelligence_governance:sync_dq intelligence_governance:update_dq local_llm:reason_about_exploit_intel
        local_llm:suggest_exploit_primitive purple_team:sync_attack_groups reasoning:analyze
        reasoning:cancel_task reasoning:draft_rule
        reasoning:explain reasoning:graph_snapshot reasoning:investigate reasoning:plan reasoning:propose_rule
        reasoning:reproduce reasoning:reverify reasoning:review_path reasoning:review_rule reasoning:simulate
        reasoning:tool_call repo_review:review_ci_gate reports:create_report_schedule
        reports:create_report_template reports:generate_report reports:map_findings_compliance
        reports:update_report_template saas_threat_model:generate_model saas_threat_model:mitre_catalog_sync
        scan_diff:create_scan_diff search:advanced_search search:save_search workbench:export_workbench_bundle
        workbench:preview_report_body
    """,
    "createScan is checked and charged inside the resolver": """
        strawberry.fastapi.router:handle_http_post
    """,
    "creates or changes stored records; starts no scan": """
        archive:archive_scan archive:restore_archive asm:assign_legacy_asm_data asm:close_alert
        asm:ingest_recon_scan attack_reference:create_mapping attack_reference:create_profile
        attack_reference:review_mapping audits:acknowledge_audit_anomaly audits:generate_evidence_pack
        authenticated_dast:create_profile binary_analysis:publish_static_evidence code_audit:create_suppression
        comments:create_comment comments:update_comment dashboard:create_dashboard_widget
        dashboard:save_dashboard_layout dashboard:update_dashboard_widget exploitdb:add_authorized_target
        exploitdb:create_custom_exploit exploitdb:preview_poc files:restore_file_version files:share_file
        files:upload_file findings:add_remediation findings:assign_finding findings:bulk_delete_findings
        findings:bulk_update_findings findings:create_saved_filter findings:link_findings
        findings:reclassify_finding findings:update_finding_status findings:update_remediation
        mutation_corpus:add_seeds mutation_corpus:create_corpus mutation_corpus:generate
        payloads:create_payload payloads:generate_validation_fixture payloads:update_payload
        platform_audit:cancel_run platform_audit:generate_report platform_audit:patch_finding
        platform_audit:upload_test_report purple_ops:add_case purple_ops:ai_task purple_ops:approve_deployment
        purple_ops:approve_exception purple_ops:approve_schedule purple_ops:assign
        purple_ops:attach_fixture_case purple_ops:attest purple_ops:campaign_profile purple_ops:control_assets
        purple_ops:create_connector purple_ops:create_control purple_ops:create_report purple_ops:create_rule
        purple_ops:create_scenario purple_ops:create_schedule purple_ops:create_source
        purple_ops:create_validation purple_ops:decide_scenario purple_ops:discard_dead_letter
        purple_ops:evaluate purple_ops:finish purple_ops:gap_maintenance purple_ops:import_agent_results
        purple_ops:import_records purple_ops:mark purple_ops:new_version purple_ops:pause_schedule
        purple_ops:policy_changed purple_ops:purge purple_ops:remediation purple_ops:reopen
        purple_ops:request_approval purple_ops:request_exception purple_ops:resume_schedule purple_ops:retest
        purple_ops:retire purple_ops:retry_dead_letter purple_ops:review_correlation purple_ops:review_rule
        purple_ops:rollback purple_ops:rotate_token purple_ops:rule_cve_mapping purple_ops:rule_metadata
        purple_ops:snapshot purple_ops:source_enabled purple_ops:start purple_ops:test_rule
        purple_ops:transition purple_ops:update_connector purple_ops:update_control purple_team:create_run
        purple_team:create_scenario purple_team:create_scenario_from_group purple_team:patch_phase
        purple_team:patch_run_status purple_team:update_lab_settings realtime:create_subscription
        rules:create_rule rules:update_rule
        saas_intake:create_intake saas_intake:update_intake saas_intake_discovery:apply_discovery_job
        scan_pipelines:cancel_run scan_pipelines:create_pipeline scan_pipelines:update_pipeline
        scan_pipelines:upload_node_file scans:bulk_delete_scans scans:bulk_export_scans scans:test_scan
        ssdlc:approval ssdlc:attach_scan ssdlc:create ssdlc:detect_ai_ml ssdlc:evidence ssdlc:finding
        ssdlc:notification ssdlc:retest ssdlc:update_finding ssdlc:validate_ai_ml templates:create_template
        templates:update_template tenant_assignment:assign tools:create_payload_set tools:save_request
        tools:stop_proxy workspaces:create_workspace workspaces:invite_to_workspace workspaces:share_item
    """,
    "governance workflow (review, approval, lifecycle); starts no scan": """
        agent_fleet:add_publisher agent_fleet:assign_policy agent_fleet:cancel_diagnostic
        agent_fleet:create_deployment agent_fleet:create_enrollment agent_fleet:create_policy
        agent_fleet:deployment_action agent_fleet:new_policy_version agent_fleet:register_capability
        agent_fleet:register_release agent_fleet:revoke_agent agent_fleet:revoke_capability
        agent_fleet:revoke_enrollment agent_fleet:revoke_policy agent_fleet:revoke_publisher
        agent_fleet:revoke_release campaigns:activate campaigns:add_member campaigns:add_version
        campaigns:cancel campaigns:change_scope campaigns:check_scope campaigns:complete campaigns:create_agent
        campaigns:create_campaign campaigns:evidence_delete campaigns:evidence_retention
        campaigns:export_evidence campaigns:integrity_run campaigns:link_evidence campaigns:link_finding
        campaigns:place_hold campaigns:propose_roe campaigns:put_group_map campaigns:put_policy
        campaigns:record_event campaigns:release_hold campaigns:renewal_token campaigns:request_activation
        campaigns:request_extension campaigns:request_resume campaigns:revoke_agent campaigns:revoke_cert
        campaigns:revoke_sessions campaigns:suspend campaigns:transfer_evidence campaigns:upload_evidence
        campaigns:verify_evidence campaigns:verify_uploaded_bundle campaigns:vote redteam_ops:activate_endpoint
        redteam_ops:add_anchor redteam_ops:cancel_task redteam_ops:controller_maintenance
        redteam_ops:create_enrollment redteam_ops:deactivate_controller redteam_ops:deactivate_endpoint
        redteam_ops:generate_payload redteam_ops:register_certificate
        redteam_ops:register_controller redteam_ops:register_endpoint redteam_ops:revoke_agent
        redteam_ops:revoke_certificate redteam_ops:revoke_controller redteam_ops:revoke_endpoint
        redteam_ops:revoke_enrollment redteam_ops:rotate_certificate redteam_ops:terminate_session
        redteam_ops:update_controller redteam_ops:update_endpoint redteam_ops:validate_chain
        validation:add_publisher validation:approve_module validation:cancel_plan validation:compatibility
        validation:create_plan validation:decide_plan validation:module_lifecycle validation:plan_from_path
        validation:preconditions validation:register_module validation:review_module validation:revise_plan
        validation:revoke_module validation:revoke_publisher validation:submit_plan
        validation:validate_input_route validation:validate_plan validation:verify_version
    """,
    "machine-to-machine ingest or webhook; no user plan involved": """
        agent_fleet:gw_cancellations agent_fleet:gw_sync billing:billing_webhook campaigns:gateway_enroll
        campaigns:gateway_heartbeat integrations:jira_inbound_webhook integrations:slack_inbound_webhook
        purple_ops:push redteam_ops:gw_enroll redteam_ops:gw_heartbeat redteam_ops:gw_task_result
    """,
    "opens a pull request for a stored finding; starts no scan": """
        remediation:generate_fix_pr
    """,
    "pauses, stops or resumes work that was already charged": """
        queue_jobs:cancel_job
        binary_analysis:pause_analysis binary_analysis:pause_fuzzing binary_analysis:resume_analysis
        binary_analysis:resume_fuzzing scans:pause_scan scans:resume_scan
    """,
    "platform administration or configuration; starts no scan": """
        backup:create_backup backup:restore_backup billing:billing_checkout billing:put_entitlements
        extensions:disable_extension extensions:enable_extension extensions:install_extension
        extensions:update_extension_config retention:create_policy retention:execute_policies
        settings:update_settings system:toggle_autonomous_mode ui:save_ui_preferences ui:set_theme
    """,
    "read-only stream": """
        siorf.api.websocket.router:websocket_binary_analysis_updates
        siorf.api.websocket.router:websocket_dashboard_updates
        siorf.api.websocket.router:websocket_finding_updates siorf.api.websocket.router:websocket_multi_scan
        siorf.api.websocket.router:websocket_scan_logs siorf.api.websocket.router:websocket_scan_updates
    """,
    "reads recorded ASM data only; contacts no target": """
        asm_monitoring:acknowledge_alert asm_monitoring:create_monitor asm_monitoring:run_monitor
        asm_monitoring:set_schedule
    """,
    "replays each operation through its own route, which applies its own check": """
        batch:execute_batch
    """,
    "reports which tools are installed": """
        binary_analysis:get_external_adapters_status
    """,
    "scores a bundled or supplied dataset; scans no target": """
        benchmarks:import_report benchmarks:start_run
    """,
    "synchronises reference data; scans no target": """
        attack_reference:sync cve_templates:sync_cve_templates exploit_intel:import_nvd_cache
        exploit_intel:sync_nvd_cache exploitdb:sync_exploitdb feed_intel:sync_feed_intel
        rulepacks:sync_rulepacks
    """,
    "system administrators only (exempt from plan limits)": """
        continuous_loop:add_target continuous_loop:scan_now continuous_loop:set_enabled
    """,
    "takes in results produced elsewhere; starts no scan": """
        attack_intelligence:import_oob_log leaked_credentials:change_retention leaked_credentials:change_status
        leaked_credentials:submit_incidents
    """,
    "the run is checked and charged when ScheduleService dispatches it": """
        schedules:create_schedule schedules:pause_schedule schedules:resume_schedule
        schedules:set_schedule_loop_enabled schedules:trigger_schedule schedules:update_schedule
    """,
}

EXEMPT = {key: reason for reason, keys in EXEMPT_BY_REASON.items() for key in keys.split()}
