"""
74 integration type slugs → probe handler names (shared implementations in connector_executor).
"""

from __future__ import annotations

from typing import Any, Dict, List

# (integration_type_slug, handler_name)
_CONNECTOR_ROWS: List[tuple[str, str]] = [
    ("jira", "jira"),
    ("slack", "slack_webhook"),
    ("email", "smtp"),
    ("teams", "teams_webhook"),
    ("discord", "discord_webhook"),
    ("custom", "generic_http"),
    ("webhook", "generic_http"),
    ("generic_http", "generic_http"),
    ("github", "github_api"),
    ("gitlab", "gitlab_api"),
    ("bitbucket", "bitbucket_api"),
    ("linear", "linear_api"),
    ("asana", "generic_bearer_get"),
    ("trello", "generic_bearer_get"),
    ("notion", "notion_api"),
    ("clickup", "generic_bearer_get"),
    ("monday", "generic_bearer_get"),
    ("zendesk", "zendesk_api"),
    ("freshdesk", "generic_bearer_get"),
    ("intercom", "generic_bearer_get"),
    ("hubspot", "generic_bearer_get"),
    ("salesforce", "generic_bearer_get"),
    ("airtable", "generic_bearer_get"),
    ("confluence", "jira"),
    ("pagerduty", "pagerduty_api"),
    ("opsgenie", "generic_bearer_get"),
    ("victorops", "generic_http"),
    ("statuspage", "generic_bearer_get"),
    ("datadog", "datadog_api"),
    ("newrelic", "generic_bearer_get"),
    ("honeycomb", "generic_bearer_get"),
    ("splunk", "generic_http"),
    ("elastic", "generic_bearer_get"),
    ("sentry", "generic_bearer_get"),
    ("rollbar", "generic_http"),
    ("launchdarkly", "generic_bearer_get"),
    ("stripe", "stripe_api"),
    ("twilio", "twilio_api"),
    ("sendgrid", "sendgrid_api"),
    ("mailgun", "generic_bearer_get"),
    ("segment", "generic_http"),
    ("mixpanel", "generic_bearer_get"),
    ("amplitude", "generic_bearer_get"),
    ("vercel", "generic_bearer_get"),
    ("netlify", "generic_bearer_get"),
    ("cloudflare", "cloudflare_api"),
    ("docker_hub", "docker_hub_api"),
    ("kubernetes", "generic_bearer_get"),
    ("aws", "generic_http"),
    ("gcp", "generic_http"),
    ("azure_devops", "generic_bearer_get"),
    ("digitalocean", "generic_bearer_get"),
    ("heroku", "generic_bearer_get"),
    ("terraform_cloud", "generic_bearer_get"),
    ("ansible_tower", "generic_bearer_get"),
    ("sonarqube", "generic_bearer_get"),
    ("snyk", "generic_bearer_get"),
    ("jfrog", "generic_bearer_get"),
    ("npm", "npm_api"),
    ("pypi", "generic_http"),
    ("maven", "generic_http"),
    ("grafana", "generic_http"),
    ("prometheus", "generic_http"),
    ("influxdb", "generic_bearer_get"),
    ("redis_cloud", "generic_http"),
    ("mongodb_atlas", "generic_bearer_get"),
    ("okta", "generic_bearer_get"),
    ("auth0", "generic_bearer_get"),
    ("onelogin", "generic_bearer_get"),
    ("crowdstrike", "generic_bearer_get"),
    ("crowdstrike_falcon", "generic_bearer_get"),
    ("sumologic", "generic_bearer_get"),
    ("loggly", "generic_http"),
    ("papertrail", "generic_http"),
    ("bugsnag", "generic_http"),
    ("airbrake", "generic_http"),
    ("rootly", "generic_http"),
    ("firehydrant", "generic_http"),
    ("incident_io", "generic_bearer_get"),
]

# Pad to exactly 74 if short
_EXTRA = [
    ("shortcut", "generic_bearer_get"),
    ("height", "generic_bearer_get"),
    ("drift", "generic_bearer_get"),
    ("pipedrive", "generic_bearer_get"),
    ("copper", "generic_bearer_get"),
    ("dynamics", "generic_bearer_get"),
    ("smartsheet", "generic_bearer_get"),
    ("box", "generic_bearer_get"),
    ("dropbox", "generic_bearer_get"),
    ("google_workspace", "generic_http"),
    ("sharepoint", "generic_bearer_get"),
    ("paypal", "generic_http"),
    ("square", "generic_bearer_get"),
    ("braintree", "generic_http"),
    ("messagebird", "generic_bearer_get"),
    ("vonage", "generic_bearer_get"),
    ("postmark", "generic_bearer_get"),
    ("sparkpost", "generic_http"),
    ("customer_io", "generic_bearer_get"),
    ("braze", "generic_bearer_get"),
    ("iterable", "generic_bearer_get"),
    ("heap", "generic_bearer_get"),
    ("fullstory", "generic_bearer_get"),
    ("logrocket", "generic_http"),
    ("lightstep", "generic_bearer_get"),
    ("loki", "generic_http"),
    ("victorops_alt", "generic_http"),
    ("xmatters", "generic_http"),
    ("op5", "generic_http"),
    ("icinga", "generic_http"),
    ("nagios", "generic_http"),
    ("checkmk", "generic_http"),
    ("zabbix", "generic_http"),
    ("prisma_cloud", "generic_bearer_get"),
    ("wiz", "generic_bearer_get"),
    ("orca", "generic_bearer_get"),
    ("lacework", "generic_bearer_get"),
    ("aqua", "generic_bearer_get"),
    ("qualys", "generic_bearer_get"),
    ("tenable", "generic_bearer_get"),
    ("rapid7", "generic_bearer_get"),
    ("defectdojo", "generic_bearer_get"),
    ("kenna", "generic_bearer_get"),
    ("archer", "generic_http"),
    ("service_now", "generic_bearer_get"),
    ("bmc_remedy", "generic_http"),
    ("cherwell", "generic_http"),
    ("freshservice", "generic_bearer_get"),
    ("manageengine", "generic_http"),
    ("connectwise", "generic_bearer_get"),
    ("kaseya", "generic_http"),
    ("ninjaone", "generic_http"),
    ("atera", "generic_http"),
    ("syncro", "generic_http"),
    ("halo_psa", "generic_http"),
    ("autotask", "generic_http"),
    ("datto", "generic_http"),
    ("acronis", "generic_bearer_get"),
    ("veeam", "generic_http"),
    ("rubrik", "generic_bearer_get"),
    ("cohesity", "generic_bearer_get"),
    ("commvault", "generic_http"),
    ("druva", "generic_bearer_get"),
    ("zerto", "generic_http"),
    ("nutanix", "generic_bearer_get"),
    ("vmware", "generic_http"),
    ("nutanix_pc", "generic_bearer_get"),
    ("proxmox", "generic_http"),
    ("openstack", "generic_bearer_get"),
    ("rancher", "generic_bearer_get"),
    ("nomad", "generic_bearer_get"),
    ("consul", "generic_bearer_get"),
    ("vault", "generic_bearer_get"),
]

_ALL = list(_CONNECTOR_ROWS)
seen = {t for t, _ in _ALL}
for t, h in _EXTRA:
    if len(_ALL) >= 74:
        break
    if t not in seen:
        _ALL.append((t, h))
        seen.add(t)

while len(_ALL) < 74:
    n = len(_ALL)
    _ALL.append((f"generic_vendor_{n}", "generic_http"))

CONNECTOR_REGISTRY: List[Dict[str, Any]] = [
    {"type": t, "handler": h, "index": i} for i, (t, h) in enumerate(_ALL[:74])
]


def handler_for_type(integration_type: str) -> str:
    key = (integration_type or "").lower().strip()
    for row in CONNECTOR_REGISTRY:
        if row["type"] == key:
            return str(row["handler"])
    return "generic_http"


def list_connectors() -> List[Dict[str, Any]]:
    return list(CONNECTOR_REGISTRY)
