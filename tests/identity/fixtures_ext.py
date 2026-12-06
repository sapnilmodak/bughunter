"""Provider-shaped documents for Active Directory (LDAP attributes + SDDL), Entra ID (Graph), Azure RBAC (ARM) and GCP IAM. Test inputs only."""
DSID = "S-1-5-21-111-222-333"
DOM = "DC=corp,DC=local"


def _u(name, rid, **kw):
    e = {"dn": f"CN={name},CN=Users,{DOM}", "objectClass": ["top", "person", "user"], "objectSid": f"{DSID}-{rid}", "sAMAccountName": name, "userAccountControl": 512}
    e.update(kw)
    return e


def _g(name, rid, members=(), **kw):
    e = {"dn": f"CN={name},CN=Users,{DOM}", "objectClass": ["top", "group"], "objectSid": f"{DSID}-{rid}", "sAMAccountName": name, "member": [f"CN={m},CN=Users,{DOM}" for m in members]}
    e.update(kw)
    return e


DCSYNC_ACES = "(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;%s-1108)(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;%s-1108)" % (DSID, DSID)


def ad_doc():
    return {"domain": "corp.local", "domain_sid": DSID, "entries": [
        {"dn": DOM, "objectClass": ["top", "domain", "domainDNS"], "objectSid": DSID, "nTSecurityDescriptor": "O:BAG:BAD:AI(A;;GA;;;DA)" + DCSYNC_ACES},
        _g("Domain Admins", 512, ["alice", "IT Admins"], nTSecurityDescriptor=f"O:DAG:DAD:(A;;GA;;;{DSID}-1105)(A;;GA;;;DA)"),
        _g("IT Admins", 1104, ["bob"], memberOf=[f"CN=Domain Admins,CN=Users,{DOM}"]),
        _g("Helpdesk", 1105, ["carol"]),
        _g("DnsAdmins", 1106),
        _u("alice", 1103, memberOf=[f"CN=Domain Admins,CN=Users,{DOM}"], nTSecurityDescriptor=f"O:DAG:DAD:(OA;;CR;00299570-246d-11d0-a768-00aa006e0529;;{DSID}-1105)", userAccountControl=66048, adminCount=1),
        _u("bob", 1107, memberOf=[f"CN=IT Admins,CN=Users,{DOM}"]),
        _u("carol", 1109, memberOf=[f"CN=Helpdesk,CN=Users,{DOM}"]),
        _u("svc-sql", 1110, servicePrincipalName=["MSSQLSvc/sql01.corp.local:1433"]),
        _u("svc-backup", 1108),
        _u("legacy", 1111, userAccountControl=0x400200),
        _u("delguy", 1112, userAccountControl=0x1000200, **{"msDS-AllowedToDelegateTo": ["cifs/dc01.corp.local"]}),
        _u("oldadmin", 1113, adminCount=1),
        {"dn": f"CN=DC01,OU=Domain Controllers,{DOM}", "objectClass": ["top", "computer"], "objectSid": f"{DSID}-1000", "sAMAccountName": "DC01$", "userAccountControl": 0x82000, "primaryGroupID": 516},
        {"dn": f"CN=WEB01,CN=Computers,{DOM}", "objectClass": ["top", "computer"], "objectSid": f"{DSID}-1201", "sAMAccountName": "WEB01$", "userAccountControl": 0x81000},
        {"dn": f"CN=partner.local,CN=System,{DOM}", "objectClass": ["trustedDomain"], "trustPartner": "partner.local", "trustDirection": 3, "trustAttributes": 8},
    ]}


# ------------------------------------------------------------------------------------------------ Entra
def entra_doc():
    return {"tenant": "t1",
            "users": [{"id": "u-admin", "displayName": "Ada Admin", "userPrincipalName": "ada@x", "userType": "Member", "signInActivity": {"lastSignInDateTime": "2099-01-01T00:00:00Z"}},
                      {"id": "u-guest", "displayName": "Gus Guest", "userPrincipalName": "gus_ext#EXT#@x", "userType": "Guest"},
                      {"id": "u-dev", "displayName": "Dee Dev", "userPrincipalName": "dee@x", "userType": "Member"},
                      {"id": "u-appadm", "displayName": "App Admin", "userPrincipalName": "app@x", "userType": "Member"},
                      {"id": "u-stale", "displayName": "Stan Stale", "userPrincipalName": "stan@x", "userType": "Member", "signInActivity": {"lastSignInDateTime": "2020-01-01T00:00:00Z"}}],
            "groups": [{"id": "g-ops", "displayName": "Ops", "isAssignableToRole": True, "members": ["u-dev"]}],
            "servicePrincipals": [{"id": "sp-graph", "appId": "00000003-0000-0000-c000-000000000000", "displayName": "Microsoft Graph", "appRoles": [{"id": "r1", "value": "RoleManagement.ReadWrite.Directory"}, {"id": "r2", "value": "Mail.ReadWrite"}]},
                                  {"id": "sp-app", "appId": "app1", "displayName": "billing-app", "owners": ["u-dev"]}, {"id": "sp-low", "appId": "app2", "displayName": "report-app"}],
            "applications": [{"id": "app-obj", "appId": "app1", "displayName": "billing-app", "federatedIdentityCredentials": [{"issuer": "https://token.actions.githubusercontent.com", "subject": "repo:org/repo:ref:refs/heads/main"}]}],
            "directoryRoles": [{"id": "dr1", "displayName": "Global Administrator", "roleTemplateId": "62e90394", "members": ["u-admin", "u-stale"]},
                               {"id": "dr2", "displayName": "Privileged Role Administrator", "members": ["u-guest"]},
                               {"id": "dr3", "displayName": "Application Administrator", "members": ["u-appadm"]}],
            "appRoleAssignments": [{"principalId": "sp-app", "resourceId": "sp-graph", "appRoleId": "r1"}, {"principalId": "sp-low", "resourceId": "sp-graph", "appRoleId": "r2"}],
            "oauth2PermissionGrants": [{"clientId": "sp-low", "consentType": "AllPrincipals", "scope": "Mail.ReadWrite offline_access"}]}


# ------------------------------------------------------------------------------------------------ Azure
SUB = "/subscriptions/s1"
RG = "/subscriptions/s1/resourceGroups/rg1"
MG = "/providers/Microsoft.Management/managementGroups/mg1"
RD = lambda n: f"{SUB}/providers/Microsoft.Authorization/roleDefinitions/{n}"


def azure_doc():
    return {"scopes": [{"id": MG, "type": "managementGroup", "name": "root", "parent": None}, {"id": SUB, "type": "subscription", "name": "prod", "parent": MG}, {"id": RG, "type": "resourceGroup", "name": "rg1", "parent": SUB}],
            "roleDefinitions": [
                {"id": RD("owner"), "roleName": "Owner", "type": "BuiltInRole", "permissions": [{"actions": ["*"], "notActions": []}]},
                {"id": RD("contributor"), "roleName": "Contributor", "type": "BuiltInRole", "permissions": [{"actions": ["*"], "notActions": ["Microsoft.Authorization/*/Delete", "Microsoft.Authorization/*/Write", "Microsoft.Authorization/elevateAccess/Action"]}]},
                {"id": RD("reader"), "roleName": "Reader", "type": "BuiltInRole", "permissions": [{"actions": ["*/read"], "notActions": []}]},
                {"id": RD("blobreader"), "roleName": "Storage Blob Data Reader", "type": "BuiltInRole", "permissions": [{"actions": [], "dataActions": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"]}]},
                {"id": RD("custom"), "roleName": "Platform Wildcard", "type": "CustomRole", "permissions": [{"actions": ["Microsoft.Authorization/*", "Microsoft.Resources/*"], "notActions": []}]}],
            "principals": [{"id": "p-alice", "displayName": "alice", "type": "User"}, {"id": "p-bob", "displayName": "bob", "type": "User"}, {"id": "p-carol", "displayName": "carol", "type": "User"},
                           {"id": "p-ci", "displayName": "ci-pipeline", "type": "ServicePrincipal"}, {"id": "p-mi", "displayName": "mi-web", "type": "ManagedIdentity"}, {"id": "p-dave", "displayName": "dave", "type": "User"},
                           {"id": "p-erin", "displayName": "erin", "type": "User"}, {"id": "g-devs", "displayName": "devs", "type": "Group"}],
            "groupMembers": {"g-devs": ["p-carol"]},
            "roleAssignments": [
                {"id": "a1", "principalId": "p-alice", "principalType": "User", "roleDefinitionId": RD("owner"), "scope": SUB},
                {"id": "a2", "principalId": "p-bob", "principalType": "User", "roleDefinitionId": RD("contributor"), "scope": RG},
                {"id": "a3", "principalId": "g-devs", "principalType": "Group", "roleDefinitionId": RD("reader"), "scope": SUB},
                {"id": "a4", "principalId": "p-ci", "principalType": "ServicePrincipal", "roleDefinitionId": RD("contributor"), "scope": SUB},
                {"id": "a5", "principalId": "p-mi", "principalType": "ServicePrincipal", "roleDefinitionId": RD("blobreader"), "scope": RG},
                {"id": "a6", "principalId": "p-dave", "principalType": "User", "roleDefinitionId": RD("custom"), "scope": RG},
                {"id": "a7", "principalId": "p-erin", "principalType": "User", "roleDefinitionId": RD("owner"), "scope": SUB, "condition": "@Resource[Microsoft.Storage/storageAccounts:name] StringEquals 'x'", "conditionVersion": "2.0"}],
            "denyAssignments": [{"id": "d1", "denyAssignmentName": "no-vm-delete", "scope": RG, "permissions": [{"actions": ["Microsoft.Compute/virtualMachines/delete"]}],
                                 "principals": [{"id": "00000000-0000-0000-0000-000000000000", "type": "SystemDefined"}], "excludePrincipals": [{"id": "p-alice"}]}],
            "managedIdentities": [{"principalId": "p-mi", "resourceId": f"{RG}/providers/Microsoft.Compute/virtualMachines/web1"}]}


# ------------------------------------------------------------------------------------------------ GCP
def gcp_doc():
    return {"resources": [{"name": "organizations/1", "type": "organization", "parent": None}, {"name": "folders/2", "type": "folder", "parent": "organizations/1"},
                          {"name": "projects/p1", "type": "project", "parent": "folders/2"}, {"name": "projects/p2", "type": "project", "parent": "folders/2"}],
            "iam_policies": {
                "organizations/1": {"bindings": [{"role": "roles/owner", "members": ["user:admin@x.com"]}]},
                "folders/2": {"bindings": [{"role": "roles/editor", "members": ["group:devs@x.com"]}]},
                "projects/p1": {"bindings": [{"role": "roles/iam.serviceAccountTokenCreator", "members": ["user:dev@x.com"]}, {"role": "roles/owner", "members": ["serviceAccount:sa-deploy@p1.iam.gserviceaccount.com"]}]},
                "projects/p2": {"bindings": [{"role": "roles/viewer", "members": ["allAuthenticatedUsers"]}, {"role": "projects/p2/roles/deployer", "members": ["serviceAccount:ci@p2.iam.gserviceaccount.com"]},
                                             {"role": "roles/owner", "members": ["user:contractor@x.com"], "condition": {"title": "temp", "expression": "request.time < timestamp('2030-01-01T00:00:00Z')"}}]}},
            "roles": {"roles/viewer": {"includedPermissions": ["compute.instances.list", "storage.buckets.list"]}, "projects/p2/roles/deployer": {"includedPermissions": ["compute.instances.create", "iam.serviceAccounts.actAs"]}},
            "service_accounts": [{"email": "sa-deploy@p1.iam.gserviceaccount.com", "name": "projects/p1/serviceAccounts/sa-deploy@p1.iam.gserviceaccount.com", "uniqueId": "1"},
                                 {"email": "ci@p2.iam.gserviceaccount.com", "name": "projects/p2/serviceAccounts/ci@p2.iam.gserviceaccount.com", "uniqueId": "2"}],
            "workload_identity_pools": [{"name": "pool1", "providers": [{"name": "gh", "issuer": "https://token.actions.githubusercontent.com"}]}]}
