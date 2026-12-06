"""SSDLC workspace API."""
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response, UploadFile, File
from siorf.api.dependencies import get_database
from siorf.campaigns.gate import enforce_campaign_gate
from siorf.platform_audit.reporting import _csv_safe
from siorf.scanner_modules.access import ScannerAccessDenied, campaign_targets, check_run_access
import csv
import io
import os
from pydantic import BaseModel, Field
from siorf.api.auth.dependencies import get_current_user_dependency, require_permission
from siorf.api.auth.rbac import Permission, TenantScope, require_tenant_scope
from siorf.api.services.ssdlc_service import SSDLCService, SSDLCError, SSDLCForbidden, SSDLCNotFound, get_ssdlc_service
from siorf.billing.entitlements import charge_additional, require_entitlement
router=APIRouter(prefix="/api/v1/ssdlc",tags=["ssdlc"])
# Tenant isolation: every route needs a workspace the caller is a member of (X-Workspace-Id header
# or workspace_id query). ``{wid}`` is an SSDLC workspace and must belong to that tenant; one that
# does not gets the same 404 as one that does not exist.
async def tenant(x_workspace_id:Optional[str]=Header(None,alias="X-Workspace-Id"),workspace_id:Optional[str]=Query(None,max_length=128,description="Tenant workspace; membership is enforced"),u:Dict[str,Any]=Depends(get_current_user_dependency),db:Any=Depends(get_database))->TenantScope:
 return await require_tenant_scope(u,x_workspace_id,workspace_id,db)
async def _require_visible(s:SSDLCService,scope:TenantScope,*ids:str):
 for i in ids:
  if not await s.visible(i,scope):raise HTTPException(404,"SSDLC workspace not found")
async def tenant_of_wid(wid:str,scope:TenantScope=Depends(tenant),s:SSDLCService=Depends(get_ssdlc_service))->TenantScope:
 await _require_visible(s,scope,wid); return scope
class WorkspaceCreate(BaseModel): name:str=Field(...,min_length=2); intake_id:Optional[str]=None; release_name:str=""; framework_inventory:List[Dict[str,Any]]=[]
class EvidenceCreate(BaseModel): phase_id:str; control_id:str; status:str="passed"; evidence_type:str; reference:str=""; notes:str=""
class FindingCreate(BaseModel): title:str; severity:str="medium"; mappings:Dict[str,Any]={}; evidence_ids:List[str]=[]; remediation:str=""; owner:Optional[str]=Field(None,max_length=120); due_at:Optional[float]=None
class FindingUpdate(BaseModel): owner:Optional[str]=Field(None,max_length=120); due_at:Optional[float]=None; workflow_status:Optional[str]=Field(None,pattern="^(open|in_progress|fixed)$")
class ScanAttach(BaseModel): source:str=Field(..., pattern="^(sast|sca|secrets|container|scanner_module)$"); scan_id:str
class AIInventoryValidate(BaseModel): inventory:List[Dict[str,Any]]
class SCAAutodetect(BaseModel): scan_id:str
class PipelinePlan(BaseModel): target:str; modules:List[str]=Field(min_length=1); config:Dict[str,Any]={}
class ApprovalCreate(BaseModel): decision:str=Field(...,pattern="^(approved|rejected|exception)$"); reason:str=""; expires_at:Optional[float]=None
class NotificationCreate(BaseModel): channel:str=Field(...,pattern="^(email|slack|webhook)$"); destination:str; event:str="release_blocked"; payload:Dict[str,Any]={}
@router.get("")
async def listing(s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_READ)),scope:TenantScope=Depends(tenant)):return await s.list(scope)
@router.post("")
async def create(p:WorkspaceCreate,s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_WRITE)),scope:TenantScope=Depends(tenant)):
 try:return await s.create(p.model_dump(),u.get("user_id"),scope)
 except SSDLCNotFound as exc:raise HTTPException(404,str(exc)) from exc
@router.get("/compare")
async def compare(base:str,head:str,s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_READ)),scope:TenantScope=Depends(tenant)):
 # Declared before "/{wid}" so "compare" is not captured as a workspace id.
 await _require_visible(s,scope,base,head)
 r=await s.compare(base,head)
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 return r
@router.get("/{wid}")
async def detail(wid:str,s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_READ)),scope:TenantScope=Depends(tenant_of_wid)):
 r=await s.detail(wid)
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 return r
@router.post("/{wid}/evidence")
async def evidence(wid:str,p:EvidenceCreate,s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_WRITE)),scope:TenantScope=Depends(tenant_of_wid)):
 try:r=await s.evidence(wid,p.model_dump(),u.get("user_id"))
 except SSDLCError as exc:raise HTTPException(409,str(exc)) from exc
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 return r
@router.post("/{wid}/findings")
async def finding(wid:str,p:FindingCreate,s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_WRITE)),scope:TenantScope=Depends(tenant_of_wid)):
 r=await s.finding(wid,p.model_dump(),u.get("user_id"));
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 return r
@router.patch("/{wid}/findings/{fid}")
async def update_finding(wid:str,fid:str,p:FindingUpdate,s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_WRITE)),scope:TenantScope=Depends(tenant_of_wid)):
 try:r=await s.update_finding(wid,fid,p.model_dump(exclude_unset=True),u.get("user_id"))
 except SSDLCNotFound as exc:raise HTTPException(404,str(exc)) from exc
 except SSDLCError as exc:raise HTTPException(409,str(exc)) from exc
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 return r
@router.get("/{wid}/compliance")
async def compliance(wid:str,format:str="json",s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_READ)),scope:TenantScope=Depends(tenant_of_wid)):
 r=await s.compliance(wid)
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 if format=="csv":
  out=io.StringIO(); w=csv.writer(out); w.writerow(["framework","requirement","title","status","mapped_controls","missing_controls"])
  for fw in r["frameworks"]:
   for q in fw["requirements"]: w.writerow([fw["name"],q["ref"],q["title"],q["status"],"; ".join(q["controls"]),"; ".join(q["missing_controls"])])
  return Response(out.getvalue(),media_type="text/csv",headers={"Content-Disposition":f'attachment; filename="ssdlc-compliance-{wid}.csv"'})
 return r
@router.get("/{wid}/trend")
async def trend(wid:str,s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_READ)),scope:TenantScope=Depends(tenant_of_wid)):
 r=await s.trend(wid)
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 return r
@router.get("/{wid}/summary")
async def summary(wid:str,s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_READ)),scope:TenantScope=Depends(tenant_of_wid)):
 r=await s.summary(wid)
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 return r
@router.post("/{wid}/scans")
async def attach_scan(wid:str,p:ScanAttach,s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_WRITE)),scope:TenantScope=Depends(tenant_of_wid)):
 try:r=await s.attach_scan(wid,p.source,p.scan_id,u.get("user_id"),scope)
 except SSDLCNotFound as exc:raise HTTPException(404,str(exc)) from exc
 except ValueError as exc:raise HTTPException(409,str(exc)) from exc
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 return r
@router.get("/{wid}/release-gate")
async def release_gate(wid:str,s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_READ)),scope:TenantScope=Depends(tenant_of_wid)):
 r=await s.release_gate(wid)
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 return r
@router.post("/{wid}/ai-ml/validate")
async def validate_ai_ml(wid:str,p:AIInventoryValidate,s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_WRITE)),scope:TenantScope=Depends(tenant_of_wid)):
 r=await s.validate_ai_inventory(wid,p.inventory,u.get("user_id"))
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 return r
@router.post("/{wid}/ai-ml/detect-from-sca")
async def detect_ai_ml(wid:str,p:SCAAutodetect,s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_WRITE)),scope:TenantScope=Depends(tenant_of_wid)):
 try:r=await s.detect_ai_from_sca(wid,p.scan_id,u.get("user_id"),scope)
 except SSDLCNotFound as exc:raise HTTPException(404,str(exc)) from exc
 except ValueError as exc:raise HTTPException(409,str(exc)) from exc
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 return r
@router.post("/{wid}/ai-ml/analyze-codebase", dependencies=[Depends(require_entitlement("code_audit"))])
async def analyze_ai_codebase(wid:str,file:UploadFile=File(...),s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_WRITE)),scope:TenantScope=Depends(tenant_of_wid)):
 if not file.filename or not file.filename.endswith(".zip"): raise HTTPException(400,"Upload a source ZIP; submitted code is never executed")
 data=await file.read()
 _max=int(os.getenv("SIORF_SSDLC_MAX_ZIP_SIZE", str(2*1024*1024*1024)))
 if len(data)>_max: raise HTTPException(413,f"Source archive exceeds {_max} bytes")
 from siorf.ai_ml_assurance import AIMLAssuranceEngine
 try: result=AIMLAssuranceEngine().analyze_zip(data)
 except Exception as exc: raise HTTPException(400,f"Invalid source archive: {exc}") from exc
 r=await s.record_ai_audit(wid,file.filename,result,u.get("user_id"))
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 return r
@router.post("/{wid}/pipeline", dependencies=[Depends(require_entitlement("scanner_module"))])
async def pipeline(wid:str,p:PipelinePlan,s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_WRITE)),scope:TenantScope=Depends(tenant_of_wid),db:Any=Depends(get_database)):
 # Same gates as POST /scanner-modules/runs, applied to every module before any run is queued.
 for module_id in p.modules:
  try:
   await check_run_access(db,u,module_id,p.target,p.config,workspace_id=scope.workspace_id)
   targets=await campaign_targets(module_id,p.target,p.config)
  except ScannerAccessDenied as exc:raise HTTPException(exc.status_code,str(exc)) from exc
  if targets:
   # The campaign must live in the same tenant as this SSDLC workspace, however the caller named it.
   more={"extra_targets":targets[1:]} if len(targets)>1 else {}
   await enforce_campaign_gate(db,u,scope.workspace_id,p.config.get("campaign_id"),targets[0],"scanner_module",**more)
 await charge_additional(len(p.modules)-1) # the route took one scan; every further module run takes one more
 try:return await s.pipeline_plan(wid,p.target,p.modules,p.config,u.get("user_id"),scope)
 except ValueError as exc:raise HTTPException(409,str(exc)) from exc
@router.post("/{wid}/approvals")
async def approval(wid:str,p:ApprovalCreate,s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_APPROVE)),scope:TenantScope=Depends(tenant_of_wid)):
 if not u.get("user_id"):raise HTTPException(403,"An approval needs an identified user")
 try:r=await s.approval(wid,p.decision,str(u.get("username") or u["user_id"]),p.reason,p.expires_at,approver_user_id=str(u["user_id"]))
 except SSDLCForbidden as exc:raise HTTPException(403,str(exc)) from exc
 except SSDLCError as exc:raise HTTPException(409,str(exc)) from exc
 except RuntimeError as exc:raise HTTPException(503,str(exc)) from exc
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 return r
@router.post("/{wid}/notifications")
async def notification(wid:str,p:NotificationCreate,s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_WRITE)),scope:TenantScope=Depends(tenant_of_wid)):
 try:r=await s.notify(wid,p.channel,p.destination,p.event,p.payload)
 except SSDLCError as exc:raise HTTPException(422,str(exc)) from exc
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 return r
@router.get("/{wid}/report")
async def report(wid:str,format:str="json",s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_READ)),scope:TenantScope=Depends(tenant_of_wid)):
 r=await s.report(wid)
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 if format == "csv":
  out=io.StringIO(); writer=csv.DictWriter(out,fieldnames=["finding_id","title","severity","status","retest_status","remediation"]); writer.writeheader(); writer.writerows([{k:_csv_safe(f.get(k,"")) for k in writer.fieldnames} for f in r["findings"]]); return Response(out.getvalue(),media_type="text/csv",headers={"Content-Disposition":f'attachment; filename="ssdlc-{wid}.csv"'})
 if format == "pdf":
  from siorf.reporting.module_report import build_module_report_pdf
  pdf=build_module_report_pdf("SSDLC Assurance",r["workspace"]["name"],{"findings":r["findings"],"statistics":{"finding_count":len(r["findings"]),"release_decision":r["release_gate"]["decision"]}}); return Response(pdf,media_type="application/pdf",headers={"Content-Disposition":f'attachment; filename="ssdlc-{wid}.pdf"'})
 return r
class RetestRequest(BaseModel): source:Optional[str]=Field(None,pattern="^(sast|sca|secrets|container|scanner_module)$"); scan_id:Optional[str]=None
@router.post("/{wid}/findings/{fid}/retest/{status}")
async def retest(wid:str,fid:str,status:str,p:RetestRequest=RetestRequest(),s:SSDLCService=Depends(get_ssdlc_service),u:Dict[str,Any]=Depends(require_permission(Permission.SSDLC_WRITE)),scope:TenantScope=Depends(tenant_of_wid)):
 try:r=await s.retest(wid,fid,status,u.get("user_id"),p.source,p.scan_id,scope)
 except SSDLCNotFound as exc:raise HTTPException(404,str(exc)) from exc
 except SSDLCError as exc:raise HTTPException(409,str(exc)) from exc
 if not r:raise HTTPException(404,"SSDLC workspace not found")
 return r
