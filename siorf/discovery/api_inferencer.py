"""
API Inferencer - Enhanced API schema inference

Infers API schema from JSON responses, detects parameters,
builds OpenAPI-like schema, detects versions/auth,
and supports OpenAPI/Swagger and GraphQL.
"""

import re
import json
from typing import Optional, Dict, Any, List
from urllib.parse import urlparse, urljoin
from dataclasses import dataclass, field

from siorf.utils.logger import Logger
from siorf.utils.parser import Parser
from siorf.utils.http_client import HTTPClient


@dataclass
class APISchema:
    """Represents an inferred API schema"""
    endpoint: str
    method: str
    parameters: Dict[str, Any] = field(default_factory=dict)
    response_structure: Dict[str, Any] = field(default_factory=dict)
    version: Optional[str] = None
    auth_type: Optional[str] = None


class APIInferencer:
    """
    API schema inferencer for SIORF.
    
    Intelligently infers API schemas from responses.
    Zero hardcoded schemas.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize API inferencer.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.parser = Parser()
        self.http_client = HTTPClient(config=self.config.get("http", {}))
    
    def infer_schema(
        self,
        responses: List[Dict[str, Any]],
        endpoint: str
    ) -> APISchema:
        """
        Infer API schema from responses.
        
        Args:
            responses: List of JSON response dictionaries
            endpoint: Endpoint URL
            
        Returns:
            APISchema instance
        """
        if not responses:
            return APISchema(endpoint=endpoint, method="GET")
        
        # Analyze all responses
        all_fields = {}
        field_types = {}
        identifiers = []
        
        for response in responses:
            if isinstance(response, dict):
                self._analyze_response(response, all_fields, field_types, identifiers)
        
        # Extract parameters from endpoint
        parameters = self._extract_parameters_from_url(endpoint)
        
        # Detect version
        version = self._detect_version(endpoint)
        
        # Detect auth type
        auth_type = self._detect_auth_type(responses)
        
        # Build response structure
        response_structure = self._build_response_structure(all_fields, field_types)
        
        return APISchema(
            endpoint=endpoint,
            method="GET",  # Will be inferred from actual requests
            parameters=parameters,
            response_structure=response_structure,
            version=version,
            auth_type=auth_type
        )
    
    def _analyze_response(
        self,
        data: Dict[str, Any],
        all_fields: Dict[str, Any],
        field_types: Dict[str, str],
        identifiers: List[str],
        prefix: str = ""
    ) -> None:
        """
        Recursively analyze response structure.
        
        Args:
            data: Response data
            all_fields: Dictionary to collect all fields
            field_types: Dictionary to collect field types
            identifiers: List to collect identifier fields
            prefix: Field name prefix
        """
        for key, value in data.items():
            full_key = f"{prefix}.{key}" if prefix else key
            
            # Track field
            all_fields[full_key] = value
            
            # Determine type
            value_type = type(value).__name__
            if full_key in field_types:
                # Update type if more specific
                if field_types[full_key] == "str" and value_type == "int":
                    field_types[full_key] = "mixed"
                elif field_types[full_key] != "mixed":
                    field_types[full_key] = value_type
            else:
                field_types[full_key] = value_type
            
            # Check if identifier
            if self._is_identifier(key, value):
                identifiers.append(full_key)
            
            # Recurse for nested objects
            if isinstance(value, dict):
                self._analyze_response(value, all_fields, field_types, identifiers, full_key)
            elif isinstance(value, list) and value and isinstance(value[0], dict):
                # Analyze first item in array
                self._analyze_response(value[0], all_fields, field_types, identifiers, f"{full_key}[]")
    
    def _is_identifier(self, key: str, value: Any) -> bool:
        """
        Check if field is likely an identifier.
        
        Args:
            key: Field name
            value: Field value
            
        Returns:
            True if likely identifier
        """
        # Identifier patterns (adaptive, not hardcoded)
        id_patterns = [
            r'^id$',
            r'^uuid$',
            r'^key$',
            r'^.*_id$',
            r'^.*Id$',
            r'^.*ID$'
        ]
        
        for pattern in id_patterns:
            if re.match(pattern, key, re.IGNORECASE):
                return True
        
        # Check UUID pattern
        if isinstance(value, str):
            uuid_pattern = r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            if re.match(uuid_pattern, value, re.IGNORECASE):
                return True
        
        return False
    
    def _extract_parameters_from_url(self, url: str) -> Dict[str, Any]:
        """
        Extract parameters from URL.
        
        Args:
            url: Endpoint URL
            
        Returns:
            Dictionary of parameters
        """
        parameters = {}
        
        # Extract path parameters
        path_params = re.findall(r'[:{]([^}/]+)[}/]', url)
        for param in path_params:
            parameters[param] = {
                "type": "string",  # Default
                "location": "path",
                "required": True
            }
        
        # Extract query parameters (if pattern exists)
        query_params = re.findall(r'[?&]([^=&]+)=', url)
        for param in query_params:
            parameters[param] = {
                "type": "string",
                "location": "query",
                "required": False
            }
        
        return parameters
    
    def _detect_version(self, endpoint: str) -> Optional[str]:
        """
        Detect API version from endpoint.
        
        Args:
            endpoint: Endpoint URL
            
        Returns:
            Version string or None
        """
        # Version patterns (adaptive)
        version_patterns = [
            r'/v(\d+(?:\.\d+)?(?:-(?:alpha|beta|rc)\d*)?)/',
            r'/api/v(\d+(?:\.\d+)?(?:-(?:alpha|beta|rc)\d*)?)/',
            r'/version/(\d+(?:\.\d+)?(?:-(?:alpha|beta|rc)\d*)?)/'
        ]
        
        for pattern in version_patterns:
            match = re.search(pattern, endpoint, re.IGNORECASE)
            if match:
                return match.group(1)
        
        return None
    
    def _detect_auth_type(self, responses: List[Dict[str, Any]]) -> Optional[str]:
        """
        Detect authentication type from responses.
        
        Args:
            responses: List of responses
            
        Returns:
            Auth type or None
        """
        # Check for auth-related fields in responses
        for response in responses:
            if isinstance(response, dict):
                # Check for JWT patterns
                if any(x in str(k).lower() for k in response.keys() for x in ["token", "auth", "session"]):
                    return "token"
                if any("jwt" in str(k).lower() for k in response.keys()):
                    return "jwt"
                if any("bearer" in str(k).lower() for k in response.keys()):
                    return "bearer"
                if any("oauth" in str(k).lower() for k in response.keys()):
                    return "oauth2"
        
        return None
    
    def _build_response_structure(
        self,
        all_fields: Dict[str, Any],
        field_types: Dict[str, str]
    ) -> Dict[str, Any]:
        """
        Build response structure schema.
        
        Args:
            all_fields: All discovered fields
            field_types: Field type mappings
            
        Returns:
            Response structure dictionary
        """
        structure = {}
        
        for field, value in all_fields.items():
            field_type = field_types.get(field, "unknown")
            
            # Build nested structure
            parts = field.split(".")
            current = structure
            
            for i, part in enumerate(parts):
                if i == len(parts) - 1:
                    # Leaf node
                    current[part] = {
                        "type": field_type,
                        "example": value
                    }
                else:
                    # Intermediate node
                    if part not in current:
                        current[part] = {}
                    current = current[part]
        
        return structure
    
    def identify_primary_keys(self, data: Dict[str, Any]) -> List[str]:
        """
        Identify primary key fields.
        
        Args:
            data: Response data
            
        Returns:
            List of primary key field names
        """
        keys = []
        
        for key, value in data.items():
            if self._is_identifier(key, value):
                keys.append(key)
        
        return keys
    
    def find_relationships(
        self,
        responses: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Find relationships between resources.
        
        Args:
            responses: List of responses
            
        Returns:
            List of relationship dictionaries
        """
        relationships = []
        
        # Analyze responses for foreign key patterns
        for response in responses:
            if isinstance(response, dict):
                for key, value in response.items():
                    # Check for foreign key patterns
                    if self._is_foreign_key(key, value):
                        relationships.append({
                            "field": key,
                            "type": "foreign_key",
                            "target": self._infer_target_resource(key)
                        })
        
        return relationships
    
    def _is_foreign_key(self, key: str, value: Any) -> bool:
        """Check if field is likely a foreign key."""
        fk_patterns = [
            r'^.*_id$',
            r'^.*Id$',
            r'^user_id$',
            r'^owner_id$',
            r'^parent_id$'
        ]
        
        for pattern in fk_patterns:
            if re.match(pattern, key, re.IGNORECASE):
                return True
        
        return False
    
    def _infer_target_resource(self, fk_field: str) -> str:
        """Infer target resource from foreign key field name."""
        # Remove _id suffix
        resource = re.sub(r'_id$', '', fk_field, flags=re.IGNORECASE)
        resource = re.sub(r'Id$', '', resource)
        return resource or "unknown"
    
    async def detect_openapi(self, base_url: str) -> Optional[Dict[str, Any]]:
        """
        Detect and parse OpenAPI/Swagger specification.
        
        Args:
            base_url: Base URL to check for OpenAPI spec
            
        Returns:
            OpenAPI spec dictionary or None
        """
        # Common OpenAPI/Swagger paths (algorithmic)
        openapi_paths = [
            "/swagger.json",
            "/swagger.yaml",
            "/swagger.yml",
            "/openapi.json",
            "/openapi.yaml",
            "/openapi.yml",
            "/api-docs",
            "/api-docs/swagger.json",
            "/v1/swagger.json",
            "/v2/swagger.json",
            "/v3/swagger.json",
            "/v1/openapi.json",
            "/v2/openapi.json",
            "/v3/openapi.json",
            "/.well-known/openapi.yaml",
            "/api/swagger.json",
            "/docs/swagger.json",
            "/swagger/v1/swagger.json"
        ]
        
        for path in openapi_paths:
            try:
                url = urljoin(base_url, path)
                response = await self.http_client.get(url)
                
                if response.status_code == 200:
                    try:
                        content = response.body.decode('utf-8')
                        # Try JSON first
                        try:
                            spec = json.loads(content)
                        except json.JSONDecodeError:
                            # Try YAML (would need yaml library, but we'll try basic parsing)
                            spec = self._parse_yaml_basic(content)
                        
                        if spec and ("openapi" in spec or "swagger" in spec):
                            self.logger.info(f"Found OpenAPI spec at {url}")
                            return spec
                    except Exception as e:
                        self.logger.debug(f"Failed to parse OpenAPI spec: {e}")
                        continue
            except Exception:
                continue
        
        return None
    
    def parse_openapi_spec(self, spec: Dict[str, Any], base_url: str) -> List[Dict[str, Any]]:
        """
        Expand a parsed OpenAPI 3.x / Swagger 2.0 document into the same
        endpoint_data shape orchestrator._run_discovery already uses for
        crawler/JS/GraphQL-derived endpoints: {"url", "method",
        "parameters", "context", "source"}.

        This only enumerates operations - it does not validate the spec
        against the OpenAPI JSON Schema (no jsonschema/openapi-spec-validator
        dependency in this codebase), so a malformed spec may produce a
        partial or empty endpoint list rather than raising.

        Server URL resolution: OpenAPI 3.x specs may declare `servers`
        entries pointing at a different host than the one the spec was
        fetched from (e.g. a spec served from a docs subdomain that
        describes a separate api.* host) - the first `servers[0].url` is
        used as the base if present and absolute, falling back to base_url
        (the URL the spec itself was fetched from) otherwise. Callers are
        responsible for scope-validating the resolved endpoint URLs before
        attacking them, same as any other discovery source.
        """
        endpoints: List[Dict[str, Any]] = []
        paths = spec.get("paths")
        if not isinstance(paths, dict):
            return endpoints

        resolved_base = self._resolve_openapi_server(spec, base_url)
        components = spec.get("components", {}) if isinstance(spec.get("components"), dict) else {}
        definitions = spec.get("definitions", {}) if isinstance(spec.get("definitions"), dict) else {}

        http_methods = {"get", "post", "put", "delete", "patch", "options", "head"}
        for path, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue
            path_level_params = path_item.get("parameters", []) if isinstance(path_item.get("parameters"), list) else []

            for method, operation in path_item.items():
                if method.lower() not in http_methods or not isinstance(operation, dict):
                    continue

                param_names: List[str] = []
                for param in [*path_level_params, *(operation.get("parameters", []) or [])]:
                    param = self._resolve_ref(param, spec)
                    if isinstance(param, dict) and param.get("name"):
                        param_names.append(str(param["name"]))

                # requestBody (OpenAPI 3.x) / body parameter (Swagger 2.0)
                # schema properties are also surfaced as parameter names -
                # attack engines test named parameters regardless of
                # whether they travel in the query string or a JSON body.
                request_body = self._resolve_ref(operation.get("requestBody"), spec)
                if isinstance(request_body, dict):
                    for media in (request_body.get("content", {}) or {}).values():
                        schema = self._resolve_ref((media or {}).get("schema"), spec)
                        param_names.extend(self._schema_property_names(schema, spec))

                try:
                    full_url = urljoin(resolved_base if resolved_base.endswith("/") else resolved_base + "/",
                                        path.lstrip("/"))
                except Exception:
                    continue

                endpoints.append({
                    "url": full_url,
                    "method": method.upper(),
                    "parameters": sorted(set(param_names)),
                    "context": "openapi",
                    "source": "openapi_spec",
                })

        return endpoints

    def parse_postman_collection(self, collection: Dict[str, Any], base_url: str) -> List[Dict[str, Any]]:
        """
        Expand a Postman Collection v2.x export into the same endpoint_data
        shape as parse_openapi_spec() - {"url", "method", "parameters",
        "context", "source"} - so it plugs into the identical discovery
        code path with zero attack-engine changes.

        Postman collections nest requests inside folders ("item" arrays
        containing either a "request" or further "item" arrays), so this
        walks the tree recursively rather than assuming a flat list.
        {{variable}} placeholders in URLs are left as literal text (the
        same approach OpenAPI path templates like {id} already use here -
        callers/attack engines treat them as opaque path segments, not
        resolved values), since resolving Postman environment variables
        would require an environment export this method doesn't receive.
        """
        endpoints: List[Dict[str, Any]] = []
        items = collection.get("item")
        if not isinstance(items, list):
            return endpoints

        def walk(nodes: List[Any]) -> None:
            for node in nodes:
                if not isinstance(node, dict):
                    continue
                if isinstance(node.get("item"), list):
                    walk(node["item"])
                    continue
                request = node.get("request")
                if not isinstance(request, dict):
                    continue

                method = str(request.get("method") or "GET").upper()

                url_field = request.get("url")
                raw_url: Optional[str] = None
                query_params: List[str] = []
                if isinstance(url_field, str):
                    raw_url = url_field
                elif isinstance(url_field, dict):
                    raw_url = url_field.get("raw")
                    for q in url_field.get("query", []) or []:
                        if isinstance(q, dict) and q.get("key"):
                            query_params.append(str(q["key"]))
                if not raw_url:
                    continue

                try:
                    full_url = raw_url if raw_url.startswith(("http://", "https://")) else urljoin(base_url, raw_url.lstrip("/"))
                except Exception:
                    continue

                param_names = list(query_params)
                body = request.get("body")
                if isinstance(body, dict):
                    mode = body.get("mode")
                    if mode == "urlencoded":
                        for item in body.get("urlencoded", []) or []:
                            if isinstance(item, dict) and item.get("key"):
                                param_names.append(str(item["key"]))
                    elif mode == "formdata":
                        for item in body.get("formdata", []) or []:
                            if isinstance(item, dict) and item.get("key"):
                                param_names.append(str(item["key"]))
                    elif mode == "raw" and body.get("raw"):
                        try:
                            parsed_body = json.loads(body["raw"])
                            if isinstance(parsed_body, dict):
                                param_names.extend(str(k) for k in parsed_body.keys())
                        except Exception:
                            pass

                endpoints.append({
                    "url": full_url,
                    "method": method,
                    "parameters": sorted(set(param_names)),
                    "context": "api",
                    "source": "postman_collection",
                })

        walk(items)
        return endpoints

    def _resolve_openapi_server(self, spec: Dict[str, Any], base_url: str) -> str:
        servers = spec.get("servers")
        if isinstance(servers, list) and servers:
            server_url = (servers[0] or {}).get("url") if isinstance(servers[0], dict) else None
            if server_url:
                if server_url.startswith(("http://", "https://")):
                    return server_url.rstrip("/")
                # Relative server URL (e.g. "/api") - resolve against base_url.
                return urljoin(base_url, server_url).rstrip("/")
        # Swagger 2.0: host + basePath (both optional)
        host = spec.get("host")
        if host:
            scheme = (spec.get("schemes") or ["https"])[0]
            base_path = spec.get("basePath", "")
            return f"{scheme}://{host}{base_path}".rstrip("/")
        return base_url.rstrip("/")

    def _resolve_ref(self, node: Any, spec: Dict[str, Any], _depth: int = 0) -> Any:
        """Resolve a single local `$ref` (e.g. "#/components/schemas/User"). Bounded depth avoids
        infinite recursion on a spec with a circular $ref chain."""
        if not isinstance(node, dict) or _depth > 10:
            return node
        ref = node.get("$ref")
        if not isinstance(ref, str) or not ref.startswith("#/"):
            return node
        target = spec
        for raw_part in ref[2:].split("/"):
            # RFC 6901 JSON Pointer escaping: ~1 -> "/", ~0 -> "~". Order
            # matters (~1 before ~0) since decoding ~0 first would corrupt
            # a literal "~1" sequence that should stay as "~1"->"/"
            part = raw_part.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, dict) or part not in target:
                return node
            target = target[part]
        return self._resolve_ref(target, spec, _depth + 1) if isinstance(target, dict) and "$ref" in target else target

    def _schema_property_names(self, schema: Any, spec: Dict[str, Any], _depth: int = 0) -> List[str]:
        schema = self._resolve_ref(schema, spec)
        if not isinstance(schema, dict) or _depth > 5:
            return []
        properties = schema.get("properties")
        if isinstance(properties, dict):
            return list(properties.keys())
        # array schema wrapping an object - surface the item schema's properties
        items = schema.get("items")
        if isinstance(items, dict):
            return self._schema_property_names(items, spec, _depth + 1)
        return []

    def _parse_yaml_basic(self, content: str) -> Optional[Dict[str, Any]]:
        """
        Basic YAML parsing (fallback if yaml library not available).
        
        Args:
            content: YAML content
            
        Returns:
            Parsed dictionary or None
        """
        # Very basic YAML parsing for simple cases
        # For production, should use PyYAML
        try:
            import yaml
            return yaml.safe_load(content)
        except ImportError:
            self.logger.debug("YAML library not available, skipping YAML parsing")
            return None
    
    async def detect_graphql(self, base_url: str) -> Optional[Dict[str, Any]]:
        """
        Detect GraphQL endpoint and extract schema.
        
        Args:
            base_url: Base URL to check for GraphQL
            
        Returns:
            GraphQL schema information or None
        """
        # Common GraphQL paths (algorithmic)
        graphql_paths = [
            "/graphql",
            "/graphql/",
            "/api/graphql",
            "/v1/graphql",
            "/query",
            "/graphql/v1",
            "/graphql/console",
            "/altair",
            "/explorer"
        ]
        
        for path in graphql_paths:
            try:
                url = urljoin(base_url, path)
                # Try introspection query
                introspection_query = {
                    "query": """
                    {
                        __schema {
                            queryType {
                                name
                            }
                            mutationType {
                                name
                            }
                            types {
                                name
                                kind
                            }
                        }
                    }
                    """
                }
                
                response = await self.http_client.post(
                    url,
                    data=json.dumps(introspection_query),
                    headers={"Content-Type": "application/json"}
                )
                
                if response.status_code == 200:
                    try:
                        result = json.loads(response.body.decode('utf-8'))
                        if "__schema" in result.get("data", {}):
                            self.logger.info(f"Found GraphQL endpoint at {url}")
                            return {
                                "endpoint": url,
                                "schema": result.get("data", {}).get("__schema", {})
                            }
                    except Exception as e:
                        self.logger.debug(f"Failed to parse GraphQL response: {e}")
                        continue
            except Exception:
                continue

        return None

    def expand_graphql_operations(self, endpoint: str, schema: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Expand a GraphQL introspection __schema payload (as returned by
        detect_graphql) into individual query/mutation endpoint_data
        entries, one per operation, instead of the single opaque POST
        endpoint detect_graphql() adds on its own.

        Each entry's "url" stays the single GraphQL endpoint (all GraphQL
        operations POST to the same URL) but "parameters" carries the
        operation's argument names and a "graphql_operation" key carries
        the operation name/type/kind - attack engines that special-case
        context="graphql" (e.g. IDOR/auth-bypass probing per operation
        instead of treating the endpoint as one opaque target) read this
        to build a real query/mutation body rather than guessing.

        This performs no extra HTTP requests - schema is exactly what the
        introspection query in detect_graphql() already fetched - so
        calling this is only as intrusive as the single POST that already
        ran; it does not re-probe the target.
        """
        endpoints: List[Dict[str, Any]] = []
        query_type_name = (schema.get("queryType") or {}).get("name")
        mutation_type_name = (schema.get("mutationType") or {}).get("name")
        types_by_name = {
            t.get("name"): t for t in (schema.get("types") or []) if isinstance(t, dict) and t.get("name")
        }

        def operations_for(type_name: Optional[str], op_kind: str) -> None:
            if not type_name or type_name not in types_by_name:
                return
            fields = types_by_name[type_name].get("fields") or []
            for field in fields:
                if not isinstance(field, dict) or not field.get("name"):
                    continue
                arg_names = [
                    str(arg["name"]) for arg in (field.get("args") or [])
                    if isinstance(arg, dict) and arg.get("name")
                ]
                endpoints.append({
                    "url": endpoint,
                    "method": "POST",
                    "parameters": sorted(set(arg_names)) or ["query", "variables"],
                    "context": "graphql",
                    "source": "graphql_schema",
                    "graphql_operation": {
                        "name": field["name"],
                        "kind": op_kind,
                    },
                })

        operations_for(query_type_name, "query")
        operations_for(mutation_type_name, "mutation")
        return endpoints

    def infer_parameter_types(self, responses: List[Dict[str, Any]]) -> Dict[str, str]:
        """
        Infer parameter types from responses (enhanced).
        
        Args:
            responses: List of response dictionaries
            
        Returns:
            Dictionary of parameter_name -> type
        """
        param_types = {}
        
        for response in responses:
            if isinstance(response, dict):
                self._infer_types_recursive(response, param_types)
        
        return param_types
    
    def _infer_types_recursive(
        self,
        data: Any,
        param_types: Dict[str, str],
        prefix: str = ""
    ):
        """
        Recursively infer types from data structure.
        
        Args:
            data: Data to analyze
            param_types: Dictionary to update
            prefix: Field name prefix
        """
        if isinstance(data, dict):
            for key, value in data.items():
                field_name = f"{prefix}.{key}" if prefix else key
                
                if isinstance(value, bool):
                    param_types[field_name] = "boolean"
                elif isinstance(value, int):
                    param_types[field_name] = "integer"
                elif isinstance(value, float):
                    param_types[field_name] = "number"
                elif isinstance(value, str):
                    param_types[field_name] = "string"
                elif isinstance(value, list):
                    param_types[field_name] = "array"
                    if value and isinstance(value[0], dict):
                        self._infer_types_recursive(value[0], param_types, f"{field_name}[]")
                elif isinstance(value, dict):
                    param_types[field_name] = "object"
                    self._infer_types_recursive(value, param_types, field_name)
