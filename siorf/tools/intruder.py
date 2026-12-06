"""
Intruder - Burp Suite-like Intruder tool

Provides payload positions (Sniper, Battering ram, Pitchfork, Cluster bomb),
payload sets management, attack configuration, results analysis, and response comparison.
"""

import asyncio
import time
from typing import Optional, Dict, Any, List
from enum import Enum
from dataclasses import dataclass, field

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient


class PayloadPosition(Enum):
    """Payload position types"""
    SNIPER = "sniper"  # Single payload set, one position at a time
    BATTERING_RAM = "battering_ram"  # Single payload set, all positions same
    PITCHFORK = "pitchfork"  # Multiple payload sets, synchronized
    CLUSTER_BOMB = "cluster_bomb"  # Multiple payload sets, all combinations


@dataclass
class PayloadSet:
    """Payload set configuration"""
    name: str
    payloads: List[str]
    encoding: Optional[str] = None  # URL, HTML, Base64, etc.


@dataclass
class AttackConfig:
    """Attack configuration"""
    request_template: str  # HTTP request template with payload markers
    payload_positions: List[Dict[str, Any]]  # List of {position: str, payload_set: int}
    position_type: PayloadPosition = PayloadPosition.SNIPER
    threads: int = 1
    delay: float = 0.0
    follow_redirects: bool = True
    timeout: float = 30.0


@dataclass
class AttackResult:
    """Attack result"""
    request_number: int
    payload_combination: Dict[str, str]  # position -> payload
    response: Dict[str, Any]
    status_code: int
    response_time: float
    response_length: int
    matched_grep: List[str] = field(default_factory=list)
    extracted_grep: Dict[str, str] = field(default_factory=dict)


class Intruder:
    """
    Intruder tool for SIORF.
    
    Provides Burp Suite-like Intruder functionality with multiple
    payload position types and attack configurations.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize Intruder.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        self.http_client = HTTPClient(config=self.config.get("http", {}))
        
        # Attack state
        self.active_attacks: Dict[str, Dict[str, Any]] = {}
        self.attack_results: Dict[str, List[AttackResult]] = {}
        
        # Payload sets
        self.payload_sets: List[PayloadSet] = []
    
    def create_payload_set(
        self,
        name: str,
        payloads: List[str],
        encoding: Optional[str] = None
    ) -> PayloadSet:
        """
        Create a payload set.
        
        Args:
            name: Payload set name
            payloads: List of payload strings
            encoding: Optional encoding (URL, HTML, Base64)
            
        Returns:
            PayloadSet instance
        """
        payload_set = PayloadSet(name=name, payloads=payloads, encoding=encoding)
        self.payload_sets.append(payload_set)
        return payload_set
    
    def create_attack(
        self,
        request_template: str,
        payload_positions: List[Dict[str, Any]],
        position_type: str = "sniper",
        threads: int = 1,
        delay: float = 0.0,
        follow_redirects: bool = True,
        timeout: float = 30.0,
        grep_rules: Optional[List[str]] = None,
        extract_grep: Optional[Dict[str, str]] = None
    ) -> str:
        """
        Create and start an attack.
        
        Args:
            request_template: HTTP request template with payload markers
            payload_positions: List of {position: str, payload_set_index: int}
            position_type: Position type (sniper, battering_ram, pitchfork, cluster_bomb)
            threads: Number of concurrent threads
            delay: Delay between requests (seconds)
            follow_redirects: Whether to follow redirects
            timeout: Request timeout
            grep_rules: Optional grep rules to match in responses
            extract_grep: Optional extract grep patterns {name: pattern}
            
        Returns:
            Attack ID
        """
        attack_id = f"intruder_{int(time.time())}"
        
        # Parse position type
        try:
            pos_type = PayloadPosition(position_type.lower())
        except ValueError:
            pos_type = PayloadPosition.SNIPER
        
        # Create attack config
        config = AttackConfig(
            request_template=request_template,
            payload_positions=payload_positions,
            position_type=pos_type,
            threads=threads,
            delay=delay,
            follow_redirects=follow_redirects,
            timeout=timeout
        )
        
        # Store attack
        self.active_attacks[attack_id] = {
            "config": config,
            "status": "running",
            "started_at": time.time(),
            "grep_rules": grep_rules or [],
            "extract_grep": extract_grep or {},
            "results": []
        }
        self.attack_results[attack_id] = []
        
        # Start attack in background
        asyncio.create_task(self._run_attack(attack_id, config, grep_rules, extract_grep))
        
        self.logger.info(f"Started Intruder attack {attack_id}")
        
        return attack_id
    
    async def _run_attack(
        self,
        attack_id: str,
        config: AttackConfig,
        grep_rules: Optional[List[str]],
        extract_grep: Optional[Dict[str, str]]
    ) -> None:
        """Run attack asynchronously."""
        try:
            # Generate payload combinations based on position type
            combinations = self._generate_payload_combinations(config)
            
            self.logger.info(f"Attack {attack_id}: {len(combinations)} payload combinations")
            
            # Execute attacks
            semaphore = asyncio.Semaphore(config.threads)
            
            tasks = []
            for i, combination in enumerate(combinations):
                task = self._execute_request(
                    semaphore,
                    attack_id,
                    i + 1,
                    config.request_template,
                    combination,
                    config,
                    grep_rules,
                    extract_grep
                )
                tasks.append(task)
                
                # Add delay if configured
                if config.delay > 0:
                    await asyncio.sleep(config.delay)
            
            # Wait for all tasks
            await asyncio.gather(*tasks)
            
            # Mark as completed
            self.active_attacks[attack_id]["status"] = "completed"
            self.active_attacks[attack_id]["completed_at"] = time.time()
            
            self.logger.info(f"Attack {attack_id} completed: {len(self.attack_results[attack_id])} requests")
            
        except Exception as e:
            self.logger.error(f"Attack {attack_id} failed: {e}")
            self.active_attacks[attack_id]["status"] = "failed"
            self.active_attacks[attack_id]["error"] = str(e)
    
    def _generate_payload_combinations(self, config: AttackConfig) -> List[Dict[str, str]]:
        """
        Generate payload combinations based on position type.
        
        Args:
            config: Attack configuration
            
        Returns:
            List of payload combination dictionaries
        """
        combinations = []
        
        # Get payload sets
        payload_sets = []
        for pos in config.payload_positions:
            set_idx = pos.get("payload_set_index", 0)
            if set_idx < len(self.payload_sets):
                payload_sets.append(self.payload_sets[set_idx])
            else:
                # Fallback: empty payload set
                payload_sets.append(PayloadSet(name="empty", payloads=[""]))
        
        if not payload_sets:
            return []
        
        if config.position_type == PayloadPosition.SNIPER:
            # Single payload set, one position at a time
            for payload_set in payload_sets:
                for payload in payload_set.payloads:
                    combo = {}
                    for pos in config.payload_positions:
                        combo[pos["position"]] = payload
                    combinations.append(combo)
        
        elif config.position_type == PayloadPosition.BATTERING_RAM:
            # Single payload set, all positions same
            payload_set = payload_sets[0]
            for payload in payload_set.payloads:
                combo = {}
                for pos in config.payload_positions:
                    combo[pos["position"]] = payload
                combinations.append(combo)
        
        elif config.position_type == PayloadPosition.PITCHFORK:
            # Multiple payload sets, synchronized
            max_len = max(len(ps.payloads) for ps in payload_sets)
            for i in range(max_len):
                combo = {}
                for j, pos in enumerate(config.payload_positions):
                    payload_set = payload_sets[j] if j < len(payload_sets) else payload_sets[0]
                    payload = payload_set.payloads[i % len(payload_set.payloads)]
                    combo[pos["position"]] = payload
                combinations.append(combo)
        
        elif config.position_type == PayloadPosition.CLUSTER_BOMB:
            # Multiple payload sets, all combinations
            from itertools import product
            
            payload_lists = [ps.payloads for ps in payload_sets]
            for combo_list in product(*payload_lists):
                combo = {}
                for i, pos in enumerate(config.payload_positions):
                    combo[pos["position"]] = combo_list[i] if i < len(combo_list) else ""
                combinations.append(combo)
        
        return combinations
    
    async def _execute_request(
        self,
        semaphore: asyncio.Semaphore,
        attack_id: str,
        request_number: int,
        template: str,
        combination: Dict[str, str],
        config: AttackConfig,
        grep_rules: Optional[List[str]],
        extract_grep: Optional[Dict[str, str]]
    ) -> None:
        """Execute a single request."""
        async with semaphore:
            try:
                # Replace payload markers in template
                request = template
                for position, payload in combination.items():
                    marker = f"§{position}§"
                    request = request.replace(marker, payload)
                
                # Parse and execute request
                response = await self._parse_and_execute(request, config)
                
                # Apply grep rules
                matched_grep = []
                if grep_rules:
                    body = str(response.get("body", "")).lower()
                    for rule in grep_rules:
                        if rule.lower() in body:
                            matched_grep.append(rule)
                
                # Extract grep
                extracted_grep = {}
                if extract_grep:
                    body = str(response.get("body", ""))
                    import re
                    for name, pattern in extract_grep.items():
                        match = re.search(pattern, body)
                        if match:
                            extracted_grep[name] = match.group(1) if match.groups() else match.group(0)
                
                # Create result
                result = AttackResult(
                    request_number=request_number,
                    payload_combination=combination,
                    response=response,
                    status_code=response.get("status_code", 0),
                    response_time=response.get("elapsed_time", 0.0),
                    response_length=len(str(response.get("body", ""))),
                    matched_grep=matched_grep,
                    extracted_grep=extracted_grep
                )
                
                self.attack_results[attack_id].append(result)
                self.active_attacks[attack_id]["results"].append(result)
                
            except Exception as e:
                self.logger.warning(f"Request {request_number} failed: {e}")
    
    async def _parse_and_execute(
        self,
        request: str,
        config: AttackConfig
    ) -> Dict[str, Any]:
        """
        Parse HTTP request string and execute.
        
        Args:
            request: HTTP request string
            config: Attack configuration
            
        Returns:
            Response dictionary
        """
        # Parse request (simple parser)
        lines = request.split('\n')
        if not lines:
            raise ValueError("Empty request")
        
        # Parse request line
        request_line = lines[0].strip()
        parts = request_line.split()
        if len(parts) < 3:
            raise ValueError("Invalid request line")
        
        method = parts[0]
        url = parts[1]
        
        # Parse headers
        headers = {}
        body = ""
        in_body = False
        
        for line in lines[1:]:
            line = line.strip()
            if not line:
                in_body = True
                continue
            
            if not in_body:
                if ':' in line:
                    key, value = line.split(':', 1)
                    headers[key.strip()] = value.strip()
            else:
                body += line + '\n'
        
        # Execute request
        if method.upper() == "GET":
            response = await self.http_client.get(
                url,
                headers=headers,
                timeout=config.timeout,
                allow_redirects=config.follow_redirects
            )
        elif method.upper() == "POST":
            response = await self.http_client.post(
                url,
                headers=headers,
                data=body,
                timeout=config.timeout,
                allow_redirects=config.follow_redirects
            )
        else:
            # Use generic request method
            response = await self.http_client.request(
                method,
                url,
                headers=headers,
                data=body if body else None,
                timeout=config.timeout,
                allow_redirects=config.follow_redirects
            )
        
        return {
            "status_code": response.status_code,
            "headers": dict(response.headers),
            "body": response.body,
            "elapsed_time": response.elapsed_time if hasattr(response, 'elapsed_time') else 0.0
        }
    
    def get_attack_status(self, attack_id: str) -> Optional[Dict[str, Any]]:
        """
        Get attack status.
        
        Args:
            attack_id: Attack ID
            
        Returns:
            Status dictionary or None
        """
        if attack_id not in self.active_attacks:
            return None
        
        attack = self.active_attacks[attack_id]
        results = self.attack_results.get(attack_id, [])
        
        return {
            "attack_id": attack_id,
            "status": attack["status"],
            "started_at": attack.get("started_at"),
            "completed_at": attack.get("completed_at"),
            "total_requests": len(results),
            "completed_requests": len([r for r in results if r]),
            "config": {
                "position_type": attack["config"].position_type.value,
                "threads": attack["config"].threads
            }
        }
    
    def get_attack_results(
        self,
        attack_id: str,
        filter_status: Optional[int] = None,
        filter_grep: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Get attack results with optional filtering.
        
        Args:
            attack_id: Attack ID
            filter_status: Optional status code filter
            filter_grep: Optional grep match filter
            
        Returns:
            List of result dictionaries
        """
        if attack_id not in self.attack_results:
            return []
        
        results = self.attack_results[attack_id]
        
        # Apply filters
        filtered = results
        if filter_status is not None:
            filtered = [r for r in filtered if r.status_code == filter_status]
        
        if filter_grep:
            filtered = [r for r in filtered if filter_grep in r.matched_grep]
        
        # Convert to dictionaries
        return [
            {
                "request_number": r.request_number,
                "payload_combination": r.payload_combination,
                "status_code": r.status_code,
                "response_time": r.response_time,
                "response_length": r.response_length,
                "matched_grep": r.matched_grep,
                "extracted_grep": r.extracted_grep
            }
            for r in filtered
        ]
    
    def compare_responses(
        self,
        attack_id: str,
        baseline_request_number: int
    ) -> Dict[str, Any]:
        """
        Compare responses with baseline.
        
        Args:
            attack_id: Attack ID
            baseline_request_number: Baseline request number
            
        Returns:
            Comparison dictionary
        """
        if attack_id not in self.attack_results:
            return {}
        
        results = self.attack_results[attack_id]
        
        # Find baseline
        baseline = None
        for r in results:
            if r.request_number == baseline_request_number:
                baseline = r
                break
        
        if not baseline:
            return {}
        
        # Compare all results with baseline
        comparisons = []
        for result in results:
            if result.request_number == baseline_request_number:
                continue
            
            diff = {
                "request_number": result.request_number,
                "status_code_diff": result.status_code != baseline.status_code,
                "length_diff": abs(result.response_length - baseline.response_length),
                "time_diff": abs(result.response_time - baseline.response_time),
                "grep_diff": set(result.matched_grep) != set(baseline.matched_grep)
            }
            comparisons.append(diff)
        
        return {
            "baseline": baseline_request_number,
            "comparisons": comparisons
        }

