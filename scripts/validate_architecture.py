"""
Architecture Validation Script

Validates clean architecture principles:
- No direct DB access in routers
- No circular imports
- Proper dependency injection
- Async patterns
"""

import os
import ast
import sys
from pathlib import Path
from typing import List, Dict, Set


class ArchitectureValidator:
    """Validates architecture compliance."""
    
    def __init__(self, base_path: str = "siorf"):
        self.base_path = Path(base_path)
        self.violations: List[str] = []
        self.warnings: List[str] = []
    
    def validate_no_direct_db_in_routers(self) -> bool:
        """Check that routers don't directly access database."""
        router_dir = self.base_path / "api" / "routers"
        if not router_dir.exists():
            return True
        
        for filepath in router_dir.glob("*.py"):
            if filepath.name == "__init__.py":
                continue
            
            with open(filepath, "r", encoding="utf-8") as f:
                content = f.read()
            
            # Check for direct database factory calls
            if "create_database()" in content and "auth.py" not in filepath.name:
                # Check if it's in a function body (not just type hints)
                try:
                    tree = ast.parse(content)
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Call):
                            if isinstance(node.func, ast.Call):
                                if isinstance(node.func.func, ast.Name) and node.func.func.id == "create_database":
                                    self.violations.append(
                                        f"{filepath.relative_to(self.base_path)}: Direct database creation"
                                    )
                except SyntaxError:
                    pass
            
            # Check for _get_db() or _db global variables
            if "_get_db()" in content or "_db =" in content:
                if "auth.py" not in filepath.name:  # Auth is special case
                    self.violations.append(
                        f"{filepath.relative_to(self.base_path)}: Uses _get_db() or _db global"
                    )
        
        return len(self.violations) == 0
    
    def validate_no_circular_imports(self) -> bool:
        """Check for circular import patterns."""
        # Check that routers don't import services that import routers
        router_dir = self.base_path / "api" / "routers"
        service_dir = self.base_path / "api" / "services"
        
        router_imports: Set[str] = set()
        service_imports: Set[str] = set()
        
        # Collect router imports
        for filepath in router_dir.glob("*.py"):
            with open(filepath, "r", encoding="utf-8") as f:
                content = f.read()
                # Check for service imports
                if "from ..services" in content or "from .services" in content:
                    router_imports.add(filepath.stem)
        
        # Collect service imports
        for filepath in service_dir.glob("*.py"):
            with open(filepath, "r", encoding="utf-8") as f:
                content = f.read()
                # Check for router imports (should not exist)
                if "from ..routers" in content or "from .routers" in content:
                    service_imports.add(filepath.stem)
                    self.violations.append(
                        f"{filepath.relative_to(self.base_path)}: Service imports router (circular dependency)"
                    )
        
        return len(service_imports) == 0
    
    def validate_dependency_injection(self) -> bool:
        """Check that services use dependency injection."""
        service_dir = self.base_path / "api" / "services"
        if not service_dir.exists():
            return True
        
        for filepath in service_dir.glob("*.py"):
            with open(filepath, "r", encoding="utf-8") as f:
                content = f.read()
            
            # Check that __init__ accepts db as parameter
            if "__init__" in content:
                try:
                    tree = ast.parse(content)
                    for node in ast.walk(tree):
                        if isinstance(node, ast.FunctionDef) and node.name == "__init__":
                            # Check parameters
                            param_names = [arg.arg for arg in node.args.args]
                            if "db" not in param_names:
                                self.warnings.append(
                                    f"{filepath.relative_to(self.base_path)}: __init__ doesn't accept 'db' parameter"
                                )
                except SyntaxError:
                    pass
        
        return True  # Warnings don't fail validation
    
    def validate_async_patterns(self) -> bool:
        """Check that async functions don't use blocking I/O."""
        violations = []
        
        for filepath in self.base_path.rglob("*.py"):
            if "test" in str(filepath) or "__pycache__" in str(filepath):
                continue
            
            with open(filepath, "r", encoding="utf-8") as f:
                content = f.read()
            
            # Check for async functions with blocking I/O
            if "async def" in content:
                try:
                    tree = ast.parse(content)
                    for node in ast.walk(tree):
                        if isinstance(node, ast.FunctionDef) and node.name.startswith("async"):
                            # Check for blocking I/O calls
                            for child in ast.walk(node):
                                if isinstance(child, ast.Call):
                                    if isinstance(child.func, ast.Name):
                                        if child.func.id in ["open", "file"]:
                                            # Check if it's not aiofiles
                                            violations.append(
                                                f"{filepath.relative_to(self.base_path)}: "
                                                f"Blocking I/O in async function {node.name}"
                                            )
                except SyntaxError:
                    pass
        
        self.violations.extend(violations)
        return len(violations) == 0
    
    def validate_all(self) -> Dict[str, bool]:
        """Run all validations."""
        results = {
            "no_direct_db_in_routers": self.validate_no_direct_db_in_routers(),
            "no_circular_imports": self.validate_no_circular_imports(),
            "dependency_injection": self.validate_dependency_injection(),
            "async_patterns": self.validate_async_patterns()
        }
        return results
    
    def print_report(self):
        """Print validation report."""
        print("=" * 60)
        print("Architecture Validation Report")
        print("=" * 60)
        
        results = self.validate_all()
        
        print("\nValidation Results:")
        for check, passed in results.items():
            status = "✅ PASS" if passed else "❌ FAIL"
            print(f"  {check}: {status}")
        
        if self.violations:
            print(f"\n❌ Violations ({len(self.violations)}):")
            for violation in self.violations:
                print(f"  - {violation}")
        
        if self.warnings:
            print(f"\n⚠️  Warnings ({len(self.warnings)}):")
            for warning in self.warnings:
                print(f"  - {warning}")
        
        print("\n" + "=" * 60)
        
        if self.violations:
            print("❌ Architecture validation FAILED")
            return False
        else:
            print("✅ Architecture validation PASSED")
            return True


if __name__ == "__main__":
    validator = ArchitectureValidator()
    success = validator.print_report()
    sys.exit(0 if success else 1)

