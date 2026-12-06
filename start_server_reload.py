"""Server startup with reload using import string"""
import uvicorn
import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

if __name__ == "__main__":
    # Use import string for reload to work properly
    uvicorn.run(
        "siorf.api.server:create_app",
        factory=True,  # Important: tells uvicorn it's a factory function
        host="127.0.0.1",
        port=8000,
        reload=True,
        reload_dirs=[str(project_root / "siorf")],  # Only watch siorf directory
        reload_includes=["*.py"],
        log_level="info"
    )

