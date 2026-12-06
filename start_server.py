"""Alternative server startup script that avoids uvicorn reload issues"""
import uvicorn
import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

if __name__ == "__main__":
    # Use explicit app import instead of string reference
    from siorf.api.server import create_app
    
    app = create_app()
    
    # Run with uvicorn programmatically (more reliable than command line)
    # Check if port is available, if not use 8001
    import socket
    port = 8000
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(('127.0.0.1', port))
        sock.close()
    except OSError:
        print(f"Port {port} is already in use. Trying port 8001...")
        port = 8001
    
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=port,
        reload=False,  # Disable reload to avoid site module issues
        log_level="info"
    )

