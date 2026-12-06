"""Script to stop any running server on port 8000"""
import socket
import subprocess
import sys

def find_process_using_port(port):
    """Find process ID using the specified port"""
    try:
        result = subprocess.run(
            ['netstat', '-ano'],
            capture_output=True,
            text=True,
            shell=True
        )
        
        for line in result.stdout.split('\n'):
            if f':{port}' in line and 'LISTENING' in line:
                parts = line.split()
                if len(parts) >= 5:
                    return int(parts[-1])
    except Exception as e:
        print(f"Error finding process: {e}")
    return None

def stop_server(port=8000):
    """Stop server running on specified port"""
    pid = find_process_using_port(port)
    
    if pid:
        print(f"Found process {pid} using port {port}")
        try:
            subprocess.run(['taskkill', '/F', '/PID', str(pid)], check=True)
            print(f"Successfully stopped process {pid}")
            return True
        except subprocess.CalledProcessError as e:
            print(f"Failed to stop process: {e}")
            return False
    else:
        print(f"No process found using port {port}")
        return False

if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    stop_server(port)

