#!/usr/bin/env python3
"""
Generate .env file with secure random secrets for ANAVESHAK Docker deployment.
"""

import base64
import secrets
import os
from pathlib import Path

def generate_secrets():
    """Generate secure random secrets."""
    return {
        'JWT_SECRET_KEY': secrets.token_hex(32),
        'POSTGRES_PASSWORD': secrets.token_urlsafe(32),
        'REDIS_PASSWORD': secrets.token_urlsafe(24),
        'SIORF_DUMMY_PASSWORD_HASH': secrets.token_hex(32),
        # Fernet key format: urlsafe base64 of 32 random bytes.
        'CREDENTIAL_ENCRYPTION_KEY': base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
    }

_PLACEHOLDER_MARKERS = ('change_this', 'change-this', 'change-me', 'your-secure', 'placeholder', '{')

def fill_secrets(content, secrets_dict):
    """Put a generated value on every secret line that is empty or still an example."""
    lines = content.split('\n')

    def current(key, default):
        for line in lines:
            if line.startswith(f'{key}='):
                return line.split('=', 1)[1].strip() or default
        return default

    values = dict(secrets_dict)
    user = current('POSTGRES_USER', 'siorf')
    database = current('POSTGRES_DB', 'siorf')
    values['DATABASE_URL'] = f"postgresql://{user}:{values['POSTGRES_PASSWORD']}@postgres:5432/{database}"
    values['REDIS_URL'] = f"redis://default:{values['REDIS_PASSWORD']}@redis:6379/0"

    present = set()
    for index, line in enumerate(lines):
        key, separator, value = line.partition('=')
        if not separator or key not in values:
            continue
        present.add(key)
        value = value.strip()
        if not value or any(marker in value.lower() for marker in _PLACEHOLDER_MARKERS):
            lines[index] = f'{key}={values[key]}'
    lines.extend(f'{key}={value}' for key, value in values.items() if key not in present)
    return '\n'.join(lines)

def create_env_file(force=False):
    """Create .env file with generated secrets."""
    import sys
    env_file = Path('.env')
    example_file = Path('.env.example')
    
    if env_file.exists() and not force:
        try:
            response = input('.env file already exists. Overwrite? (y/N): ')
            if response.lower() != 'y':
                print('Aborted. Existing .env file preserved.')
                return
        except (EOFError, KeyboardInterrupt):
            # Non-interactive mode - skip prompt
            print('Non-interactive mode detected. Skipping .env creation.')
            print('To create .env file, run: python setup-env.py --force')
            return
    
    # Read example file
    if example_file.exists():
        with open(example_file, 'r') as f:
            content = f.read()
    else:
        # Use default template
        content = """# ANAVESHAK Production Environment Variables
ENVIRONMENT=production
POSTGRES_USER=anaveshak
POSTGRES_PASSWORD={POSTGRES_PASSWORD}
POSTGRES_DB=anaveshak
DATABASE_TYPE=postgresql
JWT_SECRET_KEY={JWT_SECRET_KEY}
CORS_ORIGINS=http://localhost:3000,http://localhost:8000
JWT_ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=15
REFRESH_TOKEN_EXPIRE_DAYS=7
LOG_LEVEL=INFO
ANAVESHAK_LOG_LEVEL=INFO
RATE_LIMIT_PER_USER=100
RATE_LIMIT_PER_IP=200
MAX_REQUEST_SIZE=1073741824
MAX_FILE_SIZE=1073741824
REQUEST_TIMEOUT=30.0
DATABASE_POOL_MIN=5
DATABASE_POOL_MAX=20
REDIS_PASSWORD={REDIS_PASSWORD}
NEXT_PUBLIC_API_URL=http://localhost:8000
NEXT_PUBLIC_WS_URL=ws://localhost:8000
NEXT_PUBLIC_ENVIRONMENT=production
SIORF_DUMMY_PASSWORD_HASH={SIORF_DUMMY_PASSWORD_HASH}
SIORF_CONTENT_SPOOFING_TEST_TEXTS=TEST,INJECTION,PAYLOAD
ANAVESHAK_DEV_CORS_ORIGINS=http://localhost:3000,http://localhost:5173
"""
    
    # Generate secrets
    secrets_dict = generate_secrets()
    
    content = fill_secrets(content, secrets_dict)

    # Write .env file
    with open(env_file, 'w') as f:
        f.write(content)
    
    print('[OK] .env file created successfully!')
    print(f"\nGenerated: {', '.join(sorted(secrets_dict))} (values are only in .env)")
    print('\n[WARNING] IMPORTANT: Keep these secrets secure! Never commit .env to git.')
    print('[INFO] Review and update CORS_ORIGINS and API URLs for production.')

if __name__ == '__main__':
    import sys
    force = '--force' in sys.argv or '-f' in sys.argv
    create_env_file(force=force)

