"""Validate a rendered production Compose candidate without starting services.

Run with the same --env-file used for deployment. Secrets are never printed.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit


def validate(config):
    services = config['services']
    for service in services.values():
        if not re.fullmatch(r'[^\s@]+@sha256:[0-9a-f]{64}', service['image']):
            raise ValueError('All production images require immutable digest references')
    secrets = []
    for name in ('backend', 'worker', 'migrate'):
        service = services[name]
        env = service['environment']
        if (service.get('user') != '1000:1000' or not service.get('read_only') or
                'ALL' not in service.get('cap_drop', []) or
                'no-new-privileges:true' not in service.get('security_opt', [])):
            raise ValueError('Missing application containment')
        for flag in ('REQUIRE_AUTH', 'REQUIRE_DOMAIN_VERIFICATION', 'SESSION_COOKIE_SECURE', 'SMTP_STARTTLS'):
            if str(env.get(flag)).lower() != 'true':
                raise ValueError('Required production security flag disabled')
        if env.get('ONUS_ENV') != 'production' or not env.get('APP_URL', '').startswith('https://'):
            raise ValueError('Production HTTPS posture missing')
        if env.get('EMAIL_BACKEND') != 'smtp' or not env.get('SMTP_HOST') or env.get('ONUS_LOCAL_LAB_JUICESHOP') != '0':
            raise ValueError('Production mail/target posture missing')
        key = env.get('SECRET_KEY', '')
        database = urlsplit(env.get('DATABASE_URL', ''))
        broker = urlsplit(env.get('REDIS_URL', ''))
        if (database.hostname != 'postgres' or database.username != 'onus' or
                database.path != '/onus' or broker.hostname != 'redis'):
            raise ValueError('Unexpected production database/broker endpoint')
        if min(map(len, (key, database.password or '', broker.password or ''))) < 64:
            raise ValueError('Use independent random secrets of at least 32 bytes (hex encoded)')
        if name == 'backend':
            secrets = [key, database.password, broker.password]
    pg = services['postgres']['environment']
    redis = services['redis']['environment']
    if pg['ONUS_DB_PASSWORD'] != secrets[1] or redis['REDISCLI_AUTH'] != secrets[2]:
        raise ValueError('Application and service credentials differ')
    secrets.append(pg['POSTGRES_PASSWORD'])
    if len(secrets[-1]) < 64 or len(set(secrets)) != len(secrets):
        raise ValueError('Bootstrap/signing/database/broker secrets must be strong and independent')
    ports = [(name, int(p['target'])) for name, service in services.items() for p in service.get('ports', [])]
    if sorted(ports) != [('ingress', 80), ('ingress', 443)]:
        raise ValueError('Only HTTPS ingress may publish ports')
    frontend = services['frontend']
    if not frontend.get('read_only') or frontend.get('user') != '1000:1000':
        raise ValueError('Frontend hardening missing')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--env-file', type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(['docker', 'compose', '--env-file', str(args.env_file), '-f', str(root / 'compose.production.yaml'),
                             'config', '--format', 'json'], check=True, capture_output=True, text=True)
    validate(json.loads(result.stdout))
    print('Production configuration constraints passed; no services started.')


if __name__ == '__main__':
    main()
