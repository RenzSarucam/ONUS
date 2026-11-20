"""Exercise the real Compose expansion and deny unsafe deployment variants.

Compose config is a local parser operation; these tests never contact the daemon.
"""
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_production_config import validate
from lock_python_dependencies import wheel_score


@pytest.fixture(scope='module')
def production(tmp_path_factory):
    if not shutil.which('docker'):
        pytest.skip('Compose parser unavailable; no Docker daemon is needed')
    root = Path(__file__).resolve().parents[2]
    folder = tmp_path_factory.mktemp('production-config')
    signing, db, redis, admin = (c * 64 for c in 'abcd')
    runtime = folder / 'runtime.env'
    runtime.write_text(f'SECRET_KEY={signing}\nDATABASE_URL=postgresql://onus:{db}@postgres:5432/onus\n'
                       f'REDIS_URL=redis://:{redis}@redis:6379/0\nSMTP_HOST=smtp.fixture.invalid\n')
    env = dict(os.environ, ONUS_RUNTIME_ENV_FILE=str(runtime),
               ONUS_REGISTRY_FILE=str(root / 'backend/approved_targets.example.json'),
               ONUS_HOST='onus.fixture.invalid', ONUS_TLS_EMAIL='operator@fixture.invalid',
               ONUS_DB_PASSWORD=db, ONUS_DB_ADMIN_PASSWORD=admin, ONUS_REDIS_PASSWORD=redis)
    for name in ('APP', 'FRONTEND', 'POSTGRES', 'REDIS', 'INGRESS'):
        env[f'ONUS_{name}_IMAGE'] = 'fixture@sha256:' + 'f' * 64
    result = subprocess.run(['docker', 'compose', '-f', str(root / 'compose.production.yaml'), 'config', '--format', 'json'],
                            env=env, capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


def test_production_template_resolves_and_passes(production):
    validate(production)


@pytest.mark.parametrize('mutation', ['shared_secret', 'floating_image', 'public_database', 'no_https', 'lab_exception', 'wrong_database_password'])
def test_unsafe_production_config_is_rejected(production, mutation):
    config = deepcopy(production)
    backend = config['services']['backend']
    if mutation == 'shared_secret':
        backend['environment']['SECRET_KEY'] = 'b' * 64
    elif mutation == 'floating_image':
        backend['image'] = 'fixture:latest'
    elif mutation == 'public_database':
        config['services']['postgres']['ports'] = [{'target': 5432, 'published': '5432'}]
    elif mutation == 'no_https':
        backend['environment']['SESSION_COOKIE_SECURE'] = 'false'
    elif mutation == 'lab_exception':
        backend['environment']['ONUS_LOCAL_LAB_JUICESHOP'] = '1'
    else:
        config['services']['postgres']['environment']['ONUS_DB_PASSWORD'] = 'e' * 64
    with pytest.raises(ValueError):
        validate(config)


@pytest.mark.parametrize('filename', ['pkg-1-cp312-cp312-manylinux_2_28_x86_64.whl',
                                     'pkg-1-cp311-cp311-win_amd64.whl',
                                     'pkg-1-cp311-cp311-manylinux_2_31_x86_64.whl',
                                     'pkg-1-cp311-cp311-manylinux_2_28_aarch64.whl'])
def test_lock_renderer_refuses_incompatible_wheels(filename):
    assert wheel_score(filename) < 0


@pytest.mark.parametrize('filename', ['pkg-1-py3-none-any.whl',
                                     'pkg-1-cp311-cp311-manylinux_2_28_x86_64.whl',
                                     'pkg-1-cp310-abi3-manylinux2014_x86_64.whl'])
def test_lock_renderer_accepts_compatible_wheels(filename):
    assert wheel_score(filename) > 0
