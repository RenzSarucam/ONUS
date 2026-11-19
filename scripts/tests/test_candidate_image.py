import copy
import pytest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_acceptance import verify_candidate_image


def test_candidate_image_revision_and_component():
    image = {"Os": "linux", "Architecture": "amd64", "Config": {"Labels": {
        "org.opencontainers.image.revision": "a"*40, "io.onus.acceptance.component": "api"}}}
    verify_candidate_image(image, "APP", "a"*40)
    for field, value in [("org.opencontainers.image.revision", "b"*40), ("io.onus.acceptance.component", "frontend")]:
        stale = copy.deepcopy(image)
        stale["Config"]["Labels"][field] = value
        with pytest.raises(ValueError):
            verify_candidate_image(stale, "APP", "a"*40)
    image["Architecture"] = "arm64"
    with pytest.raises(ValueError):
        verify_candidate_image(image, "APP", "a"*40)
