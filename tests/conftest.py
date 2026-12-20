import pytest

from demo.world import build_world


@pytest.fixture
def world():
    return build_world()
