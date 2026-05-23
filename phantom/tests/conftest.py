import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from fastapi.testclient import TestClient
from api import app


@pytest.fixture(scope="session")
def client():
    return TestClient(app)
