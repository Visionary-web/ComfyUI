import pytest
import os
import sys
from unittest.mock import patch, MagicMock
from aiohttp import web
import folder_paths
from app.user_manager import UserManager

pytestmark = pytest.mark.asyncio

@pytest.fixture
def mock_user_directory(tmp_path):
    original_dir = folder_paths.get_user_directory()
    folder_paths.set_user_directory(str(tmp_path))
    yield tmp_path
    folder_paths.set_user_directory(original_dir)

@pytest.fixture
def user_manager(mock_user_directory):
    return UserManager()

async def test_userdata_get_xss_protection(aiohttp_client, user_manager, mock_user_directory):
    app = web.Application()
    routes = web.RouteTableDef()
    user_manager.add_routes(routes)
    app.add_routes(routes)

    user_dir = mock_user_directory / "default"
    user_dir.mkdir(parents=True, exist_ok=True)
    html_file = user_dir / "test.html"
    html_file.write_text("<html><body><script>alert(1)</script></body></html>")

    client = await aiohttp_client(app)
    resp = await client.get("/userdata/test.html")
    assert resp.status == 200
    # Fixed: should be application/octet-stream
    assert resp.content_type == "application/octet-stream"

async def test_userdata_get_header_injection_protection(aiohttp_client, user_manager, mock_user_directory):
    app = web.Application()
    routes = web.RouteTableDef()
    user_manager.add_routes(routes)
    app.add_routes(routes)

    user_dir = mock_user_directory / "default"
    user_dir.mkdir(parents=True, exist_ok=True)
    filename = 'test"quote.txt'
    test_file = user_dir / filename
    test_file.write_text("content")

    client = await aiohttp_client(app)
    from urllib.parse import quote
    resp = await client.get(f"/userdata/{quote(filename)}")
    assert resp.status == 200
    cd = resp.headers.get("Content-Disposition", "")
    # Fixed: quote should be replaced with underscore
    assert 'filename="test_quote.txt"' in cd
