
import pytest
import os
import mimetypes
from aiohttp import web
from app.user_manager import UserManager
from unittest.mock import patch

@pytest.fixture
def user_manager(tmp_path):
    um = UserManager()
    # Mock to use tmp_path
    um.get_request_user_filepath = lambda req, file, **kwargs: os.path.join(
        tmp_path, file
    ) if file else str(tmp_path)
    return um

@pytest.fixture
def app(user_manager):
    app = web.Application()
    routes = web.RouteTableDef()
    user_manager.add_routes(routes)
    app.add_routes(routes)
    return app

@pytest.mark.asyncio
async def test_getuserdata_security_headers(aiohttp_client, app, tmp_path):
    # Test 1: HTML file should be forced to octet-stream
    html_file = tmp_path / "test.html"
    html_file.write_text("<html><body>hi</body></html>")

    client = await aiohttp_client(app)
    resp = await client.get("/userdata/test.html")
    assert resp.status == 200

    # After fix, it should be application/octet-stream to prevent XSS
    assert resp.content_type == "application/octet-stream"
    assert resp.headers.get("Content-Disposition") == 'attachment; filename="test.html"'

@pytest.mark.asyncio
async def test_getuserdata_content_type_standard(aiohttp_client, app, tmp_path):
    # Standard image file should have correct content-type
    png_file = tmp_path / "test.png"
    png_file.write_text("fake png")

    client = await aiohttp_client(app)
    resp = await client.get("/userdata/test.png")
    assert resp.status == 200
    assert resp.content_type == "image/png"
    assert resp.headers.get("Content-Disposition") == 'attachment; filename="test.png"'
