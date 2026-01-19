
import pytest
import os
import mimetypes
from aiohttp import web
from app.user_manager import UserManager
import folder_paths

@pytest.fixture
def mock_user_dir(tmp_path):
    user_dir = tmp_path / "user"
    user_dir.mkdir()
    # Mock folder_paths functions
    original_get_user_directory = folder_paths.get_user_directory
    original_get_public_user_directory = folder_paths.get_public_user_directory

    folder_paths.get_user_directory = lambda: str(user_dir)
    folder_paths.get_public_user_directory = lambda user: str(user_dir / user)

    (user_dir / "default").mkdir()

    yield user_dir

    folder_paths.get_user_directory = original_get_user_directory
    folder_paths.get_public_user_directory = original_get_public_user_directory

@pytest.mark.asyncio
async def test_getuserdata_security(aiohttp_client, mock_user_dir):
    app = web.Application()
    user_manager = UserManager()
    routes = web.RouteTableDef()
    user_manager.add_routes(routes)
    app.add_routes(routes)
    client = await aiohttp_client(app)

    # 1. Test SVG file - should be forced to download
    svg_content = '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    svg_path = mock_user_dir / "default" / "test.svg"
    svg_path.write_text(svg_content)

    resp = await client.get("/userdata/test.svg")
    assert resp.status == 200
    assert resp.headers["Content-Type"] == "application/octet-stream"
    assert "Content-Disposition" in resp.headers
    assert 'filename="test.svg"' in resp.headers["Content-Disposition"]

    # 2. Test JS file - should be forced to download
    js_content = "alert(1);"
    js_path = mock_user_dir / "default" / "test.js"
    js_path.write_text(js_content)

    resp = await client.get("/userdata/test.js")
    assert resp.status == 200
    assert resp.headers["Content-Type"] == "application/octet-stream"

    # 3. Test PNG file - should be served normally
    png_path = mock_user_dir / "default" / "test.png"
    png_path.write_text("not a real png but extension matters")

    resp = await client.get("/userdata/test.png")
    assert resp.status == 200
    assert resp.headers["Content-Type"] == "image/png"

    # 4. Test Header Injection / Double Quote escaping
    malicious_filename = 'test"quote.png'
    malicious_path = mock_user_dir / "default" / malicious_filename
    malicious_path.write_text("content")

    # URL encode the filename for the request
    encoded_filename = "test%22quote.png"
    resp = await client.get(f"/userdata/{encoded_filename}")
    assert resp.status == 200
    assert 'filename="test_quote.png"' in resp.headers["Content-Disposition"]
