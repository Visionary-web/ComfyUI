import pytest
import os
import sys
import mimetypes
from aiohttp import web
from unittest.mock import patch, MagicMock

# Mock modules for server.py import if needed
from app.user_manager import UserManager
import folder_paths

@pytest.fixture
def mock_user_directory(tmp_path):
    """Create a temporary user directory."""
    original_dir = folder_paths.get_user_directory()
    folder_paths.set_user_directory(str(tmp_path))
    yield tmp_path
    folder_paths.set_user_directory(original_dir)

@pytest.fixture
def user_manager(mock_user_directory):
    """Create UserManager."""
    with patch('app.user_manager.args') as mock_args:
        mock_args.multi_user = False
        um = UserManager()
        yield um

@pytest.fixture
def app(user_manager):
    """Create app with UserManager routes."""
    app = web.Application()
    routes = web.RouteTableDef()
    user_manager.add_routes(routes)
    app.add_routes(routes)
    return app

class TestSecurityHardening:
    @pytest.mark.asyncio
    async def test_userdata_content_type_and_header_hardening(self, aiohttp_client, app, mock_user_directory):
        """Test that /userdata/{file} now blocks high-risk types and has sanitized headers."""
        client = await aiohttp_client(app)

        user_dir = mock_user_directory / "default"
        user_dir.mkdir(exist_ok=True)

        # 1. Test SVG is now forced to application/octet-stream
        svg_file = user_dir / "test.svg"
        svg_file.write_text("<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>")

        resp = await client.get("/userdata/test.svg")
        assert resp.status == 200
        assert resp.content_type == "application/octet-stream"
        assert 'filename="test.svg"' in resp.headers.get("Content-Disposition", "")

        # 2. Test HTML is now forced to application/octet-stream
        html_file = user_dir / "test.html"
        html_file.write_text("<html><script>alert(1)</script></html>")

        resp = await client.get("/userdata/test.html")
        assert resp.status == 200
        assert resp.content_type == "application/octet-stream"

        # 3. Test header sanitization (double quotes replaced with underscores)
        # We need a filename with double quotes. On Linux this is possible.
        bad_filename = 'test"quote.png'
        bad_file = user_dir / bad_filename
        bad_file.write_text("fake png")

        # URL encode the filename for the request
        encoded_filename = 'test%22quote.png'
        resp = await client.get(f"/userdata/{encoded_filename}")
        assert resp.status == 200
        # The filename in Content-Disposition should be sanitized
        cd = resp.headers.get("Content-Disposition", "")
        assert 'filename="test_quote.png"' in cd
        assert '"' not in cd.split('filename=')[1][1:-1] # check inside the value

    @pytest.mark.asyncio
    async def test_system_stats_disclosure_fixed(self):
        """Verify the fix for sys.argv in server.py."""
        # Manual verification was done via grep.
        # Check that server.py now has sys.argv[:1]
        with open("server.py", "r") as f:
            content = f.read()
            assert '"argv": sys.argv[:1]' in content
            assert '"argv": sys.argv\n' not in content
