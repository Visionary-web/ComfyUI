import pytest
import os
import sys
from urllib import parse
from aiohttp import web
from app.user_manager import UserManager
from unittest.mock import patch, MagicMock
import folder_paths

@pytest.fixture
def user_manager(tmp_path):
    um = UserManager()
    # Mock get_request_user_filepath to use tmp_path
    um.get_request_user_filepath = lambda req, file, **kwargs: os.path.join(
        tmp_path, file
    ) if file else tmp_path
    return um

@pytest.fixture
def app(user_manager):
    app = web.Application()
    routes = web.RouteTableDef()
    user_manager.add_routes(routes)
    app.add_routes(routes)
    return app

@pytest.mark.asyncio
async def test_userdata_xss_prevention(aiohttp_client, app, tmp_path):
    # Create an HTML file in user data
    html_content = "<html><body><script>alert(1)</script></body></html>"
    (tmp_path / "test.html").write_text(html_content)

    # Create an SVG file
    svg_content = '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    (tmp_path / "test.svg").write_text(svg_content)

    client = await aiohttp_client(app)

    # Check HTML
    resp = await client.get("/userdata/test.html")
    assert resp.status == 200
    # It should be forced to application/octet-stream to prevent XSS
    assert resp.content_type == "application/octet-stream"
    assert "Content-Disposition" in resp.headers
    assert 'filename="test.html"' in resp.headers["Content-Disposition"]

    # Check SVG
    resp = await client.get("/userdata/test.svg")
    assert resp.status == 200
    assert resp.content_type == "application/octet-stream"
    assert 'filename="test.svg"' in resp.headers["Content-Disposition"]

@pytest.mark.asyncio
async def test_userdata_header_injection_prevention(aiohttp_client, app, tmp_path):
    # Create a file with double quotes in name (if allowed by OS, which it is on Linux)
    filename = 'test"; extra=".txt'
    (tmp_path / filename).write_text("content")

    client = await aiohttp_client(app)

    resp = await client.get(f"/userdata/{parse.quote(filename)}")
    assert resp.status == 200
    # The double quote should be replaced by underscore
    assert 'filename="test_; extra=_.txt"' in resp.headers["Content-Disposition"]

@pytest.mark.asyncio
async def test_system_stats_no_argv_leak(aiohttp_client):
    # Mock necessary modules to bypass complex imports before importing server
    with patch.dict(sys.modules, {
        'nodes': MagicMock(),
        'folder_paths': MagicMock(),
        'execution': MagicMock(),
        'comfy': MagicMock(),
        'comfy.model_management': MagicMock(),
        'comfy.cli_args': MagicMock(),
        'comfy.utils': MagicMock(),
        'comfy_api.feature_flags': MagicMock(),
        'comfyui_version': MagicMock(__version__='1.0.0'),
        'app.frontend_management': MagicMock(),
        'app.assets.scanner': MagicMock(),
        'app.assets.api.routes': MagicMock(),
        'api_server.routes.internal.internal_routes': MagicMock(),
        'protocol': MagicMock(),
        'middleware.cache_middleware': MagicMock(),
        'comfyui_manager': MagicMock(),
        'comfy_execution.jobs': MagicMock(),
        'node_helpers': MagicMock(),
    }):
        # Now we can import server
        if 'server' in sys.modules:
            del sys.modules['server']
        import server
        from server import PromptServer

        loop = MagicMock()
        # Mock UserManager too to avoid its own side effects
        with patch('server.UserManager'), \
             patch('server.ModelFileManager'), \
             patch('server.CustomNodeManager'), \
             patch('server.SubgraphManager'), \
             patch('server.InternalRoutes'), \
             patch('server.execution.PromptQueue'):

            server = PromptServer(loop)

            # Setup a minimal app for testing system_stats
            app = web.Application()

            async def system_stats_handler(request):
                # Mock dependencies for the handler
                with patch('server.comfy.model_management') as mm, \
                     patch('server.FrontendManager') as fm:
                    mm.get_torch_device.return_value = MagicMock(type='cpu', index=0)
                    mm.get_torch_device_name.return_value = 'Mock CPU'
                    mm.torch.device.return_value = MagicMock()
                    mm.get_total_memory.side_effect = lambda *args, **kwargs: (1000, 1000) if kwargs.get('torch_total_too') else 1000
                    mm.get_free_memory.side_effect = lambda *args, **kwargs: (500, 500) if kwargs.get('torch_free_too') else 500
                    mm.torch_version = '2.0.0'

                    fm.get_required_frontend_version.return_value = '1.0.0'
                    fm.get_installed_templates_version.return_value = '1.0.0'
                    fm.get_required_templates_version.return_value = '1.0.0'

                    # Find the handler in server.routes
                    for route in server.routes:
                        if route.path == "/system_stats":
                            return await route.handler(request)
                return web.Response(status=404)
            app.router.add_get("/system_stats", system_stats_handler)

            client = await aiohttp_client(app)

            # Mock sys.argv
            test_argv = ['main.py', '--api-key', 'secret_key']
            with patch('sys.argv', test_argv):
                resp = await client.get("/system_stats")
                assert resp.status == 200
                data = await resp.json()

                assert "system" in data
                assert "argv" in data["system"]
                # Should only contain the script name
                assert data["system"]["argv"] == ['main.py']
                assert 'secret_key' not in str(data)

@pytest.mark.asyncio
async def test_server_view_xss_prevention(aiohttp_client):
    # Mock necessary modules
    with patch.dict(sys.modules, {
        'nodes': MagicMock(),
        'folder_paths': MagicMock(),
        'execution': MagicMock(),
        'comfyui_version': MagicMock(__version__='1.0.0'),
        'comfy_execution.jobs': MagicMock(),
        'comfy': MagicMock(),
        'comfy.model_management': MagicMock(),
        'comfy.cli_args': MagicMock(),
        'comfy.utils': MagicMock(),
        'comfy_api.feature_flags': MagicMock(),
        'app.frontend_management': MagicMock(),
        'app.assets.scanner': MagicMock(),
        'app.assets.api.routes': MagicMock(),
        'api_server.routes.internal.internal_routes': MagicMock(),
        'protocol': MagicMock(),
        'middleware.cache_middleware': MagicMock(),
        'comfyui_manager': MagicMock(),
        'node_helpers': MagicMock(),
    }):
        if 'server' in sys.modules:
            del sys.modules['server']
        import server
        from server import PromptServer

        loop = MagicMock()
        with patch('server.UserManager'), \
             patch('server.ModelFileManager'), \
             patch('server.CustomNodeManager'), \
             patch('server.SubgraphManager'), \
             patch('server.InternalRoutes'), \
             patch('server.execution.PromptQueue'):

            server = PromptServer(loop)
            app = web.Application()

            async def view_handler(request):
                with patch('server.folder_paths.annotated_filepath') as mock_af, \
                     patch('server.os.path.isfile') as mock_isfile, \
                     patch('server.web.FileResponse') as mock_fr:

                    mock_af.return_value = (request.query['filename'], '/tmp')
                    mock_isfile.return_value = True
                    mock_fr.side_effect = lambda path, headers: web.Response(status=200, headers=headers)

                    for route in server.routes:
                        if route.path == "/view":
                            return await route.handler(request)
                return web.Response(status=404)
            app.router.add_get("/view", view_handler)

            client = await aiohttp_client(app)

            # Check SVG
            resp = await client.get("/view?filename=test.svg")
            assert resp.status == 200
            assert resp.content_type == "application/octet-stream"
            assert 'filename="test.svg"' in resp.headers["Content-Disposition"]

            # Check HTML
            resp = await client.get("/view?filename=test.html")
            assert resp.status == 200
            assert resp.content_type == "application/octet-stream"
