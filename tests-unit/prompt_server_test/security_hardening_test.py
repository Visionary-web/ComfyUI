import pytest
import os
import sys
from unittest.mock import MagicMock, patch
import importlib

@pytest.fixture(scope="module")
def mock_env():
    # Mock modules that might fail on import or require hardware
    with patch.dict(sys.modules, {
        "nodes": MagicMock(),
        "folder_paths": MagicMock(),
        "execution": MagicMock(),
        "comfy": MagicMock(),
        "comfy.model_management": MagicMock(),
        "comfy.utils": MagicMock(),
        "comfy.cli_args": MagicMock(),
        "node_helpers": MagicMock(),
        "app.frontend_management": MagicMock(),
        "comfy_api.internal": MagicMock(),
        "app.assets.scanner": MagicMock(),
        "app.assets.api.routes": MagicMock(),
        "api_server.routes.internal.internal_routes": MagicMock(),
        "psutil": MagicMock(),
        "sqlalchemy": MagicMock(),
        "alembic": MagicMock(),
        "comfyui_manager": MagicMock(),
        "middleware.cache_middleware": MagicMock(),
        "comfy_api": MagicMock(),
    }):
        # Ensure comfy.model_management is accessible via comfy.model_management
        sys.modules["comfy"].model_management = sys.modules["comfy.model_management"]

        # Now import server while patched
        if "server" in sys.modules:
            importlib.reload(sys.modules["server"])
        else:
            import server

        yield sys.modules["server"]

@pytest.fixture
def prompt_server(mock_env):
    server_mod = mock_env
    # Mock folder_paths return values
    import folder_paths
    folder_paths.get_user_directory.return_value = "/tmp/user"
    folder_paths.SYSTEM_USER_PREFIX = "__"

    with patch("server.UserManager"), \
         patch("server.ModelFileManager"), \
         patch("server.CustomNodeManager"), \
         patch("server.SubgraphManager"), \
         patch("server.InternalRoutes"), \
         patch("execution.PromptQueue"):
        ps = server_mod.PromptServer(MagicMock())
        return ps

@pytest.fixture
def server_handlers(mock_env, prompt_server):
    server_mod = mock_env
    handlers = {}

    # This is tricky because handlers are registered during __init__
    # Since we already called __init__ in prompt_server fixture,
    # we need a way to capture them.

    # Actually, I can just re-initialize PromptServer with a MockRouteTableDef

    class MockRouteTableDef:
        def __init__(self):
            self._items = []
        def get(self, path, **kwargs):
            def decorator(f):
                handlers[("GET", path)] = f
                return f
            return decorator
        def post(self, path, **kwargs):
            def decorator(f):
                handlers[("POST", path)] = f
                return f
            return decorator
        def __iter__(self):
            return iter(self._items)

    with patch("aiohttp.web.RouteTableDef", MockRouteTableDef), \
         patch("server.UserManager"), \
         patch("server.ModelFileManager"), \
         patch("server.CustomNodeManager"), \
         patch("server.SubgraphManager"), \
         patch("server.InternalRoutes"), \
         patch("execution.PromptQueue"):
        ps = server_mod.PromptServer(MagicMock())
        return handlers

@pytest.mark.asyncio
async def test_system_stats_argv_leak(aiohttp_client, server_handlers, mock_env):
    server_mod = mock_env
    handler = server_handlers[("GET", "/system_stats")]

    import comfy.model_management
    device = MagicMock()
    device.type = "cpu"
    device.index = 0
    comfy.model_management.get_torch_device.return_value = device
    comfy.model_management.get_torch_device_name.return_value = "CPU"
    comfy.model_management.get_total_memory.side_effect = lambda device, torch_total_too=False: (1024, 1024) if torch_total_too else 1024
    comfy.model_management.get_free_memory.side_effect = lambda device, torch_free_too=False: (512, 512) if torch_free_too else 512
    comfy.model_management.torch.device = lambda x: MagicMock()
    comfy.model_management.torch_version = "2.0.0"

    from app.frontend_management import FrontendManager
    FrontendManager.get_required_frontend_version.return_value = "1.0.0"
    FrontendManager.get_installed_templates_version.return_value = "1.0.0"
    FrontendManager.get_required_templates_version.return_value = "1.0.0"

    with patch("sys.argv", ["main.py", "--secret", "password"]):
        from aiohttp import web
        app = web.Application()
        app.router.add_get("/system_stats", handler)
        client = await aiohttp_client(app)
        resp = await client.get("/system_stats")
        assert resp.status == 200
        data = await resp.json()
        assert data["system"]["argv"] == ["main.py"]
        assert "--secret" not in data["system"]["argv"]

@pytest.mark.asyncio
async def test_view_mimetype_blocking(aiohttp_client, server_handlers, tmp_path, mock_env):
    handler = server_handlers[("GET", "/view")]

    import folder_paths
    svg_file = tmp_path / "test.svg"
    svg_file.write_text("<svg>test</svg>")

    folder_paths.annotated_filepath.return_value = ("test.svg", str(tmp_path))
    folder_paths.get_directory_by_type.return_value = str(tmp_path)

    from aiohttp import web
    app = web.Application()
    app.router.add_get("/view", handler)
    client = await aiohttp_client(app)

    resp = await client.get("/view?filename=test.svg")
    assert resp.status == 200
    assert resp.content_type == "application/octet-stream"

@pytest.mark.asyncio
async def test_view_header_injection(aiohttp_client, server_handlers, tmp_path, mock_env):
    handler = server_handlers[("GET", "/view")]

    import folder_paths
    bad_filename = 'image" .png'
    img_file = tmp_path / bad_filename
    img_file.write_text("fake image data")

    folder_paths.annotated_filepath.return_value = (bad_filename, str(tmp_path))

    from aiohttp import web
    app = web.Application()
    app.router.add_get("/view", handler)
    client = await aiohttp_client(app)

    resp = await client.get(f"/view?filename={bad_filename}")
    assert resp.status == 200
    assert 'filename="image_ .png"' in resp.headers["Content-Disposition"]

@pytest.mark.asyncio
async def test_userdata_security(aiohttp_client, tmp_path):
    from app.user_manager import UserManager
    um = UserManager()

    user_dir = tmp_path / "default"
    os.makedirs(user_dir)
    svg_file = user_dir / "test.svg"
    svg_file.write_text("<svg></svg>")

    um.get_request_user_filepath = MagicMock(side_effect=lambda req, file, **kwargs: str(user_dir / file) if file else str(user_dir))

    from aiohttp import web
    app = web.Application()
    routes = web.RouteTableDef()
    um.add_routes(routes)
    app.add_routes(routes)
    client = await aiohttp_client(app)

    resp = await client.get("/userdata/test.svg")
    assert resp.status == 200
    assert resp.content_type == "application/octet-stream"

    bad_filename = 'test" .png'
    bad_file = user_dir / bad_filename
    bad_file.write_text("data")

    import urllib.parse
    encoded_bad_filename = urllib.parse.quote(bad_filename)
    resp = await client.get(f"/userdata/{encoded_bad_filename}")
    assert resp.status == 200
    assert 'filename="test_ .png"' in resp.headers["Content-Disposition"]
