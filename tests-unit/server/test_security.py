import pytest
import sys
import os
import mimetypes
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from unittest.mock import MagicMock, patch

# Add the project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

# Mock dependencies that are not needed for the tests
sys.modules['nodes'] = MagicMock()
sys.modules['folder_paths'] = MagicMock()
sys.modules['execution'] = MagicMock()
sys.modules['comfy_execution'] = MagicMock()
sys.modules['comfy_execution.jobs'] = MagicMock()
sys.modules['comfy_api'] = MagicMock()
sys.modules['node_helpers'] = MagicMock()
mock_version = MagicMock()
mock_version.__version__ = "0.9.2"
sys.modules['comfyui_version'] = mock_version
sys.modules['app.frontend_management'] = MagicMock()
sys.modules['comfy_api.internal'] = MagicMock()
sys.modules['app.assets.scanner'] = MagicMock()
sys.modules['app.assets.api.routes'] = MagicMock()
sys.modules['app.app_settings'] = MagicMock()
# sys.modules['app.user_manager'] = MagicMock()
sys.modules['app.model_manager'] = MagicMock()
sys.modules['app.custom_node_manager'] = MagicMock()
sys.modules['app.subgraph_manager'] = MagicMock()
sys.modules['api_server.routes.internal.internal_routes'] = MagicMock()
sys.modules['protocol'] = MagicMock()
sys.modules['comfyui_manager'] = MagicMock()
sys.modules['comfy.cli_args'] = MagicMock()
sys.modules['comfy.utils'] = MagicMock()
mock_comfy = MagicMock()
sys.modules['comfy'] = mock_comfy
mock_mm = MagicMock()
mock_comfy.model_management = mock_mm
sys.modules['comfy.model_management'] = mock_mm

from server import PromptServer
from app.user_manager import UserManager

@pytest.mark.asyncio
class TestSecurityEnhancements:
    @pytest.fixture
    def server(self):
        loop = MagicMock()
        return PromptServer(loop)

    async def test_system_stats_argv_protection(self, server):
        # Mock sys.argv
        with patch('sys.argv', ['main.py', '--secret=token']):
            # Find the handler
            handler = None
            for route in server.routes:
                if route.path == "/system_stats" and route.method == "GET":
                    handler = route.handler
                    break

            assert handler is not None

            # Mock comfy.model_management returns for system_stats
            import comfy.model_management
            comfy.model_management.get_total_memory.return_value = (1024, 512)
            comfy.model_management.get_free_memory.return_value = (512, 256)
            mock_device = MagicMock()
            mock_device.type = "cuda"
            mock_device.index = 0
            comfy.model_management.get_torch_device.return_value = mock_device
            comfy.model_management.get_torch_device_name.return_value = "MockDevice"
            comfy.model_management.torch.device.return_value = mock_device
            comfy.model_management.torch_version = "2.0.0"

            # Mock app.frontend_management
            from app.frontend_management import FrontendManager
            FrontendManager.get_required_frontend_version.return_value = "1.0.0"
            FrontendManager.get_installed_templates_version.return_value = "1.0.0"
            FrontendManager.get_required_templates_version.return_value = "1.0.0"

            request = make_mocked_request("GET", "/system_stats")
            response = await handler(request)

            import json
            data = json.loads(response.body)

            # Verify argv is protected
            assert data['system']['argv'] == ['main.py']
            assert '--secret=token' not in data['system']['argv']

    async def test_view_image_mimetype_protection(self, server):
        # Find the handler
        handler = None
        for route in server.routes:
            if route.path == "/view" and route.method == "GET":
                handler = route.handler
                break

        assert handler is not None

        import folder_paths
        folder_paths.annotated_filepath.return_value = ("test.svg", "/tmp")
        folder_paths.get_directory_by_type.return_value = "/tmp"

        with patch('os.path.isfile', return_value=True), \
             patch('os.path.abspath', return_value="/tmp/test.svg"), \
             patch('os.path.commonpath', return_value="/tmp"), \
             patch('aiohttp.web.FileResponse', side_effect=lambda path, headers: web.Response(status=200, headers=headers)):

            # Test SVG
            request = make_mocked_request("GET", "/view?filename=test.svg")
            response = await handler(request)
            assert response.headers['Content-Type'] == 'application/octet-stream'
            assert 'test.svg' in response.headers['Content-Disposition']

            # Test HTML
            folder_paths.annotated_filepath.return_value = ("test.html", "/tmp")
            request = make_mocked_request("GET", "/view?filename=test.html")
            response = await handler(request)
            assert response.headers['Content-Type'] == 'application/octet-stream'

            # Test XML
            folder_paths.annotated_filepath.return_value = ("test.xml", "/tmp")
            request = make_mocked_request("GET", "/view?filename=test.xml")
            response = await handler(request)
            assert response.headers['Content-Type'] == 'application/octet-stream'

    async def test_view_image_header_injection_protection(self, server):
        # Find the handler
        handler = None
        for route in server.routes:
            if route.path == "/view" and route.method == "GET":
                handler = route.handler
                break

        assert handler is not None

        malicious_filename = 'image".png'
        import folder_paths
        folder_paths.annotated_filepath.return_value = (malicious_filename, "/tmp")
        folder_paths.get_directory_by_type.return_value = "/tmp"

        with patch('os.path.isfile', return_value=True), \
             patch('os.path.abspath', return_value='/tmp/image".png'), \
             patch('os.path.commonpath', return_value="/tmp"), \
             patch('aiohttp.web.FileResponse', side_effect=lambda path, headers: web.Response(status=200, headers=headers)):

            request = make_mocked_request("GET", f"/view?filename={malicious_filename}")
            response = await handler(request)

            # Verify double quote is replaced by underscore
            assert 'filename="image_.png"' in response.headers['Content-Disposition']

    async def test_user_manager_mimetype_protection(self):
        with patch('folder_paths.get_user_directory', return_value="/tmp/user"):
            user_manager = UserManager()

            # Mock get_user_data_path
            with patch.object(user_manager, 'get_request_user_filepath', return_value="/tmp/user/default/test.svg"):
                # Find the handler
                handler = None
                routes = web.RouteTableDef()
                user_manager.add_routes(routes)
                for route in routes:
                    if route.path == "/userdata/{file}" and route.method == "GET":
                        handler = route.handler
                        break

                assert handler is not None

                request = make_mocked_request("GET", "/userdata/test.svg")
                request.match_info['file'] = 'test.svg'

                with patch('os.path.exists', return_value=True), \
                     patch('os.path.isfile', return_value=True), \
                     patch('aiohttp.web.FileResponse', side_effect=lambda path, headers: web.Response(status=200, headers=headers)):

                    response = await handler(request)
                    assert response.headers['Content-Type'] == 'application/octet-stream'
                    assert 'filename="test.svg"' in response.headers['Content-Disposition']

    async def test_user_manager_header_injection_protection(self):
        with patch('folder_paths.get_user_directory', return_value="/tmp/user"):
            user_manager = UserManager()

            malicious_filename = 'data".txt'
            # Mock get_user_data_path
            with patch.object(user_manager, 'get_request_user_filepath', return_value='/tmp/user/default/data".txt'):
                # Find the handler
                handler = None
                routes = web.RouteTableDef()
                user_manager.add_routes(routes)
                for route in routes:
                    if route.path == "/userdata/{file}" and route.method == "GET":
                        handler = route.handler
                        break

                assert handler is not None

                request = make_mocked_request("GET", f"/userdata/{malicious_filename}")
                request.match_info['file'] = malicious_filename

                with patch('os.path.exists', return_value=True), \
                     patch('os.path.isfile', return_value=True), \
                     patch('aiohttp.web.FileResponse', side_effect=lambda path, headers: web.Response(status=200, headers=headers)):

                    response = await handler(request)
                    # Verify double quote is replaced by underscore
                    assert 'filename="data_.txt"' in response.headers['Content-Disposition']
