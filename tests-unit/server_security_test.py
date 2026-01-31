
import pytest, sys, asyncio, json
from unittest.mock import MagicMock, patch

@pytest.mark.asyncio
async def test_system_stats_argv_restriction():
    with patch('sys.argv', ['main.py', '--sensitive', 'secret']):
        m = MagicMock()
        sys.modules.update({k: m for k in ['nodes', 'folder_paths', 'execution', 'comfy_execution.jobs', 'comfy_api', 'node_helpers', 'comfyui_manager', 'app.frontend_management', 'comfy_api.internal', 'app.assets.scanner', 'app.assets.api.routes', 'app.user_manager', 'app.model_manager', 'app.custom_node_manager', 'app.subgraph_manager', 'api_server.routes.internal.internal_routes', 'protocol', 'middleware.cache_middleware']})
        sys.modules.update({'comfy': m, 'comfy.model_management': m.model_management, 'comfy.cli_args': m.cli_args, 'comfy.utils': m.utils})
        mv = MagicMock(); mv.__version__ = "1.2.3"; sys.modules['comfyui_version'] = mv
        m.model_management.get_total_memory.return_value = (1, 1)
        m.model_management.get_free_memory.return_value = (1, 1)
        m.model_management.get_torch_device.return_value.type = "cuda"
        m.model_management.get_torch_device.return_value.index = 0
        m.model_management.get_torch_device_name.return_value = "cuda"
        m.model_management.torch_version = "2.0.0"
        m.FrontendManager.get_required_frontend_version.return_value = "1"
        m.FrontendManager.get_installed_templates_version.return_value = "1"
        m.FrontendManager.get_required_templates_version.return_value = "1"
        if 'server' in sys.modules: del sys.modules['server']
        from server import PromptServer
        s = PromptServer(asyncio.get_event_loop())
        h = next(r.handler for r in s.routes if getattr(r, 'path', None) == '/system_stats')
        r = await h(MagicMock())
        d = json.loads(r.body)
        assert d['system']['argv'] == ['main.py']
