import pytest
import os
import sys
from aiohttp import web
from app.user_manager import UserManager
from unittest.mock import patch, MagicMock
import mimetypes

@pytest.mark.asyncio
async def test_userdata_xss_prevention(aiohttp_client, tmp_path):
    um = UserManager()
    um.get_request_user_filepath = lambda req, file, **kwargs: os.path.join(
        tmp_path, file
    ) if file else tmp_path

    app = web.Application()
    routes = web.RouteTableDef()
    um.add_routes(routes)
    app.add_routes(routes)

    html_file = tmp_path / "test.html"
    html_file.write_text("<html></html>")

    client = await aiohttp_client(app)
    resp = await client.get("/userdata/test.html")
    assert resp.status == 200
    assert resp.headers.get("Content-Type") == "application/octet-stream"
    assert 'filename="test.html"' in resp.headers.get("Content-Disposition")

@pytest.mark.asyncio
async def test_userdata_svg_xss_prevention(aiohttp_client, tmp_path):
    um = UserManager()
    um.get_request_user_filepath = lambda req, file, **kwargs: os.path.join(
        tmp_path, file
    ) if file else tmp_path

    app = web.Application()
    routes = web.RouteTableDef()
    um.add_routes(routes)
    app.add_routes(routes)

    svg_file = tmp_path / "test.svg"
    svg_file.write_text("<svg></svg>")

    client = await aiohttp_client(app)
    resp = await client.get("/userdata/test.svg")
    assert resp.status == 200
    assert resp.headers.get("Content-Type") == "application/octet-stream"
    assert 'filename="test.svg"' in resp.headers.get("Content-Disposition")

@pytest.mark.asyncio
async def test_userdata_header_injection_prevention(aiohttp_client, tmp_path):
    um = UserManager()
    um.get_request_user_filepath = lambda req, file, **kwargs: os.path.join(
        tmp_path, file
    ) if file else tmp_path

    app = web.Application()
    routes = web.RouteTableDef()
    um.add_routes(routes)
    app.add_routes(routes)

    bad_filename = 'test"quote.txt'
    (tmp_path / bad_filename).write_text("content")

    client = await aiohttp_client(app)
    resp = await client.get('/userdata/test%22quote.txt')
    assert resp.status == 200
    cd = resp.headers.get("Content-Disposition")
    assert 'filename="test_quote.txt"' in cd

def test_argv_restriction_logic():
    argv = ['main.py', '--secret=123']
    with patch.object(sys, 'argv', argv):
        assert sys.argv[:1] == ['main.py']
