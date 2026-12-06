#!/usr/bin/env python3
"""HITSZ SRun + CAS command-line login client."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import getpass
import http.cookiejar
import json
import os
import random
import re
import shutil
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass
from email.message import Message
from pathlib import Path
from typing import Any


PORTAL_BASE = "https://net.hitsz.edu.cn"
CAS_BASE = "https://ids.hit.edu.cn/authserver"
REDIRECT_CODES = {301, 302, 303, 307, 308}
AES_ALPHABET = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678"
MFA_DYNAMIC_TYPES = {"3", "4", "5", "11", "12", "13", "15"}
MFA_TYPE_NAMES = {
    "3": "短信验证码",
    "4": "企业微信验证码",
    "5": "今日校园验证码",
    "10": "安全令牌 OTP",
    "11": "邮箱验证码",
    "12": "钉钉验证码",
    "13": "WeLink 验证码",
    "15": "公众号验证码",
}
QR_STANDARD_SIZES = set(range(21, 178, 4))
MFA_QR_TYPE = "14"
QR_FG_WHITE = "\x1b[38;2;255;255;255m"
QR_FG_BLACK = "\x1b[38;2;0;0;0m"
QR_BG_WHITE = "\x1b[48;2;255;255;255m"
QR_BG_BLACK = "\x1b[48;2;0;0;0m"
ANSI_RESET = "\x1b[0m"
MFA_CODE_TYPES = {
    "3": "reAuthDynamicCodeType",
    "4": "reAuthWChatDynamicCodeType",
    "5": "reAuthCpdailyDynamicCodeType",
    "11": "reAuthEmailDynamicCodeType",
    "12": "reAuthDingTalkDynamicCodeType",
    "13": "reAuthWeLinkDynamicCodeType",
    "15": "reAuthWeChatServiceDynamicCodeType",
}
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/142.0.0.0 Safari/537.36"
)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def _return_response(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Message,
    ) -> Any:
        return fp

    http_error_301 = _return_response
    http_error_302 = _return_response
    http_error_303 = _return_response
    http_error_307 = _return_response
    http_error_308 = _return_response


@dataclass
class Response:
    status: int
    url: str
    headers: Message
    body: bytes


class Session:
    def __init__(
        self,
        *,
        insecure: bool = False,
        cookie_entries: list[dict[str, Any]] | None = None,
    ) -> None:
        self.jar = http.cookiejar.CookieJar()
        if cookie_entries:
            for entry in cookie_entries:
                cookie = http.cookiejar.Cookie(
                    version=entry.get("version", 0),
                    name=entry["name"],
                    value=entry["value"],
                    port=None,
                    port_specified=False,
                    domain=entry["domain"],
                    domain_specified=entry.get("domain_specified", True),
                    domain_initial_dot=entry.get("domain_initial_dot", False),
                    path=entry.get("path", "/"),
                    path_specified=True,
                    secure=entry.get("secure", False),
                    expires=entry.get("expires"),
                    discard=entry.get("discard", False),
                    comment=None,
                    comment_url=None,
                    rest={},
                )
                self.jar.set_cookie(cookie)

        context = (
            ssl._create_unverified_context()
            if insecure
            else ssl.create_default_context()
        )
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar),
            urllib.request.HTTPSHandler(context=context),
            NoRedirect(),
        )

    def request(
        self,
        url: str | urllib.parse.ParseResult,
        *,
        method: str = "GET",
        data: dict[str, Any] | str | bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: int = 30,
    ) -> Response:
        if isinstance(data, dict):
            body = urllib.parse.urlencode(data).encode("utf-8")
        elif isinstance(data, str):
            body = data.encode("utf-8")
        else:
            body = data
        merged_headers = {"User-Agent": USER_AGENT}
        if headers:
            merged_headers.update(headers)
        request = urllib.request.Request(
            url,
            data=body,
            headers=merged_headers,
            method=method,
        )
        try:
            raw = self.opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as error:
            raw = error
        with raw:
            return Response(
                status=raw.status,
                url=raw.geturl(),
                headers=raw.headers,
                body=raw.read(),
            )

    def follow(
        self,
        url: str | urllib.parse.ParseResult,
        *,
        method: str = "GET",
        data: dict[str, Any] | str | bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[Response, list[tuple[int, str]]]:
        current_url = str(url)
        current_method = method
        current_data = data
        chain: list[tuple[int, str]] = []
        for _ in range(12):
            response = self.request(
                current_url,
                method=current_method,
                data=current_data,
                headers=headers,
            )
            chain.append((response.status, current_url))
            if response.status not in REDIRECT_CODES:
                return response, chain
            location = response.headers.get("Location")
            if not location:
                raise RuntimeError(
                    f"HTTP {response.status} 缺少 Location 响应头"
                )
            current_url = urllib.parse.urljoin(current_url, location)
            if response.status == 303 or (
                response.status in {301, 302}
                and current_method.upper() == "POST"
            ):
                current_method = "GET"
                current_data = None
        raise RuntimeError("认证重定向次数过多")

    def export_cookies(self) -> list[dict[str, Any]]:
        return [
            {
                "name": cookie.name,
                "value": cookie.value,
                "domain": cookie.domain,
                "domain_specified": cookie.domain_specified,
                "domain_initial_dot": cookie.domain_initial_dot,
                "path": cookie.path,
                "secure": cookie.secure,
                "expires": cookie.expires,
                "discard": cookie.discard,
            }
            for cookie in self.jar
        ]


def redact_url(value: str) -> str:
    parsed = urllib.parse.urlsplit(value)
    query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    redacted = urllib.parse.urlencode(
        [(key, "<已隐藏>") for key, _ in query]
    )
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, redacted, parsed.fragment)
    )


def random_string(length: int) -> str:
    generator = random.SystemRandom()
    return "".join(generator.choice(AES_ALPHABET) for _ in range(length))


def encrypt_with_cryptography(plaintext: bytes, key: bytes, iv: bytes) -> str:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    padding = 16 - len(plaintext) % 16
    padded = plaintext + bytes([padding]) * padding
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return base64.b64encode(ciphertext).decode("ascii")


def encrypt_with_openssl(plaintext: bytes, key: bytes, iv: bytes) -> str:
    configured = os.environ.get("OPENSSL_BIN", "openssl")
    executable = shutil.which(configured)
    if not executable:
        raise RuntimeError("找不到 openssl 命令")
    result = subprocess.run(
        [
            executable,
            "enc",
            "-aes-128-cbc",
            "-K",
            key.hex(),
            "-iv",
            iv.hex(),
            "-nosalt",
            "-base64",
            "-A",
        ],
        input=plaintext,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"OpenSSL 加密失败：{message}")
    return result.stdout.decode("ascii").strip()


def encrypt_password(password: str, salt: str) -> str:
    key = salt.encode("utf-8")
    if len(key) != 16:
        raise RuntimeError("统一认证页返回了非预期的密码加密盐值")
    iv = random_string(16).encode("utf-8")
    plaintext = (random_string(64) + password).encode("utf-8")
    try:
        return encrypt_with_cryptography(plaintext, key, iv)
    except ImportError:
        return encrypt_with_openssl(plaintext, key, iv)


def decode_html(value: str) -> str:
    return (
        value.replace("&quot;", '"')
        .replace("&#39;", "'")
        .replace("&amp;", "&")
    )


def read_hidden_input(page: str, field_id: str) -> str:
    match = re.search(
        rf'<input\b[^>]*\bid="{re.escape(field_id)}"[^>]*>',
        page,
        re.IGNORECASE,
    )
    if not match:
        raise RuntimeError(f"登录页缺少字段 {field_id}")
    value = re.search(r'\bvalue="([^"]*)"', match.group(0), re.IGNORECASE)
    return decode_html(value.group(1) if value else "")


def read_json_from_script(page: str, variable_name: str) -> dict[str, Any]:
    marker = page.find(f"var {variable_name} =")
    if marker < 0:
        raise RuntimeError(f"二次认证页缺少 {variable_name}")
    start = page.find("{", marker)
    if start < 0:
        raise RuntimeError(f"无法定位 {variable_name}")
    depth = 0
    quoted = False
    escaped = False
    for index in range(start, len(page)):
        character = page[index]
        if quoted:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                quoted = False
            continue
        if character == '"':
            quoted = True
        elif character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return json.loads(page[start : index + 1])
    raise RuntimeError(f"{variable_name} 的 JSON 结构不完整")


def visible_text(body: bytes) -> str:
    text = body.decode("utf-8-sig", "replace")
    text = re.sub(r"<script\b[^>]*>.*?</script>", " ", text, flags=re.I | re.S)
    text = re.sub(r"<style\b[^>]*>.*?</style>", " ", text, flags=re.I | re.S)
    text = re.sub(r"<[^>]+>", " ", text)
    text = text.replace("&nbsp;", " ")
    return re.sub(r"\s+", " ", text).strip()


def _paeth(left: int, above: int, upper_left: int) -> int:
    estimate = left + above - upper_left
    left_distance = abs(estimate - left)
    above_distance = abs(estimate - above)
    upper_left_distance = abs(estimate - upper_left)
    if left_distance <= above_distance and left_distance <= upper_left_distance:
        return left
    if above_distance <= upper_left_distance:
        return above
    return upper_left


def decode_png_luma(data: bytes) -> tuple[int, int, list[int]]:
    """Decode common non-interlaced PNG formats into 8-bit luminance."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise RuntimeError("二维码接口没有返回 PNG 图片")
    position = 8
    width = height = bit_depth = color_type = interlace = 0
    idat_parts: list[bytes] = []
    palette: list[tuple[int, int, int]] = []
    while position + 12 <= len(data):
        length = struct.unpack(">I", data[position : position + 4])[0]
        chunk_type = data[position + 4 : position + 8]
        chunk = data[position + 8 : position + 8 + length]
        position += length + 12
        if chunk_type == b"IHDR":
            (
                width,
                height,
                bit_depth,
                color_type,
                compression,
                filtering,
                interlace,
            ) = struct.unpack(">IIBBBBB", chunk)
            if compression != 0 or filtering != 0 or interlace != 0:
                raise RuntimeError("二维码 PNG 使用了不支持的编码方式")
        elif chunk_type == b"PLTE":
            palette = [
                tuple(chunk[index : index + 3])
                for index in range(0, len(chunk), 3)
            ]
        elif chunk_type == b"IDAT":
            idat_parts.append(chunk)
        elif chunk_type == b"IEND":
            break
    if not width or not height or not idat_parts:
        raise RuntimeError("二维码 PNG 数据不完整")

    channels_by_type = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    channels = channels_by_type.get(color_type)
    if channels is None or bit_depth not in {1, 2, 4, 8, 16}:
        raise RuntimeError("二维码 PNG 色彩格式不受支持")
    row_bytes = (width * channels * bit_depth + 7) // 8
    bytes_per_pixel = max(1, (channels * bit_depth + 7) // 8)
    inflated = zlib.decompress(b"".join(idat_parts))
    expected_size = height * (row_bytes + 1)
    if len(inflated) < expected_size:
        raise RuntimeError("二维码 PNG 像素数据长度不正确")

    previous = bytearray(row_bytes)
    rows: list[bytearray] = []
    offset = 0
    for _ in range(height):
        filter_type = inflated[offset]
        offset += 1
        raw_row = inflated[offset : offset + row_bytes]
        offset += row_bytes
        row = bytearray(row_bytes)
        for index, value in enumerate(raw_row):
            left = row[index - bytes_per_pixel] if index >= bytes_per_pixel else 0
            above = previous[index]
            upper_left = (
                previous[index - bytes_per_pixel]
                if index >= bytes_per_pixel
                else 0
            )
            if filter_type == 0:
                predictor = 0
            elif filter_type == 1:
                predictor = left
            elif filter_type == 2:
                predictor = above
            elif filter_type == 3:
                predictor = (left + above) // 2
            elif filter_type == 4:
                predictor = _paeth(left, above, upper_left)
            else:
                raise RuntimeError(f"二维码 PNG 使用了未知过滤器 {filter_type}")
            row[index] = (value + predictor) & 0xFF
        rows.append(row)
        previous = row

    def row_samples(row: bytearray) -> list[int]:
        sample_count = width * channels
        if bit_depth == 8:
            return list(row[:sample_count])
        if bit_depth == 16:
            return [
                row[index]
                for index in range(0, sample_count * 2, 2)
            ]
        samples: list[int] = []
        mask = (1 << bit_depth) - 1
        for index in range(sample_count):
            bit_offset = index * bit_depth
            byte_index = bit_offset // 8
            shift = 8 - bit_depth - (bit_offset % 8)
            samples.append((row[byte_index] >> shift) & mask)
        return samples

    luminance: list[int] = []
    for row in rows:
        samples = row_samples(row)
        for pixel_index in range(width):
            values = samples[
                pixel_index * channels : (pixel_index + 1) * channels
            ]
            if color_type == 0:
                luminance.append(round(values[0] * 255 / ((1 << bit_depth) - 1)))
            elif color_type == 2:
                luminance.append(
                    round(0.299 * values[0] + 0.587 * values[1] + 0.114 * values[2])
                )
            elif color_type == 3:
                if values[0] >= len(palette):
                    raise RuntimeError("二维码 PNG 调色板索引越界")
                red, green, blue = palette[values[0]]
                luminance.append(round(0.299 * red + 0.587 * green + 0.114 * blue))
            elif color_type == 4:
                luminance.append(values[0])
            else:
                luminance.append(
                    round(0.299 * values[0] + 0.587 * values[1] + 0.114 * values[2])
                )
    return width, height, luminance


def _finder_score(matrix: list[list[bool]]) -> float:
    patterns = [
        (0, 0),
        (0, len(matrix) - 7),
        (len(matrix) - 7, 0),
    ]
    expected = [
        "1111111",
        "1000001",
        "1011101",
        "1011101",
        "1011101",
        "1000001",
        "1111111",
    ]
    correct = 0
    for start_y, start_x in patterns:
        for row in range(7):
            for column in range(7):
                actual = matrix[start_y + row][start_x + column]
                if actual == (expected[row][column] == "1"):
                    correct += 1
    return correct / 147


def png_to_qr_matrix(data: bytes) -> list[list[bool]]:
    width, height, pixels = decode_png_luma(data)
    dark_points = [
        (index % width, index // width)
        for index, value in enumerate(pixels)
        if value < 128
    ]
    if not dark_points:
        raise RuntimeError("二维码图片中没有找到黑色模块")
    min_x = min(point[0] for point in dark_points)
    max_x = max(point[0] for point in dark_points)
    min_y = min(point[1] for point in dark_points)
    max_y = max(point[1] for point in dark_points)
    span_x = max_x - min_x + 1
    span_y = max_y - min_y + 1
    if span_x != span_y:
        raise RuntimeError("二维码图片不是正方形")

    candidates: list[tuple[float, int, int]] = []
    for scale in range(1, min(32, span_x) + 1):
        if span_x % scale:
            continue
        dimension = span_x // scale
        if dimension not in QR_STANDARD_SIZES:
            continue
        matrix = [
            [
                pixels[
                    (min_y + row * scale + scale // 2) * width
                    + min_x
                    + column * scale
                    + scale // 2
                ]
                < 128
                for column in range(dimension)
            ]
            for row in range(dimension)
        ]
        candidates.append((_finder_score(matrix), scale, dimension))
    if not candidates:
        raise RuntimeError("无法识别二维码的模块尺寸")
    score, scale, dimension = max(candidates)
    if score < 0.85:
        raise RuntimeError("二维码定位图案校验失败")
    return [
        [
            pixels[
                (min_y + row * scale + scale // 2) * width
                + min_x
                + column * scale
                + scale // 2
            ]
            < 128
            for column in range(dimension)
        ]
        for row in range(dimension)
    ]


def render_qr_terminal(
    matrix: list[list[bool]],
    quiet_zone: int = 4,
    style: str = "dark",
) -> str:
    dimension = len(matrix)
    padded_size = dimension + quiet_zone * 2

    def dark_at(row: int, column: int) -> bool:
        if (
            row < quiet_zone
            or column < quiet_zone
            or row >= quiet_zone + dimension
            or column >= quiet_zone + dimension
        ):
            return False
        return matrix[row - quiet_zone][column - quiet_zone]

    lines: list[str] = []
    for top_row in range(0, padded_size, 2):
        line: list[str] = [ANSI_RESET] if style == "ansi" else []
        for column in range(padded_size):
            upper_dark = dark_at(top_row, column)
            lower_dark = (
                dark_at(top_row + 1, column)
                if top_row + 1 < padded_size
                else False
            )
            if style == "ansi":
                line.append(QR_FG_BLACK if upper_dark else QR_FG_WHITE)
                line.append(QR_BG_BLACK if lower_dark else QR_BG_WHITE)
                line.append("▀")
            elif style == "dark":
                if not upper_dark and not lower_dark:
                    line.append("█")
                elif not upper_dark and lower_dark:
                    line.append("▀")
                elif upper_dark and not lower_dark:
                    line.append("▄")
                else:
                    line.append(" ")
            elif style == "light":
                if upper_dark and lower_dark:
                    line.append("█")
                elif upper_dark and not lower_dark:
                    line.append("▀")
                elif not upper_dark and lower_dark:
                    line.append("▄")
                else:
                    line.append(" ")
            else:
                raise RuntimeError(f"未知二维码显示样式：{style}")
        if style == "ansi":
            line.append(ANSI_RESET)
        lines.append("".join(line))
    return "\n".join(lines)


def enable_windows_virtual_terminal() -> bool:
    if os.name != "nt":
        return False
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        enable_virtual_terminal_processing = 0x0004
        return bool(
            kernel32.SetConsoleMode(
                handle,
                mode.value | enable_virtual_terminal_processing,
            )
        )
    except (AttributeError, OSError):
        return False


def open_image_file(path: Path) -> bool:
    try:
        if os.name == "nt":
            os.startfile(path)  # type: ignore[attr-defined]
            return True
        opener = shutil.which("xdg-open") or shutil.which("open")
        if not opener:
            return False
        subprocess.Popen(
            [opener, str(path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return True
    except (OSError, AttributeError):
        return False


def read_secret(prompt: str, environment_name: str) -> str:
    from_environment = os.environ.get(environment_name)
    if from_environment is not None:
        return from_environment
    if not sys.stdin.isatty():
        raise RuntimeError(
            f"需要交互终端，或在当前进程设置环境变量 {environment_name}"
        )
    return getpass.getpass(prompt)


def get_sso_redirect(session: Session) -> str:
    page_url = f"{PORTAL_BASE}/srun_portal_sso?ac_id=1&theme=basic4"
    url = f"{PORTAL_BASE}/v1/srun_portal_sso?ac_id=1&theme=basic4"
    response = session.request(
        url,
        headers={"Accept": "application/json", "Referer": page_url},
    )
    data = json.loads(response.body.decode("utf-8"))
    if not data.get("Redirect"):
        raise RuntimeError(
            f"SRun 未返回统一认证地址：{data.get('message', '未知错误')}"
        )
    return data["Redirect"]


def get_qr_login_page(
    session: Session,
) -> tuple[str, str, str, str]:
    sso_url = get_sso_redirect(session)
    response = session.request(
        sso_url,
        headers={"Accept-Language": "zh-CN,zh;q=0.9"},
    )
    if response.status != 200:
        raise RuntimeError(f"统一认证页返回 HTTP {response.status}")
    page = response.body.decode("utf-8-sig", "replace")
    execution = read_hidden_input(page, "execution")
    try:
        lt = read_hidden_input(page, "lt")
    except RuntimeError:
        lt = ""
    return sso_url, page, lt, execution


def create_initial_qr(
    session: Session,
    sso_url: str,
) -> tuple[str, bytes]:
    token_url = (
        f"{CAS_BASE}/qrCode/getToken?"
        + urllib.parse.urlencode({"ts": int(time.time() * 1000)})
    )
    token_response = session.request(
        token_url,
        headers={
            "Accept": "text/plain, */*; q=0.01",
            "Referer": sso_url,
            "X-Requested-With": "XMLHttpRequest",
        },
    )
    uuid = token_response.body.decode("utf-8", "replace").strip()
    if token_response.status != 200 or not uuid:
        raise RuntimeError("统一认证未返回二维码令牌")
    code_url = (
        f"{CAS_BASE}/qrCode/getCode?"
        + urllib.parse.urlencode({"uuid": uuid})
    )
    code_response = session.request(
        code_url,
        headers={"Accept": "image/png,*/*", "Referer": sso_url},
    )
    if code_response.status != 200 or not code_response.body:
        raise RuntimeError("统一认证未返回二维码图片")
    return uuid, code_response.body


def wait_for_initial_qr(
    session: Session,
    sso_url: str,
    uuid: str,
    timeout_seconds: int,
) -> str:
    deadline = time.monotonic() + timeout_seconds
    announced_scan = False
    last_status = ""
    while time.monotonic() < deadline:
        status_url = (
            f"{CAS_BASE}/qrCode/getStatus.htl?"
            + urllib.parse.urlencode(
                {
                    "ts": int(time.time() * 1000),
                    "uuid": uuid,
                }
            )
        )
        try:
            response = session.request(
                status_url,
                headers={
                    "Accept": "text/plain, */*; q=0.01",
                    "Referer": sso_url,
                    "X-Requested-With": "XMLHttpRequest",
                },
                timeout=10,
            )
            status = response.body.decode("utf-8", "replace").strip()
        except (OSError, urllib.error.URLError):
            time.sleep(1.5)
            continue
        if status != last_status:
            if status == "2" and not announced_scan:
                print("\r二维码已扫描，请在哈工大 APP 中确认登录……", end="", flush=True)
                announced_scan = True
            last_status = status
        if status == "1":
            print("\r手机已确认登录。", flush=True)
            return "confirmed"
        if status == "3":
            return "expired"
        time.sleep(1.5)
    return "timeout"


def complete_initial_qr_login(
    session: Session,
    *,
    sso_url: str,
    page: str,
    lt: str,
    execution: str,
    uuid: str,
) -> dict[str, Any]:
    service_url = (
        urllib.parse.parse_qs(urllib.parse.urlsplit(sso_url).query).get(
            "service", []
        )
        or ["http://10.248.98.2/srun_portal_sso"]
    )[0]
    action = (
        f"{CAS_BASE}/login?"
        + urllib.parse.urlencode(
            {"display": "qrLogin", "service": service_url}
        )
    )
    form = {
        "lt": lt,
        "uuid": uuid,
        "cllt": "qrLogin",
        "dllt": "generalLogin",
        "execution": execution,
        "_eventId": "submit",
        "rmShown": "1",
    }
    result, chain = session.follow(
        action,
        method="POST",
        data=form,
        headers={
            "Accept": (
                "text/html,application/xhtml+xml,application/xml;"
                "q=0.9,*/*;q=0.8"
            ),
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": "https://ids.hit.edu.cn",
            "Referer": sso_url,
        },
    )
    print(
        "      "
        + " -> ".join(
            f"{status} {redact_url(url)}" for status, url in chain
        )
    )
    parsed = urllib.parse.urlsplit(result.url)
    if (
        parsed.path.endswith("/srun_portal_sso")
        and "ticket" in urllib.parse.parse_qs(parsed.query)
    ):
        return complete_portal(session, result.url)
    if "/reAuthCheck/" in parsed.path:
        re_auth = read_json_from_script(
            result.body.decode("utf-8-sig", "replace"),
            "reAuthParams",
        )
        raise RuntimeError(
            "扫码身份验证已完成，但学校仍要求额外的 "
            f"{MFA_TYPE_NAMES.get(str(re_auth.get('reAuthType')), '二次认证')}；"
            "请改用普通账号密码模式"
        )
    raise RuntimeError(
        "扫码后未取得 CAS 票据：" + visible_text(result.body)[:200]
    )


def login_with_qr(
    session: Session,
    *,
    qr_image_path: Path | None,
    timeout_seconds: int,
    qr_style: str,
    qr_open: bool,
) -> dict[str, Any]:
    print("[1/3] 获取 SRun 统一认证入口")
    sso_url, page, lt, execution = get_qr_login_page(session)
    print(f"      {redact_url(sso_url)}")

    for attempt in range(1, 4):
        print(f"[2/3] 获取扫码令牌（第 {attempt}/3 次）")
        uuid, image = create_initial_qr(session, sso_url)
        saved_image_path = qr_image_path or (
            Path.cwd() / "hitsz-login-qr.png"
        )
        image_saved = False
        try:
            saved_image_path.parent.mkdir(parents=True, exist_ok=True)
            saved_image_path.write_bytes(image)
            try:
                saved_image_path.chmod(0o600)
            except OSError:
                pass
            image_saved = True
        except OSError as error:
            print(f"提示：无法保存二维码 PNG（{error}）")
        matrix = png_to_qr_matrix(image)
        effective_style = qr_style
        if effective_style == "auto":
            effective_style = "image" if os.name == "nt" else "dark"
        if effective_style == "ansi" and os.name == "nt":
            if not enable_windows_virtual_terminal():
                effective_style = "image"
        if effective_style == "ansi":
            print("\x1b[2J\x1b[H", end="")
        else:
            print()
        if effective_style == "image":
            if image_saved and (qr_open or os.name == "nt"):
                opened = open_image_file(saved_image_path)
                if opened:
                    print("已自动打开二维码图片，请使用哈工大 APP 扫描。")
                else:
                    print("无法自动打开图片，请手动打开下面的二维码文件：")
                print(f"二维码图片：{saved_image_path}")
            elif image_saved:
                print("请打开下面的二维码图片并使用哈工大 APP 扫描：")
                print(f"二维码图片：{saved_image_path}")
            else:
                print("二维码图片保存失败，改用终端方块显示。")
                effective_style = "dark"
        if effective_style != "image":
            print("请使用哈工大 APP 扫描下面的二维码：")
            print(render_qr_terminal(matrix, style=effective_style))
            if image_saved:
                print(f"原始二维码图片：{saved_image_path}")
        print(
            f"等待手机确认，最长 {timeout_seconds} 秒。"
            "按 Ctrl+C 可取消。",
            flush=True,
        )
        status = wait_for_initial_qr(
            session,
            sso_url,
            uuid,
            timeout_seconds,
        )
        if status == "confirmed":
            break
        if status == "timeout":
            raise RuntimeError("等待扫码确认超时")
        print("\n二维码已失效，正在刷新。")
    else:
        raise RuntimeError("连续三次二维码失效，登录未完成")

    print("[3/3] 回传 CAS 票据并完成 SRun 认证")
    return complete_initial_qr_login(
        session,
        sso_url=sso_url,
        page=page,
        lt=lt,
        execution=execution,
        uuid=uuid,
    )


def send_mfa_code(session: Session, re_auth: dict[str, Any]) -> dict[str, Any]:
    account_type = str(re_auth.get("reAuthType", ""))
    code_type_name = MFA_CODE_TYPES.get(account_type)
    if not code_type_name:
        raise RuntimeError(
            f"当前二次认证类型为 {account_type}"
            f"（{MFA_TYPE_NAMES.get(account_type, '未知')}），"
            "无法发送数字验证码"
        )
    response = session.request(
        f"{CAS_BASE}/dynamicCode/getDynamicCodeByReauth.do",
        method="POST",
        data={
            "userName": re_auth.get("reAuthUserId", ""),
            "authCodeTypeName": code_type_name,
        },
        headers={
            "Accept": "application/json, text/javascript, */*; q=0.01",
            "Content-Type": (
                "application/x-www-form-urlencoded; charset=UTF-8"
            ),
            "Origin": "https://ids.hit.edu.cn",
            "Referer": CAS_BASE,
            "X-Requested-With": "XMLHttpRequest",
        },
    )
    data = json.loads(response.body.decode("utf-8"))
    if data.get("res") not in {
        "success",
        "wechat_success",
        "cpdaily_success",
        "other_success",
    }:
        raise RuntimeError(
            "发送验证码失败："
            f"{data.get('returnMessage') or data.get('res') or '未知错误'}"
        )
    return data


def save_mfa_state(
    path: Path,
    *,
    session: Session,
    username: str,
    re_auth: dict[str, Any],
    page_url: str,
) -> None:
    state = {
        "version": 1,
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "username": username,
        "service": re_auth["service"],
        "re_auth": re_auth,
        "page_url": page_url,
        "cookies": session.export_cookies(),
    }
    path.write_text(json.dumps(state, ensure_ascii=False, indent=2), "utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass


def load_mfa_state(
    path: Path,
    *,
    insecure: bool,
) -> tuple[Session, str, dict[str, Any], str]:
    state = json.loads(path.read_text("utf-8"))
    if state.get("version") != 1:
        raise RuntimeError("不支持的二次认证状态文件版本")
    created_at = dt.datetime.fromisoformat(state["created_at"])
    age = dt.datetime.now(dt.timezone.utc) - created_at
    if age.total_seconds() > 600:
        raise RuntimeError("二次认证状态已超过 10 分钟，请重新执行密码认证")
    session = Session(
        insecure=insecure,
        cookie_entries=state.get("cookies", []),
    )
    return (
        session,
        state["username"],
        state["re_auth"],
        state["page_url"],
    )


def authenticate_password(
    session: Session,
    username: str,
) -> tuple[str, Any]:
    print("[1/4] 获取 SRun 统一认证入口")
    sso_url = get_sso_redirect(session)
    print(f"      {redact_url(sso_url)}")

    print("[2/4] 建立 CAS 会话并检查验证码策略")
    login_response = session.request(
        sso_url,
        headers={"Accept-Language": "zh-CN,zh;q=0.9"},
    )
    if login_response.status != 200:
        raise RuntimeError(
            f"统一认证页返回 HTTP {login_response.status}"
        )
    login_page = login_response.body.decode("utf-8-sig", "replace")
    salt = read_hidden_input(login_page, "pwdEncryptSalt")
    execution = read_hidden_input(login_page, "execution")
    try:
        lt = read_hidden_input(login_page, "lt")
    except RuntimeError:
        lt = ""

    captcha_url = (
        f"{CAS_BASE}/checkNeedCaptcha.htl?"
        + urllib.parse.urlencode({"username": username})
    )
    captcha_response = session.request(
        captcha_url,
        headers={
            "Accept": "application/json",
            "Referer": sso_url,
            "X-Requested-With": "XMLHttpRequest",
        },
    )
    captcha = json.loads(captcha_response.body.decode("utf-8"))
    if captcha.get("isNeed"):
        raise RuntimeError(
            "该账号当前要求滑块验证码；脚本不会绕过它，"
            "请先在浏览器完成一次登录。"
        )

    print("[3/4] 提交账号密码")
    password = read_secret(
        "统一身份认证密码（输入不回显）：",
        "HITSZ_PASSWORD",
    )
    if not password:
        raise RuntimeError("密码为空")
    service_url = (
        urllib.parse.parse_qs(urllib.parse.urlsplit(sso_url).query).get(
            "service", []
        )
        or ["http://10.248.98.2/srun_portal_sso"]
    )[0]
    action = (
        f"{CAS_BASE}/login?"
        + urllib.parse.urlencode({"service": service_url})
    )
    form = {
        "username": username,
        "password": encrypt_password(password, salt),
        "captcha": "",
        "_eventId": "submit",
        "cllt": "userNameLogin",
        "dllt": "generalLogin",
        "lt": lt,
        "execution": execution,
    }
    result, chain = session.follow(
        action,
        method="POST",
        data=form,
        headers={
            "Accept": (
                "text/html,application/xhtml+xml,application/xml;"
                "q=0.9,*/*;q=0.8"
            ),
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": "https://ids.hit.edu.cn",
            "Referer": sso_url,
        },
    )
    print(
        "      "
        + " -> ".join(
            f"{status} {redact_url(url)}" for status, url in chain
        )
    )
    if "/reAuthCheck/" in urllib.parse.urlsplit(result.url).path:
        page = result.body.decode("utf-8-sig", "replace")
        return "mfa", (read_json_from_script(page, "reAuthParams"), result.url)
    parsed = urllib.parse.urlsplit(result.url)
    if (
        parsed.path.endswith("/srun_portal_sso")
        and "ticket" in urllib.parse.parse_qs(parsed.query)
    ):
        return "ticket", result.url
    error = re.search(
        r'id="showErrorTip"[^>]*>([^<]+)<|'
        r'class="form-error[^"]*"[^>]*>([^<]+)<',
        page,
        re.IGNORECASE,
    ) if (page := result.body.decode("utf-8-sig", "replace")) else None
    message = (
        (error.group(1) or error.group(2))
        if error
        else visible_text(result.body)[:200]
    )
    raise RuntimeError(f"账号密码认证未完成：{message}")


def complete_portal(session: Session, ticket_url: str) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(ticket_url)
    api_url = (
        f"{PORTAL_BASE}/v1/srun_portal_sso?"
        + parsed.query
    )
    response = session.request(
        api_url,
        headers={"Accept": "application/json", "Referer": ticket_url},
    )
    return json.loads(response.body.decode("utf-8"))


def submit_mfa(
    session: Session,
    *,
    username: str,
    re_auth: dict[str, Any],
    page_url: str,
    resend: bool,
    trust_device: bool,
) -> dict[str, Any]:
    account_type = str(re_auth.get("reAuthType", ""))
    if account_type in MFA_DYNAMIC_TYPES and resend:
        sent = send_mfa_code(session, re_auth)
        print(f"      已重发：{sent.get('returnMessage', '请查收验证码')}")

    print("[4/4] 输入二次认证验证码")
    code = read_secret(
        f"{MFA_TYPE_NAMES.get(account_type, '二次认证验证码')}"
        "（输入不回显）：",
        "HITSZ_MFA_CODE",
    ).strip()
    if not code:
        raise RuntimeError("验证码为空")
    response = session.request(
        f"{CAS_BASE}/reAuthCheck/reAuthSubmit.do",
        method="POST",
        data={
            "service": re_auth["service"],
            "reAuthType": account_type,
            "isMultifactor": str(
                re_auth.get("isMultifactor", "true")
            ).lower(),
            "password": "",
            "dynamicCode": code,
            "uuid": "",
            "answer1": "",
            "answer2": "",
            "otpCode": code if account_type == "10" else "",
            "skipTmpReAuth": "true" if trust_device else "false",
        },
        headers={
            "Accept": "application/json, text/javascript, */*; q=0.01",
            "Content-Type": (
                "application/x-www-form-urlencoded; charset=UTF-8"
            ),
            "Origin": "https://ids.hit.edu.cn",
            "Referer": page_url,
            "X-Requested-With": "XMLHttpRequest",
        },
    )
    result = json.loads(response.body.decode("utf-8"))
    if result.get("code") in {"reAuth_failed", "reAuth_unauthorized"}:
        raise RuntimeError(
            f"二次认证失败：{result.get('msg', result.get('code'))}"
        )

    login_url = (
        f"{CAS_BASE}/login?"
        + urllib.parse.urlencode({"service": re_auth["service"]})
    )
    login, chain = session.follow(
        login_url,
        headers={"Referer": page_url},
    )
    print(
        "      "
        + " -> ".join(
            f"{status} {redact_url(url)}" for status, url in chain
        )
    )
    parsed = urllib.parse.urlsplit(login.url)
    if (
        not parsed.path.endswith("/srun_portal_sso")
        or "ticket" not in urllib.parse.parse_qs(parsed.query)
    ):
        raise RuntimeError(
            "二次认证后未取得 CAS 票据："
            + visible_text(login.body)[:200]
        )
    return complete_portal(session, login.url)


def get_portal_info(session: Session) -> dict[str, Any]:
    callback = f"cb_{int(dt.datetime.now().timestamp() * 1000)}"
    url = (
        f"{PORTAL_BASE}/cgi-bin/rad_user_info?"
        + urllib.parse.urlencode({"callback": callback})
    )
    response = session.request(url)
    text = response.body.decode("utf-8", "replace").strip()
    if text.startswith("{"):
        return json.loads(text)
    start = text.find("(")
    end = text.rfind(")")
    if start >= 0 and end > start:
        return json.loads(text[start + 1 : end])
    raise RuntimeError("无法解析 SRun 在线状态")


def print_result(session: Session, result: dict[str, Any]) -> None:
    print("SRun 认证结果：")
    print(
        json.dumps(
            {
                "code": result.get("code"),
                "message": result.get("message"),
                "error": result.get("error"),
                "suc_msg": result.get("suc_msg"),
                "redirect": (
                    redact_url(result["Redirect"])
                    if result.get("Redirect")
                    else None
                ),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    try:
        info = get_portal_info(session)
        print(
            json.dumps(
                {
                    "user_name": info.get("user_name"),
                    "online_ip": info.get("online_ip"),
                    "products_name": info.get("products_name"),
                    "online_device_total": info.get(
                        "online_device_total"
                    ),
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    except Exception:
        pass


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="哈工深校园网 SRun + 统一身份认证命令行登录"
    )
    parser.add_argument(
        "username",
        nargs="?",
        default=os.environ.get("HITSZ_USERNAME", ""),
        help="统一身份认证账号；省略时会交互输入",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="跳过 HTTPS 证书校验（仅用于证书链异常的受控环境）",
    )
    parser.add_argument(
        "--qr",
        action="store_true",
        help="使用哈工大 APP 扫码登录，不输入账号和密码",
    )
    parser.add_argument(
        "--qr-image",
        type=Path,
        help="同时把二维码 PNG 保存到指定路径",
    )
    parser.add_argument(
        "--qr-timeout",
        type=int,
        default=150,
        help="每个二维码的等待秒数，默认 150",
    )
    parser.add_argument(
        "--qr-style",
        choices=["auto", "dark", "light", "ansi", "image"],
        default="auto",
        help=(
            "二维码显示方式：auto 在 Windows 打开图片、"
            "其他系统显示深色方块；也可选 dark/light/ansi/image"
        ),
    )
    parser.add_argument(
        "--qr-open",
        action="store_true",
        help="打开保存的二维码 PNG；Windows 的 auto 模式会自动打开",
    )
    parser.add_argument(
        "--trust-device",
        action="store_true",
        help="二次认证时向学校提交“信任此设备”",
    )
    parser.add_argument(
        "--resend",
        action="store_true",
        help="续接二次认证会话时重新发送验证码",
    )
    parser.add_argument(
        "--prepare-file",
        type=Path,
        help="发送验证码后保存二次认证会话并退出（测试/续接用）",
    )
    parser.add_argument(
        "--complete-file",
        type=Path,
        help="载入二次认证会话并完成验证码提交",
    )
    args = parser.parse_args()
    if args.qr and args.complete_file:
        parser.error("--qr 不能与 --complete-file 同时使用")
    if args.qr_timeout < 30:
        parser.error("--qr-timeout 不能小于 30 秒")
    return args


def main() -> int:
    args = parse_arguments()
    if args.qr:
        session = Session(insecure=args.insecure)
        result = login_with_qr(
            session,
            qr_image_path=args.qr_image,
            timeout_seconds=args.qr_timeout,
            qr_style=args.qr_style,
            qr_open=args.qr_open,
        )
        print_result(session, result)
        return 0
    if args.complete_file:
        session, username, re_auth, page_url = load_mfa_state(
            args.complete_file,
            insecure=args.insecure,
        )
        print("[续接] 已载入二次认证会话")
    else:
        session = Session(insecure=args.insecure)
        username = args.username.strip()
        if not username:
            if not sys.stdin.isatty():
                raise RuntimeError(
                    "当前不是交互终端，请通过 HITSZ_USERNAME 提供账号"
                )
            username = input("统一身份认证账号：").strip()
        if not username:
            raise RuntimeError("账号为空")
        kind, value = authenticate_password(session, username)
        if kind == "ticket":
            print_result(session, complete_portal(session, value))
            return 0
        re_auth, page_url = value
        account_type = str(re_auth.get("reAuthType", ""))
        if account_type in MFA_DYNAMIC_TYPES:
            sent = send_mfa_code(session, re_auth)
            print(
                f"      已发送 "
                f"{MFA_TYPE_NAMES.get(account_type, '二次认证验证码')}："
                f"{sent.get('returnMessage', '请查收')}"
            )
        elif account_type == "10":
            print("      当前为安全令牌 OTP，请从令牌读取 6 位数字")
        else:
            raise RuntimeError(
                f"当前二次认证类型 {account_type}"
                f"（{MFA_TYPE_NAMES.get(account_type, '未知')}）"
                "不支持本脚本的数字验证码流程"
            )

    if args.prepare_file:
        save_mfa_state(
            args.prepare_file,
            session=session,
            username=username,
            re_auth=re_auth,
            page_url=page_url,
        )
        print(f"验证码已发送，认证状态已保存到 {args.prepare_file}")
        return 0

    result = submit_mfa(
        session,
        username=username,
        re_auth=re_auth,
        page_url=page_url,
        resend=args.resend,
        trust_device=args.trust_device,
    )
    print_result(session, result)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\n已取消。", file=sys.stderr)
        raise SystemExit(130)
    except Exception as error:
        print(f"失败：{error}", file=sys.stderr)
        raise SystemExit(1)
