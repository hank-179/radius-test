#!/usr/bin/env python3
"""
Send a RADIUS Access-Request and report whether the login was accepted.

This script uses only the Python standard library and implements PAP
User-Password hiding as described by RADIUS.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import ipaddress
import os
import socket
import struct
import sys
import time
from dataclasses import dataclass


ACCESS_REQUEST = 1
ACCESS_ACCEPT = 2
ACCESS_REJECT = 3
ACCESS_CHALLENGE = 11

ATTR_USER_NAME = 1
ATTR_USER_PASSWORD = 2
ATTR_NAS_IP_ADDRESS = 4
ATTR_SERVICE_TYPE = 6
ATTR_REPLY_MESSAGE = 18
ATTR_STATE = 24
ATTR_NAS_IDENTIFIER = 32
ATTR_MESSAGE_AUTHENTICATOR = 80

SERVICE_TYPE_AUTHENTICATE_ONLY = 8


class RadiusError(Exception):
    pass


@dataclass(frozen=True)
class RadiusResponse:
    code: int
    identifier: int
    authenticator: bytes
    attributes: list[tuple[int, bytes]]
    source: tuple[str, int]
    message_authenticator_valid: bool | None


def encode_attr(attr_type: int, value: bytes) -> bytes:
    length = 2 + len(value)
    if length > 255:
        raise RadiusError(f"RADIUS attribute {attr_type} is too long")
    return struct.pack("!BB", attr_type, length) + value


def parse_attrs(data: bytes) -> list[tuple[int, bytes]]:
    attrs: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(data):
        if pos + 2 > len(data):
            raise RadiusError("truncated RADIUS attribute header")
        attr_type = data[pos]
        attr_len = data[pos + 1]
        if attr_len < 2:
            raise RadiusError(f"invalid RADIUS attribute length: {attr_len}")
        if pos + attr_len > len(data):
            raise RadiusError("truncated RADIUS attribute value")
        attrs.append((attr_type, data[pos + 2 : pos + attr_len]))
        pos += attr_len
    return attrs


def hide_user_password(password: bytes, secret: bytes, request_authenticator: bytes) -> bytes:
    if len(password) > 128:
        raise RadiusError("RADIUS PAP password must be 128 bytes or less")

    padded_len = max(16, ((len(password) + 15) // 16) * 16)
    padded = password + (b"\x00" * (padded_len - len(password)))

    encrypted = bytearray()
    previous = request_authenticator
    for offset in range(0, len(padded), 16):
        block = padded[offset : offset + 16]
        digest = hashlib.md5(secret + previous).digest()
        cipher_block = bytes(a ^ b for a, b in zip(block, digest))
        encrypted.extend(cipher_block)
        previous = cipher_block

    return bytes(encrypted)


def response_authenticator_is_valid(
    packet: bytes,
    request_authenticator: bytes,
    secret: bytes,
) -> bool:
    if len(packet) < 20:
        return False

    code, identifier, length = struct.unpack("!BBH", packet[:4])
    if length > len(packet) or length < 20:
        return False

    response_authenticator = packet[4:20]
    attrs = packet[20:length]
    signed = struct.pack("!BBH", code, identifier, length)
    expected = hashlib.md5(signed + request_authenticator + attrs + secret).digest()
    return hmac.compare_digest(response_authenticator, expected)


def verify_message_authenticator(
    packet: bytes,
    request_authenticator: bytes,
    secret: bytes,
) -> bool | None:
    if len(packet) < 20:
        return None

    code, identifier, length = struct.unpack("!BBH", packet[:4])
    if length > len(packet) or length < 20:
        return None

    attrs = bytearray(packet[20:length])
    pos = 0
    found_value: bytes | None = None
    while pos < len(attrs):
        if pos + 2 > len(attrs):
            return None
        attr_type = attrs[pos]
        attr_len = attrs[pos + 1]
        if attr_len < 2 or pos + attr_len > len(attrs):
            return None
        if attr_type == ATTR_MESSAGE_AUTHENTICATOR:
            if attr_len != 18:
                return False
            found_value = bytes(attrs[pos + 2 : pos + 18])
            attrs[pos + 2 : pos + 18] = b"\x00" * 16
            break
        pos += attr_len

    if found_value is None:
        return None

    header = struct.pack("!BBH16s", code, identifier, length, request_authenticator)
    expected = hmac.new(secret, header + bytes(attrs), hashlib.md5).digest()
    return hmac.compare_digest(found_value, expected)


def build_access_request(args: argparse.Namespace, identifier: int, request_authenticator: bytes) -> bytes:
    secret = args.secret.encode("utf-8")
    password = args.password.encode("utf-8")

    attrs: list[tuple[int, bytes]] = [
        (ATTR_USER_NAME, args.username.encode("utf-8")),
        (
            ATTR_USER_PASSWORD,
            hide_user_password(password, secret, request_authenticator),
        ),
    ]

    if args.service_type is not None:
        attrs.append((ATTR_SERVICE_TYPE, struct.pack("!I", args.service_type)))

    if args.nas_ip:
        attrs.append((ATTR_NAS_IP_ADDRESS, ipaddress.IPv4Address(args.nas_ip).packed))

    if args.nas_id:
        attrs.append((ATTR_NAS_IDENTIFIER, args.nas_id.encode("utf-8")))

    if args.message_authenticator:
        attrs.append((ATTR_MESSAGE_AUTHENTICATOR, b"\x00" * 16))

    attr_bytes = b"".join(encode_attr(attr_type, value) for attr_type, value in attrs)
    length = 20 + len(attr_bytes)
    header = struct.pack("!BBH16s", ACCESS_REQUEST, identifier, length, request_authenticator)
    packet = header + attr_bytes

    if not args.message_authenticator:
        return packet

    digest = hmac.new(secret, packet, hashlib.md5).digest()
    attrs[-1] = (ATTR_MESSAGE_AUTHENTICATOR, digest)
    attr_bytes = b"".join(encode_attr(attr_type, value) for attr_type, value in attrs)
    header = struct.pack("!BBH16s", ACCESS_REQUEST, identifier, 20 + len(attr_bytes), request_authenticator)
    return header + attr_bytes


def receive_response(
    sock: socket.socket,
    identifier: int,
    request_authenticator: bytes,
    secret: bytes,
    timeout: float,
) -> RadiusResponse | None:
    deadline = time.monotonic() + timeout

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None

        sock.settimeout(remaining)
        try:
            packet, source = sock.recvfrom(4096)
        except socket.timeout:
            return None

        if len(packet) < 20:
            print(f"Ignoring short RADIUS packet from {source[0]}:{source[1]}", file=sys.stderr)
            continue

        code, response_id, length = struct.unpack("!BBH", packet[:4])
        if response_id != identifier:
            print(f"Ignoring packet with unexpected identifier {response_id}", file=sys.stderr)
            continue

        if length > len(packet) or length < 20:
            raise RadiusError("received RADIUS packet with invalid length")

        packet = packet[:length]
        if not response_authenticator_is_valid(packet, request_authenticator, secret):
            raise RadiusError("received response with invalid authenticator")

        attrs = parse_attrs(packet[20:length])
        message_auth_valid = verify_message_authenticator(packet, request_authenticator, secret)
        if message_auth_valid is False:
            raise RadiusError("received response with invalid Message-Authenticator")

        return RadiusResponse(
            code=code,
            identifier=response_id,
            authenticator=packet[4:20],
            attributes=attrs,
            source=source,
            message_authenticator_valid=message_auth_valid,
        )


def attr_text(attr_type: int, value: bytes) -> str:
    if attr_type == ATTR_REPLY_MESSAGE:
        return f"Reply-Message: {value.decode('utf-8', errors='replace')}"
    if attr_type == ATTR_STATE:
        return f"State: {value.hex()}"
    if attr_type == ATTR_MESSAGE_AUTHENTICATOR:
        return "Message-Authenticator: present"
    return f"Attribute-{attr_type}: {value.hex()}"


def print_response(response: RadiusResponse) -> None:
    source = f"{response.source[0]}:{response.source[1]}"
    print(f"Received response from {source}")

    if response.code == ACCESS_ACCEPT:
        print("Result: Access-Accept (login succeeded)")
    elif response.code == ACCESS_REJECT:
        print("Result: Access-Reject (login failed)")
    elif response.code == ACCESS_CHALLENGE:
        print("Result: Access-Challenge (additional challenge required)")
    else:
        print(f"Result: RADIUS code {response.code}")

    if response.message_authenticator_valid is True:
        print("Message-Authenticator: valid")
    elif response.message_authenticator_valid is None:
        print("Message-Authenticator: not present")

    for attr_type, value in response.attributes:
        if attr_type in (ATTR_REPLY_MESSAGE, ATTR_STATE, ATTR_MESSAGE_AUTHENTICATOR):
            print(attr_text(attr_type, value))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Test RADIUS login success by sending an Access-Request with PAP credentials.",
    )
    parser.add_argument("--host", required=True, help="RADIUS server hostname or IP address")
    parser.add_argument("--port", type=int, default=1812, help="RADIUS authentication port")
    parser.add_argument("--secret", required=True, help="RADIUS shared secret")
    parser.add_argument("--username", required=True, help="Username to authenticate")
    parser.add_argument("--password", help="Password to authenticate. If omitted, prompt securely.")
    parser.add_argument("--timeout", type=float, default=3.0, help="Seconds to wait for each response")
    parser.add_argument("--retries", type=int, default=3, help="Number of request attempts")
    parser.add_argument("--nas-ip", help="Optional NAS-IP-Address attribute, IPv4 only")
    parser.add_argument("--nas-id", default="radius-login-test", help="NAS-Identifier attribute")
    parser.add_argument(
        "--service-type",
        type=int,
        default=SERVICE_TYPE_AUTHENTICATE_ONLY,
        help="Service-Type attribute value. Use --no-service-type to omit.",
    )
    parser.add_argument(
        "--no-service-type",
        action="store_true",
        help="Do not send a Service-Type attribute",
    )
    parser.add_argument(
        "--no-message-authenticator",
        action="store_true",
        help="Do not send a Message-Authenticator attribute",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.password is None:
        args.password = getpass.getpass("RADIUS password: ")

    if args.no_service_type:
        args.service_type = None
    args.message_authenticator = not args.no_message_authenticator

    secret = args.secret.encode("utf-8")

    print(f"Testing RADIUS login against {args.host}:{args.port} as {args.username!r}")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for attempt in range(1, args.retries + 1):
            identifier = os.urandom(1)[0]
            request_authenticator = os.urandom(16)
            packet = build_access_request(args, identifier, request_authenticator)

            print(f"Attempt {attempt}/{args.retries}: sending Access-Request")
            sock.sendto(packet, (args.host, args.port))
            response = receive_response(
                sock=sock,
                identifier=identifier,
                request_authenticator=request_authenticator,
                secret=secret,
                timeout=args.timeout,
            )

            if response is None:
                print("No response before timeout")
                continue

            print_response(response)

            if response.code == ACCESS_ACCEPT:
                return 0
            if response.code in (ACCESS_REJECT, ACCESS_CHALLENGE):
                return 1
            return 2

    print("Result: no valid response received")
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RadiusError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(2)
