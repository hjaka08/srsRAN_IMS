#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import base64
import hashlib
import os
import re
import socket
import sys

PCSCF_FQDN = "volte.imskt.com"
PCSCF_PORT = 5080

IMS_DOMAIN = "ims.mnc008.mcc450.3gppnetwork.org"
IMPI = "45080590088889@" + IMS_DOMAIN
IMPU = "sip:01051374599@" + IMS_DOMAIN

AKA_SOCK = "/tmp/srsue_aka.sock"

LOCAL_IP = "0.0.0.0"
LOCAL_PORT = 5062


def md5_hex(b: bytes) -> str:
    return hashlib.md5(b).hexdigest()


def rand_hex(n: int = 8) -> str:
    return os.urandom(n).hex()


def parse_www_auth(msg: str) -> dict:
    m = re.search(r"^WWW-Authenticate:\s*Digest\s+(.*)$", msg, re.IGNORECASE | re.MULTILINE)
    if not m:
        raise RuntimeError("no WWW-Authenticate Digest header")
    blob = m.group(1)
    params = {}
    for k, v in re.findall(r'(\w+)=(".*?"|[^,\r\n]+)', blob):
        params[k.lower()] = v.strip().strip('"')
    return params


def decode_nonce(nonce: str) -> bytes:
    try:
        return bytes.fromhex(nonce)
    except ValueError:
        pad = "=" * ((4 - len(nonce) % 4) % 4)
        return base64.b64decode(nonce + pad)


def nonce_to_rand_autn(nonce: str):
    b = decode_nonce(nonce)
    if len(b) < 32:
        raise RuntimeError(f"nonce too short: {len(b)} bytes")
    return b[:16].hex(), b[16:32].hex()


def aka_query(rand_hex_str: str, autn_hex_str: str) -> dict:
    req = bytes.fromhex(rand_hex_str) + bytes.fromhex(autn_hex_str)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(AKA_SOCK)
    s.sendall(req)

    hdr = s.recv(2)
    if len(hdr) != 2:
        raise RuntimeError("aka reply too short")
    status, res_len = hdr[0], hdr[1]

    if status == 0:
        need = 48
        data = b""
        while len(data) < need:
            chunk = s.recv(need - len(data))
            if not chunk:
                break
            data += chunk
        if len(data) != need:
            raise RuntimeError("aka payload short (ok)")
        return {"res": data[0:16].hex(), "ik": data[16:32].hex(), "ck": data[32:48].hex()}

    if status == 1:
        need = 14
        data = b""
        while len(data) < need:
            chunk = s.recv(need - len(data))
            if not chunk:
                break
            data += chunk
        if len(data) != need:
            raise RuntimeError("aka payload short (auts)")
        return {"auts": data.hex()}

    return {"fail": "auth_failed"}


def build_auth(method: str, uri: str, www: dict, username: str, realm: str, pw_bytes: bytes) -> str:
    nonce = www["nonce"]
    alg = www.get("algorithm", "AKAv1-MD5")
    qop = www.get("qop")
    opaque = www.get("opaque")

    if qop:
        qop_sel = "auth" if "auth" in qop else qop.split(",")[0].strip()
        nc = "00000001"
        cnonce = rand_hex(8)

        ha1 = md5_hex(username.encode() + b":" + realm.encode() + b":" + pw_bytes)
        ha2 = md5_hex(method.encode() + b":" + uri.encode())
        resp = md5_hex(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop_sel}:{ha2}".encode())

        parts = [
            f'username="{username}"',
            f'realm="{realm}"',
            f'nonce="{nonce}"',
            f'uri="{uri}"',
            f'response="{resp}"',
            f"algorithm={alg}",
            f"qop={qop_sel}",
            f"nc={nc}",
            f'cnonce="{cnonce}"',
        ]
    else:
        ha1 = md5_hex(username.encode() + b":" + realm.encode() + b":" + pw_bytes)
        ha2 = md5_hex(method.encode() + b":" + uri.encode())
        resp = md5_hex(f"{ha1}:{nonce}:{ha2}".encode())

        parts = [
            f'username="{username}"',
            f'realm="{realm}"',
            f'nonce="{nonce}"',
            f'uri="{uri}"',
            f'response="{resp}"',
            f"algorithm={alg}",
        ]

    if opaque:
        parts.append(f'opaque="{opaque}"')

    return "Digest " + ", ".join(parts)


def make_register(call_id: str, cseq: int, extra_auth: str | None = None) -> str:
    branch = "z9hG4bK" + rand_hex(6)
    tag = rand_hex(4)
    contact = f"sip:{IMPI}@{LOCAL_IP}:{LOCAL_PORT};transport=udp"

    lines = [
        f"REGISTER sip:{IMS_DOMAIN} SIP/2.0",
        f"Via: SIP/2.0/UDP {LOCAL_IP}:{LOCAL_PORT};branch={branch}",
        "Max-Forwards: 70",
        f"From: <{IMPU}>;tag={tag}",
        f"To: <{IMPU}>",
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} REGISTER",
        f"Contact: <{contact}>",
        "Expires: 600",
        "Content-Length: 0",
    ]

    if extra_auth:
        idx = next(i for i, l in enumerate(lines) if l.lower().startswith("content-length"))
        lines.insert(idx, f"Authorization: {extra_auth}")

    return "\r\n".join(lines) + "\r\n\r\n"


def recv_msg(sock: socket.socket, timeout=6.0) -> str:
    sock.settimeout(timeout)
    data, _ = sock.recvfrom(65535)
    return data.decode(errors="ignore")


def status_code(msg: str) -> int:
    m = re.match(r"^SIP/2\.0\s+(\d+)", msg)
    return int(m.group(1)) if m else 0


def head(msg: str) -> str:
    return msg.split("\r\n\r\n", 1)[0]


def main() -> int:
    if not os.path.exists(AKA_SOCK):
        print("aka socket not found:", AKA_SOCK)
        return 2

    server = (PCSCF_FQDN, PCSCF_PORT)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((LOCAL_IP, LOCAL_PORT))

    call_id = f"{rand_hex(8)}@ue1"
    cseq = 1

    sock.sendto(make_register(call_id, cseq).encode(), server)
    print("register -> sent")

    r1 = recv_msg(sock)
    print("register <-")
    print(head(r1), "\n")

    if status_code(r1) != 401:
        print("want 401, got", status_code(r1))
        return 3

    www = parse_www_auth(r1)
    realm = www.get("realm", IMS_DOMAIN)
    alg = www.get("algorithm", "")
    print("401 ok:", realm, alg)

    rand_h, autn_h = nonce_to_rand_autn(www["nonce"])
    a = aka_query(rand_h, autn_h)

    if "auts" in a:
        print("aka sync fail (AUTS):", a["auts"])
        return 4
    if "res" not in a:
        print("aka failed:", a)
        return 5

    res_bytes = bytes.fromhex(a["res"])
    uri = f"sip:{IMS_DOMAIN}"
    auth = build_auth("REGISTER", uri, www, IMPI, realm, res_bytes)

    cseq += 1
    sock.sendto(make_register(call_id, cseq, auth).encode(), server)
    print("register(auth) -> sent")

    r2 = recv_msg(sock)
    print("register(auth) <-")
    print(head(r2), "\n")

    sc = status_code(r2)
    if sc == 200:
        print("done")
        return 0

    print("failed:", sc)
    return 6


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as e:
        print("error:", e)
        raise SystemExit(1)
