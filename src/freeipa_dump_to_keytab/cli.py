#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import ctypes
import os
import re
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


class ExtractorError(RuntimeError):
    pass


@dataclass(frozen=True)
class DumpEntry:
    entry_id: str
    attrs: dict[str, list[str]]


@dataclass(frozen=True)
class MasterKey:
    kvno: int
    enctype: int
    key: bytes


@dataclass(frozen=True)
class EncryptedKey:
    enctype: int
    ciphertext: bytes
    salt_type: int | None
    salt: bytes | None


@dataclass(frozen=True)
class PrincipalKeySet:
    major: int
    minor: int
    kvno: int
    mkvno: int | None
    keys: list[EncryptedKey]


@dataclass(frozen=True)
class PlainKey:
    enctype: int
    key: bytes
    kvno: int


@dataclass(frozen=True)
class ExtractionMaterial:
    principal: str
    target_dn: str
    principal_blob: bytes
    mkey_blob: bytes


@dataclass(frozen=True)
class ExtractionOutcome:
    principal: str
    keytab_path: Path | None
    metadata_path: Path | None


@dataclass(frozen=True)
class PrincipalSummary:
    principal: str
    entry_id: str
    target_dn: str
    kvno: int | None
    mkvno: int | None
    encrypted_enctypes: list[int]
    salt_types: list[int | None]
    parse_error: str | None = None


KEY_MATERIAL_ATTRS = {"krbmkey", "krbprincipalkey"}
DUMP_FORMATS = {"ipasync", "ldif"}


class DerReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def eof(self) -> bool:
        return self.offset == len(self.data)

    def read(self) -> tuple[int, bytes]:
        if self.offset >= len(self.data):
            raise ExtractorError("unexpected end of DER data")

        tag = self.data[self.offset]
        self.offset += 1
        if tag & 0x1F == 0x1F:
            raise ExtractorError("high-tag-number DER values are not supported by this parser")

        if self.offset >= len(self.data):
            raise ExtractorError("missing DER length")
        first_len = self.data[self.offset]
        self.offset += 1
        if first_len & 0x80:
            length_len = first_len & 0x7F
            if length_len == 0:
                raise ExtractorError("indefinite DER lengths are not valid here")
            if self.offset + length_len > len(self.data):
                raise ExtractorError("truncated DER length")
            length = int.from_bytes(self.data[self.offset : self.offset + length_len], "big")
            self.offset += length_len
        else:
            length = first_len

        end = self.offset + length
        if end > len(self.data):
            raise ExtractorError("DER value length extends beyond input")
        value = self.data[self.offset : end]
        self.offset = end
        return tag, value


def parse_ipasync_dump(path: Path) -> list[DumpEntry]:
    entries: list[DumpEntry] = []
    current_id: str | None = None
    current_attrs: dict[str, list[str]] = {}

    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if raw_line.startswith("id "):
            if current_id is not None:
                entries.append(DumpEntry(current_id, current_attrs))
            current_id = raw_line.split(maxsplit=1)[1]
            current_attrs = {}
            continue

        if current_id is None or not raw_line.strip():
            continue

        line = raw_line.lstrip(" \t")
        if ":" not in line:
            continue
        attr, value = line.split(":", 1)
        current_attrs.setdefault(attr.lower(), []).append(value.lstrip(" "))

    if current_id is not None:
        entries.append(DumpEntry(current_id, current_attrs))
    return entries


def unfold_ldif_lines(text: str) -> list[str]:
    lines: list[str] = []
    current: str | None = None

    for raw_line in text.splitlines():
        if raw_line.startswith((" ", "\t")) and current is not None:
            current += raw_line[1:]
            continue
        if current is not None:
            lines.append(current)
        current = raw_line

    if current is not None:
        lines.append(current)
    return lines


def parse_ldif_value(attr: str, raw_value: str, *, is_base64: bool) -> str:
    value = raw_value.lstrip(" ")
    normalized_attr = attr.split(";", 1)[0].lower()
    if not is_base64 or normalized_attr in KEY_MATERIAL_ATTRS:
        return value

    try:
        decoded = base64.b64decode(value, validate=True)
    except Exception:
        return value
    try:
        return decoded.decode("utf-8")
    except UnicodeDecodeError:
        return value


def parse_ldif_attr(line: str) -> tuple[str, str] | None:
    separator = line.find(":")
    if separator < 0:
        return None

    attr = line[:separator].strip()
    marker = line[separator : separator + 2]
    if marker == "::":
        value = line[separator + 2 :]
        is_base64 = True
    elif marker == ":<":
        value = line[separator + 2 :]
        is_base64 = False
    else:
        value = line[separator + 1 :]
        is_base64 = False

    if not attr:
        return None
    normalized_attr = attr.split(";", 1)[0].lower()
    return normalized_attr, parse_ldif_value(attr, value, is_base64=is_base64)


def parse_ldif_dump(path: Path) -> list[DumpEntry]:
    entries: list[DumpEntry] = []
    current_attrs: dict[str, list[str]] = {}

    def flush_current() -> None:
        nonlocal current_attrs
        if not current_attrs:
            return
        entries.append(DumpEntry(f"ldif:{len(entries) + 1}", current_attrs))
        current_attrs = {}

    for line in unfold_ldif_lines(path.read_text(encoding="utf-8", errors="replace")):
        if not line.strip():
            flush_current()
            continue
        if line.startswith("#"):
            continue
        if not current_attrs and line.lower().startswith("version:"):
            continue

        parsed = parse_ldif_attr(line)
        if parsed is None:
            continue
        attr, value = parsed
        current_attrs.setdefault(attr, []).append(value)

    flush_current()
    return entries


def detect_dump_format(path: Path) -> str:
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lowered = stripped.lower()
        if raw_line.startswith("id "):
            return "ipasync"
        if lowered.startswith("dn:") or lowered.startswith("version:"):
            return "ldif"

    raise ExtractorError("could not detect dump format; use --format ipasync or --format ldif")


def resolve_dump_format(path: Path, dump_format: str) -> str:
    if dump_format == "auto":
        return detect_dump_format(path)
    if dump_format not in DUMP_FORMATS:
        raise ExtractorError(f"unsupported dump format: {dump_format}")
    return dump_format


def parse_dump(path: Path, dump_format: str = "auto") -> list[DumpEntry]:
    resolved_format = resolve_dump_format(path, dump_format)
    if resolved_format == "ipasync":
        return parse_ipasync_dump(path)
    if resolved_format == "ldif":
        return parse_ldif_dump(path)
    raise ExtractorError(f"unsupported dump format: {resolved_format}")


def first_value(entry: DumpEntry, attr: str) -> str:
    for value in entry.attrs.get(attr.lower(), []):
        if value:
            return value
    return ""


def select_material(entries: Iterable[DumpEntry], principal: str) -> ExtractionMaterial:
    target: DumpEntry | None = None
    mkey_value = ""

    for entry in entries:
        if not mkey_value:
            mkey_value = first_value(entry, "krbMKey")

        principal_names = entry.attrs.get("krbprincipalname", [])
        if any(value.lower() == principal.lower() for value in principal_names):
            target = entry

    if target is None:
        raise ExtractorError(f"principal not found in dump: {principal}")
    if not mkey_value:
        raise ExtractorError("dump does not contain a non-empty krbMKey value")

    principal_key = first_value(target, "krbPrincipalKey")
    if not principal_key:
        raise ExtractorError(f"target principal has no non-empty krbPrincipalKey: {principal}")

    canonical = next(
        (value for value in target.attrs.get("krbprincipalname", []) if value.lower() == principal.lower()),
        principal,
    )
    return ExtractionMaterial(
        principal=canonical,
        target_dn=first_value(target, "dn"),
        principal_blob=decode_b64("krbPrincipalKey", principal_key),
        mkey_blob=decode_b64("krbMKey", mkey_value),
    )


def select_all_material(entries: Iterable[DumpEntry]) -> list[ExtractionMaterial]:
    entry_list = list(entries)
    mkey_value = ""
    for entry in entry_list:
        if not mkey_value:
            mkey_value = first_value(entry, "krbMKey")

    if not mkey_value:
        raise ExtractorError("dump does not contain a non-empty krbMKey value")

    materials: list[ExtractionMaterial] = []
    seen_principals: set[str] = set()
    for entry in entry_list:
        principal_key = first_value(entry, "krbPrincipalKey")
        if not principal_key:
            continue

        for principal in entry.attrs.get("krbprincipalname", []):
            if not principal:
                continue
            normalized = principal.lower()
            if normalized in seen_principals:
                continue
            seen_principals.add(normalized)
            materials.append(
                ExtractionMaterial(
                    principal=principal,
                    target_dn=first_value(entry, "dn"),
                    principal_blob=decode_b64("krbPrincipalKey", principal_key),
                    mkey_blob=decode_b64("krbMKey", mkey_value),
                )
            )

    if not materials:
        raise ExtractorError("dump does not contain any keyed principals")

    materials.sort(key=lambda item: item.principal.lower())
    return materials


def summarize_keyed_principals(entries: Iterable[DumpEntry]) -> tuple[int, int, list[PrincipalSummary]]:
    entry_count = 0
    mkey_entries = 0
    summaries: list[PrincipalSummary] = []

    for entry in entries:
        entry_count += 1
        if first_value(entry, "krbMKey"):
            mkey_entries += 1

        principal_key = first_value(entry, "krbPrincipalKey")
        if not principal_key:
            continue

        principals = [value for value in entry.attrs.get("krbprincipalname", []) if value]
        if not principals:
            principals = ["<missing>"]

        try:
            keyset = parse_principal_keyset(decode_b64("krbPrincipalKey", principal_key))
            kvno: int | None = keyset.kvno
            mkvno: int | None = keyset.mkvno
            enctypes = [key.enctype for key in keyset.keys]
            salt_types = [key.salt_type for key in keyset.keys]
            parse_error = None
        except ExtractorError as exc:
            kvno = None
            mkvno = None
            enctypes = []
            salt_types = []
            parse_error = str(exc)

        for principal in principals:
            summaries.append(
                PrincipalSummary(
                    principal=principal,
                    entry_id=entry.entry_id,
                    target_dn=first_value(entry, "dn"),
                    kvno=kvno,
                    mkvno=mkvno,
                    encrypted_enctypes=enctypes,
                    salt_types=salt_types,
                    parse_error=parse_error,
                )
            )

    summaries.sort(key=lambda item: (item.principal.lower(), item.entry_id))
    return entry_count, mkey_entries, summaries


def decode_b64(attr: str, value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except Exception as exc:  # noqa: BLE001 - keep CLI error compact.
        raise ExtractorError(f"{attr} is not valid base64") from exc


def read_single(data: bytes, expected_tag: int, label: str) -> bytes:
    reader = DerReader(data)
    tag, value = reader.read()
    if tag != expected_tag:
        raise ExtractorError(f"{label}: expected DER tag 0x{expected_tag:02x}, got 0x{tag:02x}")
    if not reader.eof():
        raise ExtractorError(f"{label}: trailing DER bytes")
    return value


def parse_integer(data: bytes, label: str = "integer") -> int:
    value = read_single(data, 0x02, label)
    if not value:
        raise ExtractorError(f"{label}: empty integer")
    result = int.from_bytes(value, "big", signed=value[0] >= 0x80)
    if result < 0:
        raise ExtractorError(f"{label}: negative values are not expected")
    return result


def parse_octet_string(data: bytes, label: str = "octet string") -> bytes:
    return read_single(data, 0x04, label)


def explicit_context_tag(index: int) -> int:
    if not 0 <= index <= 30:
        raise ValueError(index)
    return 0xA0 + index


def parse_context_fields(sequence_value: bytes, label: str) -> dict[int, bytes]:
    fields: dict[int, bytes] = {}
    reader = DerReader(sequence_value)
    while not reader.eof():
        tag, value = reader.read()
        if tag < 0xA0 or tag > 0xBE:
            raise ExtractorError(f"{label}: expected context tag, got 0x{tag:02x}")
        fields[tag - 0xA0] = value
    return fields


def parse_context_integer(fields: dict[int, bytes], index: int, label: str, required: bool = True) -> int | None:
    value = fields.get(index)
    if value is None:
        if required:
            raise ExtractorError(f"missing {label}")
        return None
    return parse_integer(value, label)


def parse_context_octets(fields: dict[int, bytes], index: int, label: str, required: bool = True) -> bytes | None:
    value = fields.get(index)
    if value is None:
        if required:
            raise ExtractorError(f"missing {label}")
        return None
    return parse_octet_string(value, label)


def parse_master_key(blob: bytes, enctype_override: int | None = None) -> MasterKey:
    seq = read_single(blob, 0x30, "krbMKey")
    reader = DerReader(seq)
    tag, raw_kvno = reader.read()
    if tag != 0x02:
        raise ExtractorError("krbMKey: first field is not INTEGER kvno")
    kvno = int.from_bytes(raw_kvno, "big", signed=raw_kvno[0] >= 0x80)

    tag, key_seq = reader.read()
    if tag != 0x30:
        raise ExtractorError("krbMKey: second field is not key SEQUENCE")
    if not reader.eof():
        raise ExtractorError("krbMKey: trailing fields")

    key_reader = DerReader(key_seq)
    tag, raw_enctype = key_reader.read()
    if tag != 0x02:
        raise ExtractorError("krbMKey: key enctype field is not INTEGER")
    parsed_enctype = int.from_bytes(raw_enctype, "big", signed=raw_enctype[0] >= 0x80)

    tag, key = key_reader.read()
    if tag != 0x04:
        raise ExtractorError("krbMKey: key material field is not OCTET STRING")
    if not key_reader.eof():
        raise ExtractorError("krbMKey: trailing key fields")

    return MasterKey(kvno=kvno, enctype=enctype_override or parsed_enctype, key=key)


def parse_principal_keyset(blob: bytes) -> PrincipalKeySet:
    seq = read_single(blob, 0x30, "krbPrincipalKey")
    fields = parse_context_fields(seq, "KrbKeySet")

    major = parse_context_integer(fields, 0, "KrbKeySet.major")
    minor = parse_context_integer(fields, 1, "KrbKeySet.minor")
    kvno = parse_context_integer(fields, 2, "KrbKeySet.kvno")
    mkvno = parse_context_integer(fields, 3, "KrbKeySet.mkvno", required=False)

    keys_value = fields.get(4)
    if keys_value is None:
        raise ExtractorError("KrbKeySet: missing key array")
    keys_seq = read_single(keys_value, 0x30, "KrbKeySet.keys")

    keys: list[EncryptedKey] = []
    reader = DerReader(keys_seq)
    while not reader.eof():
        tag, value = reader.read()
        if tag != 0x30:
            raise ExtractorError(f"KrbKeySet.keys: expected KrbKey sequence, got 0x{tag:02x}")
        keys.append(parse_krb_key(value))

    if not keys:
        raise ExtractorError("KrbKeySet: no keys found")

    assert isinstance(major, int)
    assert isinstance(minor, int)
    assert isinstance(kvno, int)
    return PrincipalKeySet(major=major, minor=minor, kvno=kvno, mkvno=mkvno, keys=keys)


def parse_krb_key(sequence_value: bytes) -> EncryptedKey:
    fields = parse_context_fields(sequence_value, "KrbKey")
    salt_type: int | None = None
    salt_value: bytes | None = None

    if 0 in fields:
        salt_seq = read_single(fields[0], 0x30, "KrbKey.salt")
        salt_fields = parse_context_fields(salt_seq, "KrbSalt")
        parsed_salt_type = parse_context_integer(salt_fields, 0, "KrbSalt.type")
        parsed_salt_value = parse_context_octets(salt_fields, 1, "KrbSalt.value")
        assert isinstance(parsed_salt_type, int)
        assert isinstance(parsed_salt_value, bytes)
        salt_type = parsed_salt_type
        salt_value = parsed_salt_value

    if 1 not in fields:
        raise ExtractorError("KrbKey: missing encrypted key")
    enc_seq = read_single(fields[1], 0x30, "KrbKey.key")
    enc_fields = parse_context_fields(enc_seq, "EncryptionKey")
    enctype = parse_context_integer(enc_fields, 0, "EncryptionKey.enctype")
    ciphertext = parse_context_octets(enc_fields, 1, "EncryptionKey.ciphertext")
    assert isinstance(enctype, int)
    assert isinstance(ciphertext, bytes)

    return EncryptedKey(enctype=enctype, ciphertext=ciphertext, salt_type=salt_type, salt=salt_value)


class Krb5Keyblock(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_int32),
        ("enctype", ctypes.c_int32),
        ("length", ctypes.c_uint),
        ("contents", ctypes.POINTER(ctypes.c_ubyte)),
    ]


class Krb5Data(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_int32),
        ("length", ctypes.c_uint),
        ("data", ctypes.c_void_p),
    ]


class Krb5Keysalt(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_int16),
        ("data", Krb5Data),
    ]


class Krb5KeyData(ctypes.Structure):
    _fields_ = [
        ("key_data_ver", ctypes.c_int16),
        ("key_data_kvno", ctypes.c_uint16),
        ("key_data_type", ctypes.c_int16 * 2),
        ("key_data_length", ctypes.c_uint16 * 2),
        ("key_data_contents", ctypes.POINTER(ctypes.c_ubyte) * 2),
    ]


class LibKdb5Decryptor:
    def __init__(self) -> None:
        try:
            self.libkrb5 = ctypes.CDLL("libkrb5.so.3")
            self.libkdb5 = ctypes.CDLL("libkdb5.so.10")
        except OSError as exc:
            raise ExtractorError(
                "MIT Kerberos KDB libraries libkrb5.so.3/libkdb5.so.10 are "
                "required for extraction; install the OS Kerberos runtime "
                "package, for example Debian/Ubuntu libkdb5-10 or "
                "libkdb5-10t64, or Fedora/RHEL krb5-libs"
            ) from exc

        self.context = ctypes.c_void_p()
        self.libkrb5.krb5_init_context.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        self.libkrb5.krb5_init_context.restype = ctypes.c_int32
        self.libkrb5.krb5_free_context.argtypes = [ctypes.c_void_p]
        self.libkrb5.krb5_free_context.restype = None
        self.libkrb5.krb5_free_keyblock_contents.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(Krb5Keyblock),
        ]
        self.libkrb5.krb5_free_keyblock_contents.restype = None

        self.libkdb5.krb5_dbe_def_decrypt_key_data.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(Krb5Keyblock),
            ctypes.POINTER(Krb5KeyData),
            ctypes.POINTER(Krb5Keyblock),
            ctypes.POINTER(Krb5Keysalt),
        ]
        self.libkdb5.krb5_dbe_def_decrypt_key_data.restype = ctypes.c_int32

        result = self.libkrb5.krb5_init_context(ctypes.byref(self.context))
        if result:
            raise ExtractorError(f"krb5_init_context failed: {result}")

    def close(self) -> None:
        if self.context:
            self.libkrb5.krb5_free_context(self.context)
            self.context = ctypes.c_void_p()

    def __enter__(self) -> "LibKdb5Decryptor":
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()

    def decrypt(self, mkey: MasterKey, keyset: PrincipalKeySet, encrypted: EncryptedKey) -> PlainKey:
        mkey_buffer = bytes_to_ubyte_buffer(mkey.key)
        encrypted_buffer = bytes_to_ubyte_buffer(encrypted.ciphertext)
        salt_buffer = bytes_to_ubyte_buffer(encrypted.salt or b"") if encrypted.salt else None

        mkey_block = Krb5Keyblock(
            magic=0,
            enctype=mkey.enctype,
            length=len(mkey.key),
            contents=ctypes.cast(mkey_buffer, ctypes.POINTER(ctypes.c_ubyte)),
        )
        key_data = Krb5KeyData()
        key_data.key_data_ver = 2 if encrypted.salt is not None else 1
        key_data.key_data_kvno = keyset.kvno
        key_data.key_data_type[0] = encrypted.enctype
        key_data.key_data_length[0] = len(encrypted.ciphertext)
        key_data.key_data_contents[0] = ctypes.cast(encrypted_buffer, ctypes.POINTER(ctypes.c_ubyte))

        if encrypted.salt is not None and salt_buffer is not None:
            key_data.key_data_type[1] = encrypted.salt_type or 0
            key_data.key_data_length[1] = len(encrypted.salt)
            key_data.key_data_contents[1] = ctypes.cast(salt_buffer, ctypes.POINTER(ctypes.c_ubyte))

        dbkey = Krb5Keyblock()
        keysalt = Krb5Keysalt()
        result = self.libkdb5.krb5_dbe_def_decrypt_key_data(
            self.context,
            ctypes.byref(mkey_block),
            ctypes.byref(key_data),
            ctypes.byref(dbkey),
            ctypes.byref(keysalt),
        )
        if result:
            raise ExtractorError(
                f"krb5_dbe_def_decrypt_key_data failed for enctype {encrypted.enctype}: {result}"
            )

        try:
            plaintext = ctypes.string_at(dbkey.contents, dbkey.length)
        finally:
            self.libkrb5.krb5_free_keyblock_contents(self.context, ctypes.byref(dbkey))

        return PlainKey(enctype=encrypted.enctype, key=plaintext, kvno=keyset.kvno)


def bytes_to_ubyte_buffer(value: bytes) -> ctypes.Array[ctypes.c_ubyte]:
    return (ctypes.c_ubyte * len(value)).from_buffer_copy(value)


def decrypt_keyset(
    mkey: MasterKey,
    keyset: PrincipalKeySet,
    only_enctypes: set[int] | None = None,
) -> list[PlainKey]:
    encrypted_keys = [
        key for key in keyset.keys if only_enctypes is None or key.enctype in only_enctypes
    ]
    if not encrypted_keys:
        wanted = ", ".join(str(enctype) for enctype in sorted(only_enctypes or []))
        raise ExtractorError(f"no encrypted key records matched requested enctypes: {wanted}")

    with LibKdb5Decryptor() as decryptor:
        return [decryptor.decrypt(mkey, keyset, key) for key in encrypted_keys]


def split_principal(principal: str) -> tuple[str, list[str]]:
    if "@" not in principal:
        raise ExtractorError("principal must include a realm, for example user@REALM")
    name, realm = principal.rsplit("@", 1)
    components = name.split("/")
    if not realm or not all(components):
        raise ExtractorError(f"unsupported principal form: {principal}")
    return realm, components


def counted_string(value: bytes) -> bytes:
    if len(value) > 0xFFFF:
        raise ExtractorError("keytab string component is too long")
    return struct.pack(">H", len(value)) + value


def build_keytab(
    principal: str,
    keys: list[PlainKey],
    *,
    name_type: int = 1,
    timestamp: int | None = None,
) -> bytes:
    realm, components = split_principal(principal)
    timestamp = int(time.time()) if timestamp is None else timestamp
    output = bytearray(b"\x05\x02")

    for key in keys:
        entry = bytearray()
        entry += struct.pack(">H", len(components))
        entry += counted_string(realm.encode("utf-8"))
        for component in components:
            entry += counted_string(component.encode("utf-8"))
        entry += struct.pack(">I", name_type)
        entry += struct.pack(">I", timestamp)
        entry += struct.pack(">B", key.kvno & 0xFF)
        entry += struct.pack(">H", key.enctype)
        entry += counted_string(key.key)
        entry += struct.pack(">I", key.kvno)
        output += struct.pack(">i", len(entry))
        output += entry

    return bytes(output)


def write_secret_file(path: Path, data: bytes, *, force: bool) -> None:
    parent_existed = path.parent.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    if not parent_existed:
        os.chmod(path.parent, 0o700)
    flags = os.O_WRONLY | os.O_CREAT
    flags |= os.O_TRUNC if force else os.O_EXCL
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError as exc:
        raise ExtractorError(f"output file exists, use --force to replace it: {path}") from exc

    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    os.chmod(path, 0o600)


SAFE_PRINCIPAL_FILENAME_RE = re.compile(r"[^A-Za-z0-9_.@-]+")


def principal_filename(principal: str, suffix: str) -> str:
    stem = SAFE_PRINCIPAL_FILENAME_RE.sub("_", principal).strip("._")
    return f"{stem or 'principal'}{suffix}"


def unique_principal_path(
    directory: Path,
    principal: str,
    suffix: str,
    used_names: set[str],
) -> Path:
    filename = principal_filename(principal, suffix)
    if filename not in used_names:
        used_names.add(filename)
        return directory / filename

    stem = filename[: -len(suffix)] if suffix else filename
    counter = 2
    while True:
        candidate = f"{stem}-{counter}{suffix}"
        if candidate not in used_names:
            used_names.add(candidate)
            return directory / candidate
        counter += 1


def ensure_output_dir(path: Path, label: str) -> None:
    if path.exists() and not path.is_dir():
        raise ExtractorError(f"{label} exists and is not a directory: {path}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)


def plan_batch_outputs(
    materials: list[ExtractionMaterial],
    output_dir: Path,
    metadata_dir: Path | None,
) -> list[ExtractionOutcome]:
    outcomes: list[ExtractionOutcome] = []
    used_keytab_names: set[str] = set()
    used_metadata_names: set[str] = set()

    for material in materials:
        keytab_path = unique_principal_path(
            output_dir,
            material.principal,
            ".keytab",
            used_keytab_names,
        )
        metadata_path = None
        if metadata_dir is not None:
            metadata_path = unique_principal_path(
                metadata_dir,
                material.principal,
                ".metadata",
                used_metadata_names,
            )
        outcomes.append(
            ExtractionOutcome(
                principal=material.principal,
                keytab_path=keytab_path,
                metadata_path=metadata_path,
            )
        )

    return outcomes


def preflight_output_paths(outcomes: list[ExtractionOutcome], *, force: bool) -> None:
    if force:
        return

    existing = [
        path
        for outcome in outcomes
        for path in (outcome.keytab_path, outcome.metadata_path)
        if path is not None and path.exists()
    ]
    if existing:
        joined = ", ".join(str(path) for path in existing[:5])
        suffix = "" if len(existing) <= 5 else f" and {len(existing) - 5} more"
        raise ExtractorError(f"planned output file exists, use --force to replace it: {joined}{suffix}")


def format_metadata(
    material: ExtractionMaterial,
    mkey: MasterKey,
    keyset: PrincipalKeySet,
    plaintext_keys: list[PlainKey] | None,
    output_keytab: Path | None,
) -> str:
    lines = [
        "source_material=krbPrincipalKey+krbMKey",
        "nthash_used=no",
        "cracking_used=no",
        f"principal={material.principal}",
        f"target_dn={material.target_dn or '<missing>'}",
        f"principal_kvno={keyset.kvno}",
        f"principal_mkvno={keyset.mkvno if keyset.mkvno is not None else '<missing>'}",
        f"mkey_kvno={mkey.kvno}",
        f"mkey_enctype={mkey.enctype}",
        "encrypted_enctypes=" + ",".join(str(key.enctype) for key in keyset.keys),
    ]
    if plaintext_keys is None:
        lines.append("decrypt=skipped")
    else:
        for key in plaintext_keys:
            lines.append(f"decrypt enctype={key.enctype} result=ok key_len={len(key.key)}")
        lines.append(f"keytab_created={output_keytab if output_keytab else '<not-written>'}")
    return "\n".join(lines) + "\n"


def format_principal_inventory(
    entry_count: int,
    mkey_entries: int,
    summaries: list[PrincipalSummary],
    *,
    source_format: str = "unknown",
) -> str:
    rows: list[list[str]] = []
    for summary in summaries:
        if summary.parse_error is None:
            kvno = str(summary.kvno)
            mkvno = str(summary.mkvno) if summary.mkvno is not None else "-"
            enctypes = ",".join(str(enctype) for enctype in summary.encrypted_enctypes) or "-"
            salt_types = ",".join(
                str(salt_type) if salt_type is not None else "-"
                for salt_type in summary.salt_types
            ) or "-"
            status = summary.target_dn or "-"
        else:
            kvno = "-"
            mkvno = "-"
            enctypes = "-"
            salt_types = "-"
            status = f"parse error: {summary.parse_error}"

        rows.append(
            [
                summary.principal,
                summary.entry_id,
                kvno,
                mkvno,
                enctypes,
                salt_types,
                status,
            ]
        )

    lines = [
        "FreeIPA key material inventory",
        f"Input format: {source_format}",
        f"Entries scanned: {entry_count}",
        f"Master key records: {mkey_entries}",
        f"Keyed principals: {len(summaries)}",
        "Keytabs written: 0 (inventory only; use -o DIR to write all, or -p PRINCIPAL -o FILE for one)",
        "",
    ]

    if not rows:
        lines.append("No principals with krbPrincipalKey were found.")
        return "\n".join(lines) + "\n"

    headers = ["Principal", "Entry", "KVNO", "MKVNO", "Enctypes", "Salts", "DN / status"]
    widths = [
        max(len(headers[index]), *(len(row[index]) for row in rows))
        for index in range(len(headers) - 1)
    ]
    header_line = "  ".join(
        headers[index].ljust(widths[index]) for index in range(len(widths))
    )
    header_line += "  " + headers[-1]
    lines.append(header_line)
    lines.append("  ".join("-" * width for width in widths) + "  " + "-" * len(headers[-1]))

    for row in rows:
        line = "  ".join(row[index].ljust(widths[index]) for index in range(len(widths)))
        line += "  " + row[-1]
        lines.append(line)

    return "\n".join(lines) + "\n"


def format_batch_report(
    outcomes: list[ExtractionOutcome],
    output_dir: Path,
    metadata_dir: Path | None,
) -> str:
    rows = [
        [
            outcome.principal,
            str(outcome.keytab_path) if outcome.keytab_path is not None else "-",
            str(outcome.metadata_path) if outcome.metadata_path is not None else "-",
        ]
        for outcome in outcomes
    ]

    lines = [
        "FreeIPA keytab batch extraction",
        f"Principals selected: {len(outcomes)}",
        f"Keytabs written: {sum(outcome.keytab_path is not None for outcome in outcomes)}",
        f"Output directory: {output_dir}",
    ]
    if metadata_dir is not None:
        lines.append(f"Metadata directory: {metadata_dir}")
    lines.append("")

    headers = ["Principal", "Keytab", "Metadata"]
    widths = [
        max(len(headers[index]), *(len(row[index]) for row in rows))
        for index in range(len(headers))
    ]
    lines.append("  ".join(headers[index].ljust(widths[index]) for index in range(len(headers))))
    lines.append("  ".join("-" * width for width in widths))
    for row in rows:
        lines.append("  ".join(row[index].ljust(widths[index]) for index in range(len(row))))

    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        usage="%(prog)s [options] dump",
        description=(
            "Convert FreeIPA krbPrincipalKey+krbMKey material from supported "
            "dump formats into a MIT keytab."
        )
    )
    parser.add_argument(
        "dump",
        nargs="?",
        type=Path,
        help="FreeIPA dump containing krbPrincipalKey and krbMKey material",
    )
    parser.add_argument(
        "--dump",
        "--input",
        dest="dump_option",
        type=Path,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--format",
        dest="dump_format",
        choices=["auto", "ipasync", "ldif"],
        default="auto",
        help="input format; default auto-detects IPASync id-block or LDIF records",
    )
    parser.add_argument("--dump-format", dest="dump_format", choices=["auto", "ipasync", "ldif"], help=argparse.SUPPRESS)
    parser.add_argument("-p", "--principal", help="target krbPrincipalName, including realm")
    parser.add_argument(
        "-o",
        "--out",
        dest="out_keytab",
        type=Path,
        metavar="OUT",
        help="output keytab file, or output directory when -p is omitted",
    )
    parser.add_argument("--out-keytab", dest="out_keytab", type=Path, help=argparse.SUPPRESS)
    parser.add_argument(
        "-m",
        "--metadata",
        dest="metadata_path",
        type=Path,
        help="optional redacted metadata file, or metadata directory when -p is omitted",
    )
    parser.add_argument("--manifest", dest="metadata_path", type=Path, help=argparse.SUPPRESS)
    parser.add_argument(
        "-e",
        "--enctype",
        type=int,
        action="append",
        dest="enctypes",
        metavar="ENCTYPE",
        help="only emit this enctype",
    )
    parser.add_argument("--mkey-enctype", type=int, help="override parsed krbMKey enctype for experiments")
    parser.add_argument("--name-type", type=int, default=1, help="keytab principal name type; default 1")
    parser.add_argument("--timestamp", type=int, help="keytab timestamp; default is current time")
    parser.add_argument("--list-principals", dest="list_principals", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--metadata-only", action="store_true", help="parse and summarize without decrypting")
    parser.add_argument("-f", "--force", action="store_true", help="replace existing output files")
    return parser


def resolve_dump_path(positional_dump: Path | None, option_dump: Path | None) -> Path:
    if positional_dump is not None and option_dump is not None:
        raise ExtractorError("provide the dump path only once")
    dump = positional_dump or option_dump
    if dump is None:
        raise ExtractorError("dump path is required")
    return dump


def main() -> int:
    args = build_parser().parse_args()
    try:
        dump_path = resolve_dump_path(args.dump, args.dump_option)
        dump_format = resolve_dump_format(dump_path, args.dump_format)
        entries = parse_dump(dump_path, dump_format)
        if args.list_principals:
            if args.principal or args.out_keytab or args.metadata_path:
                raise ExtractorError("--list-principals cannot be combined with --principal, --out, or --metadata")
            print(
                format_principal_inventory(
                    *summarize_keyed_principals(entries),
                    source_format=dump_format,
                ),
                end="",
            )
            return 0

        selected_enctypes = set(args.enctypes) if args.enctypes else None

        if args.principal is None:
            if args.out_keytab is None:
                if args.metadata_path:
                    raise ExtractorError("--out DIR is required when writing batch metadata")
                print(
                    format_principal_inventory(
                        *summarize_keyed_principals(entries),
                        source_format=dump_format,
                    ),
                    end="",
                )
                return 0
            if args.metadata_only:
                raise ExtractorError("--metadata-only does not write batch keytabs; omit --out for inventory")

            output_dir = args.out_keytab
            metadata_dir = args.metadata_path
            ensure_output_dir(output_dir, "output directory")
            if metadata_dir is not None:
                ensure_output_dir(metadata_dir, "metadata directory")

            materials = select_all_material(entries)
            outcomes = plan_batch_outputs(materials, output_dir, metadata_dir)
            preflight_output_paths(outcomes, force=args.force)

            for material, outcome in zip(materials, outcomes, strict=True):
                mkey = parse_master_key(material.mkey_blob, enctype_override=args.mkey_enctype)
                keyset = parse_principal_keyset(material.principal_blob)
                plaintext_keys = decrypt_keyset(mkey, keyset, selected_enctypes)
                assert outcome.keytab_path is not None
                keytab = build_keytab(
                    material.principal,
                    plaintext_keys,
                    name_type=args.name_type,
                    timestamp=args.timestamp,
                )
                write_secret_file(outcome.keytab_path, keytab, force=args.force)

                if outcome.metadata_path is not None:
                    metadata = format_metadata(material, mkey, keyset, plaintext_keys, outcome.keytab_path)
                    write_secret_file(outcome.metadata_path, metadata.encode("utf-8"), force=args.force)

            print(
                format_batch_report(outcomes, output_dir, metadata_dir),
                end="",
            )
            return 0
        if not args.metadata_only and args.out_keytab is None:
            raise ExtractorError("--out is required unless --metadata-only is set")

        material = select_material(entries, args.principal)
        mkey = parse_master_key(material.mkey_blob, enctype_override=args.mkey_enctype)
        keyset = parse_principal_keyset(material.principal_blob)

        plaintext_keys: list[PlainKey] | None = None
        if not args.metadata_only:
            plaintext_keys = decrypt_keyset(mkey, keyset, selected_enctypes)
            assert args.out_keytab is not None
            keytab = build_keytab(
                material.principal,
                plaintext_keys,
                name_type=args.name_type,
                timestamp=args.timestamp,
            )
            write_secret_file(args.out_keytab, keytab, force=args.force)

        metadata = format_metadata(material, mkey, keyset, plaintext_keys, args.out_keytab)
        if args.metadata_path is not None:
            write_secret_file(args.metadata_path, metadata.encode("utf-8"), force=args.force)
        print(metadata, end="")
        return 0
    except ExtractorError as exc:
        print(f"error: {exc}", file=os.sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
