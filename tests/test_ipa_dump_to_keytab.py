import base64
import io
import importlib.util
import os
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "src/freeipa_dump_to_keytab/cli.py"


def load_module():
    spec = importlib.util.spec_from_file_location("ipa_dump_to_keytab", SCRIPT_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)
    return module


def der_len(length):
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag, value):
    return bytes([tag]) + der_len(len(value)) + value


def der_int(value):
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return tlv(0x02, raw)


def der_octets(value):
    return tlv(0x04, value)


def der_seq(*values):
    return tlv(0x30, b"".join(values))


def der_ctx(index, value):
    return tlv(0xA0 + index, value)


def synthetic_mkey():
    return der_seq(der_int(1), der_seq(der_int(20), der_octets(b"M" * 32)))


def synthetic_principal_key():
    salt = der_seq(der_ctx(0, der_int(4)), der_ctx(1, der_octets(b"salt")))
    enc_18 = der_seq(
        der_ctx(0, salt),
        der_ctx(1, der_seq(der_ctx(0, der_int(18)), der_ctx(1, der_octets(b"E" * 48)))),
    )
    enc_17 = der_seq(
        der_ctx(1, der_seq(der_ctx(0, der_int(17)), der_ctx(1, der_octets(b"F" * 32)))),
    )
    return der_seq(
        der_ctx(0, der_int(1)),
        der_ctx(1, der_int(1)),
        der_ctx(2, der_int(8)),
        der_ctx(3, der_int(1)),
        der_ctx(4, der_seq(enc_18, enc_17)),
    )


def folded_base64(value):
    encoded = base64.b64encode(value).decode("ascii")
    midpoint = len(encoded) // 2
    return encoded[:midpoint] + "\n " + encoded[midpoint:]


class IpaDumpToKeytabTests(unittest.TestCase):
    def setUp(self):
        self.tool = load_module()

    def test_parses_ipasync_dump_and_selects_material(self):
        dump_text = "\n".join(
            [
                "id 1",
                "\tkrbMKey: " + base64.b64encode(synthetic_mkey()).decode("ascii"),
                "id 2",
                "\tdn: uid=severian,cn=users,dc=urth,dc=domain",
                "\tkrbPrincipalName: severian@URTH.DOMAIN",
                "\tkrbPrincipalKey: " + base64.b64encode(synthetic_principal_key()).decode("ascii"),
                "",
            ]
        )
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as handle:
            handle.write(dump_text)
            dump_path = Path(handle.name)

        entries = self.tool.parse_ipasync_dump(dump_path)
        material = self.tool.select_material(entries, "severian@URTH.DOMAIN")
        mkey = self.tool.parse_master_key(material.mkey_blob)
        keyset = self.tool.parse_principal_keyset(material.principal_blob)

        self.assertEqual(material.target_dn, "uid=severian,cn=users,dc=urth,dc=domain")
        self.assertEqual(mkey.kvno, 1)
        self.assertEqual(mkey.enctype, 20)
        self.assertEqual(mkey.key, b"M" * 32)
        self.assertEqual(keyset.kvno, 8)
        self.assertEqual(keyset.mkvno, 1)
        self.assertEqual([key.enctype for key in keyset.keys], [18, 17])
        self.assertEqual(keyset.keys[0].salt_type, 4)
        self.assertEqual(keyset.keys[0].salt, b"salt")
        self.assertIsNone(keyset.keys[1].salt)

    def test_auto_detects_ldif_dump_and_selects_material(self):
        dump_text = "\n".join(
            [
                "version: 1",
                "",
                "dn: cn=URTH.DOMAIN,cn=kerberos,dc=urth,dc=domain",
                "krbMKey:: " + base64.b64encode(synthetic_mkey()).decode("ascii"),
                "",
                "dn: uid=severian,cn=users,dc=urth,dc=domain",
                "krbPrincipalName: severian@URTH.DOMAIN",
                "krbPrincipalKey:: " + folded_base64(synthetic_principal_key()),
                "",
            ]
        )
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as handle:
            handle.write(dump_text)
            dump_path = Path(handle.name)

        entries = self.tool.parse_dump(dump_path)
        material = self.tool.select_material(entries, "severian@URTH.DOMAIN")
        mkey = self.tool.parse_master_key(material.mkey_blob)
        keyset = self.tool.parse_principal_keyset(material.principal_blob)

        self.assertEqual(self.tool.detect_dump_format(dump_path), "ldif")
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].entry_id, "ldif:1")
        self.assertEqual(material.target_dn, "uid=severian,cn=users,dc=urth,dc=domain")
        self.assertEqual(mkey.enctype, 20)
        self.assertEqual(keyset.kvno, 8)
        self.assertEqual([key.enctype for key in keyset.keys], [18, 17])

    def test_summarizes_keyed_principals_for_target_selection(self):
        dump_text = "\n".join(
            [
                "id 1",
                "\tkrbMKey: " + base64.b64encode(synthetic_mkey()).decode("ascii"),
                "id 2",
                "\tdn: uid=severian,cn=users,dc=urth,dc=domain",
                "\tkrbPrincipalName: severian@URTH.DOMAIN",
                "\tkrbPrincipalKey: " + base64.b64encode(synthetic_principal_key()).decode("ascii"),
                "id 3",
                "\tdn: cn=unkeyed,cn=services,dc=urth,dc=domain",
                "\tkrbPrincipalName: HTTP/unkeyed.urth.domain@URTH.DOMAIN",
                "",
            ]
        )
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as handle:
            handle.write(dump_text)
            dump_path = Path(handle.name)

        entry_count, mkey_entries, summaries = self.tool.summarize_keyed_principals(
            self.tool.parse_ipasync_dump(dump_path)
        )
        inventory = self.tool.format_principal_inventory(entry_count, mkey_entries, summaries)

        self.assertEqual(entry_count, 3)
        self.assertEqual(mkey_entries, 1)
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0].principal, "severian@URTH.DOMAIN")
        self.assertEqual(summaries[0].kvno, 8)
        self.assertEqual(summaries[0].mkvno, 1)
        self.assertEqual(summaries[0].encrypted_enctypes, [18, 17])
        self.assertEqual(summaries[0].salt_types, [4, None])
        self.assertIn("FreeIPA key material inventory", inventory)
        self.assertIn("Entries scanned: 3", inventory)
        self.assertIn("Keyed principals: 1", inventory)
        self.assertIn("Keytabs written: 0", inventory)
        self.assertIn("severian@URTH.DOMAIN", inventory)
        self.assertIn("18,17", inventory)
        self.assertNotIn("HTTP/unkeyed", inventory)

    def test_summarizes_ldif_principals_for_target_selection(self):
        dump_text = "\n".join(
            [
                "dn: cn=URTH.DOMAIN,cn=kerberos,dc=urth,dc=domain",
                "krbMKey:: " + base64.b64encode(synthetic_mkey()).decode("ascii"),
                "",
                "dn: uid=severian,cn=users,dc=urth,dc=domain",
                "krbPrincipalName: severian@URTH.DOMAIN",
                "krbPrincipalKey:: " + base64.b64encode(synthetic_principal_key()).decode("ascii"),
                "",
            ]
        )
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as handle:
            handle.write(dump_text)
            dump_path = Path(handle.name)

        entry_count, mkey_entries, summaries = self.tool.summarize_keyed_principals(
            self.tool.parse_dump(dump_path, "ldif")
        )
        inventory = self.tool.format_principal_inventory(
            entry_count,
            mkey_entries,
            summaries,
            source_format="ldif",
        )

        self.assertEqual(entry_count, 2)
        self.assertEqual(mkey_entries, 1)
        self.assertEqual(len(summaries), 1)
        self.assertIn("Input format: ldif", inventory)
        self.assertIn("ldif:2", inventory)
        self.assertIn("uid=severian,cn=users,dc=urth,dc=domain", inventory)

    def test_cli_defaults_to_principal_inventory_for_positional_dump(self):
        dump_text = "\n".join(
            [
                "id 1",
                "\tkrbMKey: " + base64.b64encode(synthetic_mkey()).decode("ascii"),
                "id 2",
                "\tkrbPrincipalName: severian@URTH.DOMAIN",
                "\tkrbPrincipalKey: " + base64.b64encode(synthetic_principal_key()).decode("ascii"),
                "",
            ]
        )
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as handle:
            handle.write(dump_text)
            dump_path = Path(handle.name)

        output = io.StringIO()
        with patch.object(sys, "argv", ["ipa-dump-to-keytab.py", str(dump_path)]), redirect_stdout(output):
            result = self.tool.main()

        self.assertEqual(result, 0)
        self.assertIn("Input format: ipasync", output.getvalue())
        self.assertIn("Keyed principals: 1", output.getvalue())
        self.assertIn("Keytabs written: 0", output.getvalue())
        self.assertIn("severian@URTH.DOMAIN", output.getvalue())

    def test_cli_writes_all_principals_to_directory_when_out_has_no_principal(self):
        dump_text = "\n".join(
            [
                "id 1",
                "\tkrbMKey: " + base64.b64encode(synthetic_mkey()).decode("ascii"),
                "id 2",
                "\tdn: uid=severian,cn=users,dc=urth,dc=domain",
                "\tkrbPrincipalName: severian@URTH.DOMAIN",
                "\tkrbPrincipalKey: " + base64.b64encode(synthetic_principal_key()).decode("ascii"),
                "id 3",
                "\tdn: krbprincipalname=HTTP/ipa-primary.urth.domain@URTH.DOMAIN,cn=services,dc=urth,dc=domain",
                "\tkrbPrincipalName: HTTP/ipa-primary.urth.domain@URTH.DOMAIN",
                "\tkrbPrincipalKey: " + base64.b64encode(synthetic_principal_key()).decode("ascii"),
                "",
            ]
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            dump_path = Path(tmpdir) / "dump.txt"
            output_dir = Path(tmpdir) / "keytabs"
            metadata_dir = Path(tmpdir) / "metadata"
            dump_path.write_text(dump_text, encoding="utf-8")

            output = io.StringIO()
            plaintext_keys = [self.tool.PlainKey(enctype=18, key=b"A" * 32, kvno=8)]
            with (
                patch.object(self.tool, "decrypt_keyset", return_value=plaintext_keys) as decrypt_keyset,
                patch.object(
                    sys,
                    "argv",
                    [
                        "ipa-dump-to-keytab.py",
                        str(dump_path),
                        "-o",
                        str(output_dir),
                        "-m",
                        str(metadata_dir),
                    ],
                ),
                redirect_stdout(output),
            ):
                result = self.tool.main()

            user_keytab = output_dir / "severian@URTH.DOMAIN.keytab"
            service_keytab = output_dir / "HTTP_ipa-primary.urth.domain@URTH.DOMAIN.keytab"
            user_metadata = metadata_dir / "severian@URTH.DOMAIN.metadata"
            service_metadata = metadata_dir / "HTTP_ipa-primary.urth.domain@URTH.DOMAIN.metadata"

            self.assertEqual(result, 0)
            self.assertEqual(decrypt_keyset.call_count, 2)
            self.assertTrue(user_keytab.exists())
            self.assertTrue(service_keytab.exists())
            self.assertEqual(user_keytab.read_bytes()[:2], b"\x05\x02")
            self.assertEqual(service_keytab.read_bytes()[:2], b"\x05\x02")
            self.assertIn("principal=severian@URTH.DOMAIN", user_metadata.read_text(encoding="utf-8"))
            self.assertIn(
                "principal=HTTP/ipa-primary.urth.domain@URTH.DOMAIN",
                service_metadata.read_text(encoding="utf-8"),
            )
            self.assertIn("FreeIPA keytab batch extraction", output.getvalue())
            self.assertIn("Keytabs written: 2", output.getvalue())
            self.assertIn(str(output_dir), output.getvalue())
            self.assertIn("Metadata directory", output.getvalue())

    def test_batch_output_dirs_are_private(self):
        dump_text = "\n".join(
            [
                "id 1",
                "\tkrbMKey: " + base64.b64encode(synthetic_mkey()).decode("ascii"),
                "id 2",
                "\tkrbPrincipalName: severian@URTH.DOMAIN",
                "\tkrbPrincipalKey: " + base64.b64encode(synthetic_principal_key()).decode("ascii"),
                "",
            ]
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            dump_path = Path(tmpdir) / "dump.txt"
            output_dir = Path(tmpdir) / "keytabs"
            metadata_dir = Path(tmpdir) / "metadata"
            dump_path.write_text(dump_text, encoding="utf-8")

            plaintext_keys = [self.tool.PlainKey(enctype=18, key=b"A" * 32, kvno=8)]
            with (
                patch.object(self.tool, "decrypt_keyset", return_value=plaintext_keys),
                patch.object(
                    sys,
                    "argv",
                    [
                        "ipa-dump-to-keytab.py",
                        str(dump_path),
                        "-o",
                        str(output_dir),
                        "-m",
                        str(metadata_dir),
                    ],
                ),
                redirect_stdout(io.StringIO()),
            ):
                result = self.tool.main()

            self.assertEqual(result, 0)
            self.assertEqual(os.stat(output_dir).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(metadata_dir).st_mode & 0o777, 0o700)

    def test_batch_preflight_stops_before_partial_write(self):
        dump_text = "\n".join(
            [
                "id 1",
                "\tkrbMKey: " + base64.b64encode(synthetic_mkey()).decode("ascii"),
                "id 2",
                "\tdn: krbprincipalname=HTTP/ipa-primary.urth.domain@URTH.DOMAIN,cn=services,dc=urth,dc=domain",
                "\tkrbPrincipalName: HTTP/ipa-primary.urth.domain@URTH.DOMAIN",
                "\tkrbPrincipalKey: " + base64.b64encode(synthetic_principal_key()).decode("ascii"),
                "id 3",
                "\tdn: uid=severian,cn=users,dc=urth,dc=domain",
                "\tkrbPrincipalName: severian@URTH.DOMAIN",
                "\tkrbPrincipalKey: " + base64.b64encode(synthetic_principal_key()).decode("ascii"),
                "",
            ]
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            dump_path = Path(tmpdir) / "dump.txt"
            output_dir = Path(tmpdir) / "keytabs"
            dump_path.write_text(dump_text, encoding="utf-8")
            output_dir.mkdir()
            existing = output_dir / "severian@URTH.DOMAIN.keytab"
            existing.write_bytes(b"already here")

            plaintext_keys = [self.tool.PlainKey(enctype=18, key=b"A" * 32, kvno=8)]
            with (
                patch.object(self.tool, "decrypt_keyset", return_value=plaintext_keys) as decrypt_keyset,
                patch.object(
                    sys,
                    "argv",
                    [
                        "ipa-dump-to-keytab.py",
                        str(dump_path),
                        "-o",
                        str(output_dir),
                    ],
                ),
            ):
                result = self.tool.main()

            self.assertEqual(result, 1)
            self.assertEqual(decrypt_keyset.call_count, 0)
            self.assertFalse((output_dir / "HTTP_ipa-primary.urth.domain@URTH.DOMAIN.keytab").exists())

    def test_parser_accepts_short_extraction_flags_and_hidden_dump_compat(self):
        parser = self.tool.build_parser()
        args = parser.parse_args(
            [
                "--dump",
                "/tmp/freeipa-dump.txt",
                "-p",
                "severian@URTH.DOMAIN",
                "-o",
                "/tmp/severian.keytab",
                "-m",
                "/tmp/severian.metadata",
                "-e",
                "18",
                "-f",
            ]
        )

        self.assertEqual(args.dump, None)
        self.assertEqual(args.dump_option, Path("/tmp/freeipa-dump.txt"))
        self.assertEqual(args.principal, "severian@URTH.DOMAIN")
        self.assertEqual(args.out_keytab, Path("/tmp/severian.keytab"))
        self.assertEqual(args.metadata_path, Path("/tmp/severian.metadata"))
        self.assertEqual(args.enctypes, [18])
        self.assertTrue(args.force)

    def test_parser_keeps_hidden_manifest_alias_for_compatibility(self):
        parser = self.tool.build_parser()
        args = parser.parse_args(
            [
                "freeipa-dump.txt",
                "-p",
                "severian@URTH.DOMAIN",
                "-o",
                "severian.keytab",
                "--manifest",
                "severian.metadata",
            ]
        )

        self.assertEqual(args.metadata_path, Path("severian.metadata"))

    def test_help_hides_redundant_inventory_and_output_guard_flags(self):
        help_text = self.tool.build_parser().format_help()

        self.assertIn("-p PRINCIPAL, --principal PRINCIPAL", help_text)
        self.assertIn("-o OUT, --out OUT", help_text)
        self.assertIn("-m METADATA_PATH, --metadata METADATA_PATH", help_text)
        self.assertNotIn("--principals", help_text)
        self.assertNotIn("-P", help_text)
        self.assertNotIn("--allow-any-output", help_text)
        self.assertNotIn("--manifest", help_text)

    def test_keytab_writer_emits_mit_file_v2_entries(self):
        data = self.tool.build_keytab(
            "HTTP/ipa-primary.urth.domain@URTH.DOMAIN",
            [
                self.tool.PlainKey(enctype=18, key=b"A" * 32, kvno=8),
                self.tool.PlainKey(enctype=17, key=b"B" * 16, kvno=8),
            ],
            name_type=2,
            timestamp=123456,
        )

        self.assertEqual(data[:2], b"\x05\x02")
        first_len = struct.unpack(">i", data[2:6])[0]
        first = data[6 : 6 + first_len]
        self.assertEqual(struct.unpack(">H", first[:2])[0], 2)
        offset = 2
        realm_len = struct.unpack(">H", first[offset : offset + 2])[0]
        offset += 2
        self.assertEqual(first[offset : offset + realm_len], b"URTH.DOMAIN")
        offset += realm_len
        comp_len = struct.unpack(">H", first[offset : offset + 2])[0]
        offset += 2
        self.assertEqual(first[offset : offset + comp_len], b"HTTP")
        offset += comp_len
        comp_len = struct.unpack(">H", first[offset : offset + 2])[0]
        offset += 2
        self.assertEqual(first[offset : offset + comp_len], b"ipa-primary.urth.domain")
        offset += comp_len
        self.assertEqual(struct.unpack(">I", first[offset : offset + 4])[0], 2)
        offset += 4
        self.assertEqual(struct.unpack(">I", first[offset : offset + 4])[0], 123456)
        offset += 4
        self.assertEqual(first[offset], 8)
        offset += 1
        self.assertEqual(struct.unpack(">H", first[offset : offset + 2])[0], 18)

    def test_secret_writer_allows_user_chosen_paths(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            output = Path(tmpdir) / "operator" / "severian.keytab"
            self.tool.write_secret_file(output, b"keytab", force=False)

            self.assertEqual(output.read_bytes(), b"keytab")

    def test_missing_mit_kdb_libraries_error_has_package_hint(self):
        with patch.object(self.tool.ctypes, "CDLL", side_effect=OSError("missing")):
            with self.assertRaises(self.tool.ExtractorError) as context:
                self.tool.LibKdb5Decryptor()

        message = str(context.exception)
        self.assertIn("libkdb5.so.10", message)
        self.assertIn("Debian/Ubuntu", message)
        self.assertIn("Fedora/RHEL", message)

    def test_metadata_is_redacted(self):
        material = self.tool.ExtractionMaterial(
            principal="severian@URTH.DOMAIN",
            target_dn="uid=severian,cn=users,dc=urth,dc=domain",
            principal_blob=b"secret-principal",
            mkey_blob=b"secret-master",
        )
        mkey = self.tool.MasterKey(kvno=1, enctype=20, key=b"M" * 32)
        keyset = self.tool.PrincipalKeySet(
            major=1,
            minor=1,
            kvno=8,
            mkvno=1,
            keys=[self.tool.EncryptedKey(enctype=18, ciphertext=b"E" * 48, salt_type=None, salt=None)],
        )
        metadata = self.tool.format_metadata(
            material,
            mkey,
            keyset,
            [self.tool.PlainKey(enctype=18, key=b"A" * 32, kvno=8)],
            Path(".codex/tmp/test.keytab"),
        )

        self.assertIn("decrypt enctype=18 result=ok key_len=32", metadata)
        self.assertNotIn("secret-principal", metadata)
        self.assertNotIn("secret-master", metadata)
        self.assertNotIn("AAAAAAAA", metadata)


if __name__ == "__main__":
    unittest.main()
