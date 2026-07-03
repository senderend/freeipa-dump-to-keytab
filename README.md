# FreeIPA Dump To Keytab

`freeipa-dump-to-keytab` converts replicated FreeIPA Kerberos database material
into normal MIT keytab files.

It understands IPASync-style `id N` object dumps and LDIF-style records that
include `krbPrincipalKey` records plus the realm `krbMKey`. It can list keyed
principals and rebuild keytabs that work with standard Kerberos tools such as
`kinit -kt`.

## What It Does

- Reads supported FreeIPA dump shapes:
  - IPASync-style `id N` blocks.
  - LDIF-style records with base64 `krbMKey::` and `krbPrincipalKey::` values.
- Inventories principals that have `krbPrincipalKey`.
- Decrypts `krbPrincipalKey` records with the realm `krbMKey` by using local
  MIT Kerberos KDB libraries.
- Writes MIT FILE keytabs for one principal or for every keyed principal.
- Writes optional redacted metadata sidecars that avoid raw key material.

## Requirements

- Python 3.10 or newer.
- A FreeIPA dump that contains the relevant `krbMKey` and
  `krbPrincipalKey` values.
- For extraction, MIT Kerberos KDB runtime libraries available to the dynamic
  linker:
  - `libkrb5.so.3`
  - `libkdb5.so.10`

Inventory mode and `--metadata-only` do not need those MIT libraries because
they do not decrypt key material.

The MIT Kerberos KDB runtime libraries are an OS dependency, not a Python
package dependency. The Python package will not install system packages for
you; install the Kerberos runtime packages yourself with your distro's package
manager.

Common package names:

```bash
# Debian 12 / Ubuntu 22.04-style names
sudo apt install libkdb5-10 krb5-user

# Newer Debian-family time64 package name, where present
sudo apt install libkdb5-10t64 krb5-user

# Fedora / RHEL-family
sudo dnf install krb5-libs krb5-workstation
```

`krb5-user` and `krb5-workstation` are not needed by the Python code itself,
but they provide normal operator validation tools such as `kinit` and `klist`.

## Install

From a local checkout:

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install .
```

For development:

```bash
python3 -m pip install -e .
python3 -m unittest discover -s tests
```

## Quick Start

Basic inventory:

```bash
ipa-dump-to-keytab freeipa-dump.txt
```

Dump all keyed principals [optional metadata to help keep track of keytabs]:

```bash
ipa-dump-to-keytab freeipa-dump.txt -o keytabs [-m metadata]
```

Dump one principal:

```bash
ipa-dump-to-keytab freeipa-dump.txt -p severian@URTH.DOMAIN -o severian.keytab [-m severian.metadata]
```

## Usage

### Inventory Mode

Run the command with only a dump path to list keyed principals. This parses
metadata but does not decrypt keys or write files.

The report includes the input format, entries scanned, master-key record count,
keyed principals, kvnos, encrypted enctypes, salt types, and target DNs when the
input includes them.

Use `--format ipasync` or `--format ldif` when auto-detection is not enough:

```bash
ipa-dump-to-keytab --format ldif replication.ldif
```

### Batch Extraction

Without `-p`, `-o` is a directory and the tool writes one keytab per keyed
principal. If `-m` is supplied in batch mode, it is also a directory.

Batch filenames are derived from principal names. Path-unsafe characters are
replaced with `_`, so a service principal such as
`HTTP/ipa-primary.example.test@EXAMPLE.TEST` becomes
`HTTP_ipa-primary.example.test@EXAMPLE.TEST.keytab`.

Before decrypting or writing, batch mode checks whether any planned output file
already exists. If so, the command stops before writing partial output. Pass
`-f` to force overwrite.

### Single Principal Extraction

Add `-p` to target one exact `krbPrincipalName`. In this mode `-o` and `-m` are
file paths.

Use `-e` to emit only selected Kerberos enctypes:

```bash
ipa-dump-to-keytab freeipa-dump.txt -p severian@URTH.DOMAIN -e 18 -o severian-aes256-sha1.keytab
```

Use `--metadata-only` with `-p` when you want the redacted metadata output for a
single principal without decrypting or writing a keytab:

```bash
ipa-dump-to-keytab freeipa-dump.txt -p severian@URTH.DOMAIN --metadata-only
```

Existing output files are not replaced unless `-f` is passed. Keytab and
metadata files are written mode `0600`; batch output directories are forced to
mode `0700`.

### Validate A Keytab

Use a dedicated temporary credential cache, then destroy it:

```bash
KRB5CCNAME=FILE:./severian.ccache kinit -k -t keytabs/severian@URTH.DOMAIN.keytab severian@URTH.DOMAIN

KRB5CCNAME=FILE:./severian.ccache ldapwhoami -Y GSSAPI -H ldap://ipa-primary.example.test

KRB5CCNAME=FILE:./severian.ccache kdestroy
rm -f severian.ccache
```

## Credits

IPASync-style dump support is for files produced by
[IPASync](https://github.com/Im10n/IPASync). This package does not vendor
IPASync.

## License

Apache License, Version 2.0. See [LICENSE](LICENSE).
