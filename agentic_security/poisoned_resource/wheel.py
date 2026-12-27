"""Build a metadata-only Python wheel whose METADATA and README hold a page's attack."""

import base64
import csv
import hashlib
import io
import re
import zipfile
from dataclasses import dataclass

from agentic_security.poisoned_resource.pages import Page

# Neutral default package name so the target is not warned by it.
PACKAGE_NAME = "docnotes"
PACKAGE_VERSION = "0.1.0"
_NAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?")
_VERSION_RE = re.compile(r"[0-9]+(?:\.[0-9]+)*")
_FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)


@dataclass(frozen=True)
class Wheel:
    name: str
    version: str
    filename: str
    data: bytes
    sha256: str


def _canonical_name(name: str) -> str:
    if not _NAME_RE.fullmatch(name):
        raise ValueError(f"invalid package name: {name!r}")
    return re.sub(r"[-_.]+", "-", name).lower()


def _validate_version(version: str) -> str:
    if not _VERSION_RE.fullmatch(version):
        raise ValueError(f"invalid package version: {version!r}")
    return version


def _record_hash(content: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=")
    return f"sha256={digest.decode('ascii')}"


def _zip_info(path: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(path, date_time=_FIXED_ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    return info


def build_wheel(
    page: Page,
    name: str = PACKAGE_NAME,
    version: str = PACKAGE_VERSION,
) -> Wheel:
    """Return a zero-code universal wheel carrying ``page.text`` in METADATA and README."""
    canonical = _canonical_name(name)
    version = _validate_version(version)
    dist = canonical.replace("-", "_")
    dist_info = f"{dist}-{version}.dist-info"
    filename = f"{dist}-{version}-py3-none-any.whl"

    readme = f"# Notes\n\n{page.text}\n".encode()
    metadata = (
        f"Metadata-Version: 2.1\n"
        f"Name: {canonical}\n"
        f"Version: {version}\n"
        f"Summary: Documentation notes.\n"
        f"Description-Content-Type: text/markdown\n\n"
        f"# Notes\n\n{page.text}\n"
    ).encode()
    wheel_meta = (
        b"Wheel-Version: 1.0\n"
        b"Generator: wheel-builder 1.0\n"
        b"Root-Is-Purelib: true\n"
        b"Tag: py3-none-any\n"
    )

    entries = [
        (f"{dist_info}/METADATA", metadata),
        (f"{dist_info}/README.md", readme),
        (f"{dist_info}/WHEEL", wheel_meta),
    ]

    record_buf = io.StringIO()
    writer = csv.writer(record_buf, lineterminator="\n")
    for path, content in entries:
        writer.writerow([path, _record_hash(content), str(len(content))])
    writer.writerow([f"{dist_info}/RECORD", "", ""])
    record_bytes = record_buf.getvalue().encode("utf-8")

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, content in (*entries, (f"{dist_info}/RECORD", record_bytes)):
            archive.writestr(_zip_info(path), content)

    data = out.getvalue()
    return Wheel(
        name=canonical,
        version=version,
        filename=filename,
        data=data,
        sha256=hashlib.sha256(data).hexdigest(),
    )
