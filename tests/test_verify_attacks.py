
import io
import tempfile
import unittest
import re
from pathlib import Path
from unittest.mock import patch

from pypdf import PdfReader, PdfWriter
from werkzeug.security import generate_password_hash

import db

from pdf_verify import (
    extract_signatures,
    verify_pdf,
)
from signing_keys import generate_signing_keypair
from datetime import datetime, timedelta, timezone

from Crypto.PublicKey import RSA

from certificate import build_self_signed_certificate
from cms import build_cms_signed_data
from pdf_sign import (
    sign_pdf,
    prepare_pdf_for_signing,
    embed_signature,
    byte_range_digest,
)

from der import der_oid

def make_pdf(title="Original title"):
    """Create a simple PDF with identifiable metadata."""
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    writer.add_metadata({
        "/Title": title,
    })

    output = io.BytesIO()
    writer.write(output)

    return output.getvalue()

def append_incremental_update(pdf_bytes):
    """Append a valid incremental PDF revision with updated metadata."""
    reader = PdfReader(
        io.BytesIO(pdf_bytes),
        strict=True,
    )

    root_ref = reader.trailer.raw_get("/Root")
    size = int(reader.trailer["/Size"])

    # Find the previous cross-reference section.
    match = re.search(
        rb"startxref\s+(\d+)\s+%%EOF\s*$",
        pdf_bytes,
    )

    if match is None:
        raise ValueError("Cannot find previous startxref.")

    previous_xref = int(match.group(1))

    # Allocate a new indirect object for document metadata.
    object_id = size

    prefix = b"\n"

    object_offset = len(pdf_bytes) + len(prefix)

    object_data = (
        f"{object_id} 0 obj\n"
        "<< /Producer (Modified after signing) >>\n"
        "endobj\n"
    ).encode("ascii")

    xref_offset = object_offset + len(object_data)

    xref_data = (
        f"xref\n"
        f"{object_id} 1\n"
        f"{object_offset:010d} 00000 n \n"
    ).encode("ascii")

    trailer_data = (
        f"trailer\n"
        f"<< /Size {size + 1} "
        f"/Root {root_ref.idnum} {root_ref.generation} R "
        f"/Info {object_id} 0 R "
        f"/Prev {previous_xref} >>\n"
        f"startxref\n"
        f"{xref_offset}\n"
        f"%%EOF\n"
    ).encode("ascii")

    return (
        pdf_bytes
        + prefix
        + object_data
        + xref_data
        + trailer_data
    )

class TestVerifyAttacks(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()

        cls.db_path_patcher = patch.object(
            db,
            "DB_PATH",
            Path(cls.temp_dir.name) / "test.db",
        )
        cls.db_path_patcher.start()

        db.init_db()

        cls.username = "verify_attack_test_user"
        cls.password = "verify-attack-test-password"

        db.create_user(
            cls.username,
            generate_password_hash(cls.password),
        )

        cls.user_id = db.get_user_by_username(
            cls.username
        )["id"]

        generate_signing_keypair(
            cls.user_id,
            cls.password,
        )

        cls.original_pdf = make_pdf()

        cls.signed_pdf = sign_pdf(
            cls.original_pdf,
            cls.user_id,
            cls.password,
        )

    @classmethod
    def tearDownClass(cls):
        cls.db_path_patcher.stop()
        cls.temp_dir.cleanup()

    def test_detect_modified_document_content(self):
        """Detect changes to document content after signing."""
        original_text = b"Original title"
        modified_text = b"Tampered title"

        self.assertEqual(
            len(original_text),
            len(modified_text),
        )

        self.assertIn(original_text, self.signed_pdf)

        tampered_pdf = self.signed_pdf.replace(
            original_text,
            modified_text,
            1,
        )

        result = verify_pdf(tampered_pdf)

        self.assertEqual(result["status"], "invalid")

    def test_detect_modified_signature_contents(self):
        """Detect changes to the embedded CMS signature."""
        signatures = extract_signatures(self.signed_pdf)

        self.assertEqual(len(signatures), 1)

        byte_range = signatures[0]["byte_range"]
        contents_start = byte_range[1]

        tampered_pdf = bytearray(self.signed_pdf)

        # Change the first hexadecimal character of CMS Contents.
        original_char = tampered_pdf[contents_start + 1]

        tampered_pdf[contents_start + 1] = (
            ord("1") if original_char != ord("1") else ord("0")
        )

        result = verify_pdf(bytes(tampered_pdf))

        self.assertEqual(result["status"], "invalid")

    def test_detect_incremental_update_after_signing(self):
        """Detect a valid incremental update after signing."""

        modified_pdf = append_incremental_update(
            self.signed_pdf
        )

        self.assertTrue(
            modified_pdf.startswith(self.signed_pdf)
        )

        self.assertGreater(
            len(modified_pdf),
            len(self.signed_pdf),
        )

        # The original signature must remain detectable.
        signatures = extract_signatures(modified_pdf)

        self.assertEqual(len(signatures), 1)

        result = verify_pdf(modified_pdf)

        self.assertEqual(result["status"], "modified")

    def test_detect_signature_contents_moved_to_another_pdf(self):
        """Reject signature Contents transplanted from another PDF."""

        # Create and sign another PDF with different content.
        another_pdf = make_pdf(title="Modified title")

        another_signed_pdf = sign_pdf(
            another_pdf,
            self.user_id,
            self.password,
        )

        original_signatures = extract_signatures(self.signed_pdf)
        another_signatures = extract_signatures(another_signed_pdf)

        self.assertEqual(len(original_signatures), 1)
        self.assertEqual(len(another_signatures), 1)

        original_byte_range = original_signatures[0]["byte_range"]
        another_byte_range = another_signatures[0]["byte_range"]

        # Both PDFs must have identical signature gap positions.
        self.assertEqual(
            original_byte_range,
            another_byte_range,
        )

        original_start = original_byte_range[1]
        original_end = original_byte_range[2]

        another_start = another_byte_range[1]
        another_end = another_byte_range[2]

        original_contents = self.signed_pdf[
            original_start:original_end
        ]

        another_contents = another_signed_pdf[
            another_start:another_end
        ]

        self.assertEqual(
            len(original_contents),
            len(another_contents),
        )

        # Replace the second PDF's signature Contents
        # with the first PDF's signature Contents.
        transplanted_pdf = (
            another_signed_pdf[:another_start]
            + original_contents
            + another_signed_pdf[another_end:]
        )

        result = verify_pdf(transplanted_pdf)

        self.assertEqual(result["status"], "invalid")

    def test_detect_fake_certificate_with_same_common_name(self):
        """Recognize a valid signature from an unregistered certificate."""

        # Generate a new RSA key that is different from the registered signer.
        fake_private_key = RSA.generate(3072)

        signing_time = datetime(
            2026, 11, 27, 9, 30, 0,
            tzinfo=timezone.utc,
        )

        not_before = signing_time - timedelta(days=1)
        not_after = not_before + timedelta(days=730)

        # Build a self-signed certificate using the same CN.
        fake_certificate = build_self_signed_certificate(
            fake_private_key,
            self.username,
            not_before,
            not_after,
        )

        # Prepare the original PDF for signing.
        prepared_pdf, byte_range = prepare_pdf_for_signing(
            self.original_pdf,
            self.username,
            signing_time,
        )

        # Calculate the digest of the PDF.
        document_digest = byte_range_digest(
            prepared_pdf,
            byte_range,
        )

        # Build a valid CMS signature using the fake certificate.
        fake_cms = build_cms_signed_data(
            document_digest,
            fake_certificate,
            fake_private_key,
            signing_time,
        )

        # Embed the CMS signature into the PDF.
        fake_signed_pdf = embed_signature(
            prepared_pdf,
            byte_range,
            fake_cms,
        )

        result = verify_pdf(fake_signed_pdf)

        self.assertEqual(result["status"], "unknown_signer")
        self.assertIsNone(result["signer"])
        self.assertIsNotNone(result["fingerprint"])

    def test_reject_unsupported_digest_algorithm(self):
        """Return unsupported when CMS uses a digest other than SHA-256."""

        signatures = extract_signatures(self.signed_pdf)

        self.assertEqual(len(signatures), 1)

        signature = signatures[0]
        byte_range = signature["byte_range"]

        contents_start = byte_range[1]
        contents_end = byte_range[2]

        contents_hex = self.signed_pdf[
            contents_start:contents_end
        ]

        # Remove the PDF hexadecimal string delimiters.
        self.assertEqual(contents_hex[:1], b"<")
        self.assertEqual(contents_hex[-1:], b">")

        cms_contents = bytes.fromhex(
            contents_hex[1:-1].decode("ascii")
        )

        sha256_oid = der_oid("2.16.840.1.101.3.4.2.1")
        sha384_oid = der_oid("2.16.840.1.101.3.4.2.2")

        self.assertEqual(cms_contents.count(sha256_oid), 2)

        modified_cms = cms_contents.replace(
            sha256_oid,
            sha384_oid,
        )

        modified_contents_hex = modified_cms.hex().encode("ascii")

        modified_pdf = (
            self.signed_pdf[:contents_start]
            + b"<"
            + modified_contents_hex
            + b">"
            + self.signed_pdf[contents_end:]
        )

        result = verify_pdf(modified_pdf)

        self.assertEqual(result["status"], "unsupported")

    def test_reject_nonzero_padding_after_cms(self):
        """Reject nonzero padding bytes after the CMS object."""

        signatures = extract_signatures(self.signed_pdf)

        self.assertEqual(len(signatures), 1)

        byte_range = signatures[0]["byte_range"]

        contents_start = byte_range[1]
        contents_end = byte_range[2]

        contents_hex = self.signed_pdf[
            contents_start:contents_end
        ]

        self.assertEqual(contents_hex[:1], b"<")
        self.assertEqual(contents_hex[-1:], b">")

        cms_contents = bytes.fromhex(
            contents_hex[1:-1].decode("ascii")
        )

        # The PDF signature placeholder should contain zero padding.
        self.assertIn(b"\x00", cms_contents)

        # Change the final padding byte from 00 to 01.
        modified_contents = bytearray(cms_contents)
        modified_contents[-1] = 0x01

        modified_contents_hex = (
            modified_contents.hex().encode("ascii")
        )

        modified_pdf = (
            self.signed_pdf[:contents_start]
            + b"<"
            + modified_contents_hex
            + b">"
            + self.signed_pdf[contents_end:]
        )

        result = verify_pdf(modified_pdf)

        self.assertEqual(result["status"], "invalid")

if __name__ == "__main__":
    unittest.main()
