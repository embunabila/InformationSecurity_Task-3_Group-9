
import io
import tempfile
import unittest
import re
from pathlib import Path
from unittest.mock import patch

from pypdf import PdfReader, PdfWriter
from werkzeug.security import generate_password_hash

import db
from pdf_sign import sign_pdf
from pdf_verify import (
    extract_signatures,
    verify_pdf,
)
from signing_keys import generate_signing_keypair


def make_pdf():
    """Create a simple PDF with identifiable metadata."""
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    writer.add_metadata({
        "/Title": "Original title",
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


if __name__ == "__main__":
    unittest.main()
