
import io
import tempfile
import unittest
import uuid

from pathlib import Path
from unittest.mock import patch

from pypdf import PdfWriter
from werkzeug.security import generate_password_hash

import db
import storage
import document_signing

from crypto_core import ALGORITHMS, encrypt_blob
from file_payload import pack_file_payload
from share_errors import AlreadySignedError
from storage import write_envelope_set


OWNER_ID = None
PASSWORD = "dummy-password-123"
FINGERPRINT = "test-fingerprint"
SIGNED_AT = "2026-11-28T10:00:00+00:00"
DOCUMENT_DIGEST = "a" * 64


def make_pdf():
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)

    buffer = io.BytesIO()
    writer.write(buffer)

    return buffer.getvalue()


class SignArchiveTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.db_path_patcher = patch.object(
            db,
            "DB_PATH",
            Path(self.temp_dir.name) / "test.db",
        )
        self.storage_path_patcher = patch.object(
            storage,
            "STORAGE_DIR",
            Path(self.temp_dir.name) / "storage",
        )

        self.db_path_patcher.start()
        self.storage_path_patcher.start()

        db.init_db()

        db.create_user(
            "signer_test",
            generate_password_hash(PASSWORD),
        )

        self.owner_id = db.get_user_by_username(
            "signer_test"
        )["id"]

        self.master_key = b"M" * 32
        self.original_file_id = str(uuid.uuid4())

        self.original_pdf = make_pdf()

        self.original_metadata = {
            "filename": "dokumen-asli.pdf",
            "mime": "application/pdf",
        }

        payload = pack_file_payload(
            self.original_metadata,
            self.original_pdf,
        )

        context = {
            "owner_id": self.owner_id,
            "kind": "file",
            "item_id": self.original_file_id,
        }

        envelopes = {
            algorithm: encrypt_blob(
                payload,
                self.master_key,
                algorithm,
                context,
            )
            for algorithm in ALGORITHMS
        }

        self.original_storage_names = write_envelope_set(
            envelopes
        )

        db.create_medical_file(
            self.original_file_id,
            self.owner_id,
            "document",
            self.original_storage_names["AES"],
            self.original_storage_names["DES"],
            self.original_storage_names["RC4"],
        )

        self.signing_key = {
            "fingerprint": FINGERPRINT,
            "public_key_pem": "test-public-key",
            "expires_at": "2027-11-28T10:00:00+00:00",
        }

        self.signed_pdf = b"%PDF-1.4 signed test content"

        self.patches = [
            patch.object(
                document_signing,
                "get_signing_key",
                return_value=self.signing_key,
            ),
            patch.object(
                document_signing,
                "generate_signing_keypair",
            ),
            patch.object(
                document_signing,
                "sign_pdf",
                return_value=self.signed_pdf,
            ),
            patch.object(
                document_signing,
                "verify_pdf",
                return_value={
                    "status": "valid",
                    "signer": {
                        "user_id": self.owner_id,
                        "username": "signer_test",
                    },
                    "signed_at": SIGNED_AT,
                    "fingerprint": FINGERPRINT,
                    "document_digest": DOCUMENT_DIGEST,
                },
            ),
        ]

        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()

        self.db_path_patcher.stop()
        self.storage_path_patcher.stop()
        self.temp_dir.cleanup()

    def get_signed_record(self, signed_file_id):
        connection = db.get_connection()

        try:
            return connection.execute(
                """
                SELECT *
                FROM medical_files
                WHERE id = ?
                """,
                (signed_file_id,),
            ).fetchone()
        finally:
            connection.close()

    def get_signature(self, signed_file_id):
        connection = db.get_connection()

        try:
            return connection.execute(
                """
                SELECT *
                FROM document_signatures
                WHERE signed_file_id = ?
                """,
                (signed_file_id,),
            ).fetchone()
        finally:
            connection.close()

    def test_sign_archive_creates_signed_archive(self):
        signed_file_id = document_signing.sign_archive(
            self.owner_id,
            self.original_file_id,
            PASSWORD,
            self.master_key,
        )

        self.assertIsInstance(signed_file_id, str)
        self.assertNotEqual(
            signed_file_id,
            self.original_file_id,
        )

        record = self.get_signed_record(signed_file_id)

        self.assertIsNotNone(record)
        self.assertEqual(record["owner_id"], self.owner_id)
        self.assertEqual(record["category"], "document")

        self.assertTrue(
            record["aes_storage_name"].endswith(".bin")
        )
        self.assertTrue(
            record["des_storage_name"].endswith(".bin")
        )
        self.assertTrue(
            record["rc4_storage_name"].endswith(".bin")
        )

        signature = self.get_signature(signed_file_id)

        self.assertIsNotNone(signature)
        self.assertEqual(signature["source_file_id"], self.original_file_id)
        self.assertEqual(signature["signer_id"], self.owner_id)
        self.assertEqual(signature["fingerprint"], FINGERPRINT)
        self.assertEqual(signature["document_digest"], DOCUMENT_DIGEST)
        self.assertEqual(signature["signed_at"], SIGNED_AT)

    def test_sign_archive_rejects_non_owner(self):
        with self.assertRaises(ValueError):
            document_signing.sign_archive(
                self.owner_id + 999,
                self.original_file_id,
                PASSWORD,
                self.master_key,
            )

    def test_sign_archive_rejects_video_category(self):
        connection = db.get_connection()

        try:
            connection.execute(
                """
                UPDATE medical_files
                SET category = 'video'
                WHERE id = ?
                """,
                (self.original_file_id,),
            )
            connection.commit()
        finally:
            connection.close()

        with self.assertRaises(ValueError):
            document_signing.sign_archive(
                self.owner_id,
                self.original_file_id,
                PASSWORD,
                self.master_key,
            )

    def test_sign_archive_rejects_already_signed_pdf(self):
        with patch.object(
            document_signing,
            "validate_pdf",
            side_effect=AlreadySignedError("Already signed"),
        ):
            with self.assertRaises(AlreadySignedError):
                document_signing.sign_archive(
                    self.owner_id,
                    self.original_file_id,
                    PASSWORD,
                    self.master_key,
                )

    def test_sign_archive_rejects_invalid_verification(self):
        with patch.object(
            document_signing,
            "verify_pdf",
            return_value={
                "status": "invalid",
                "signer": None,
                "signed_at": None,
                "fingerprint": None,
                "document_digest": None,
            },
        ):
            with self.assertRaises(ValueError):
                document_signing.sign_archive(
                    self.owner_id,
                    self.original_file_id,
                    PASSWORD,
                    self.master_key,
                )

    def test_sign_archive_rejects_wrong_signer(self):
        with patch.object(
            document_signing,
            "verify_pdf",
            return_value={
                "status": "valid",
                "signer": {
                    "user_id": self.owner_id + 1,
                    "username": "other_user",
                },
                "signed_at": SIGNED_AT,
                "fingerprint": FINGERPRINT,
                "document_digest": DOCUMENT_DIGEST,
            },
        ):
            with self.assertRaises(ValueError):
                document_signing.sign_archive(
                    self.owner_id,
                    self.original_file_id,
                    PASSWORD,
                    self.master_key,
                )

    def test_sign_archive_rejects_fingerprint_mismatch(self):
        with patch.object(
            document_signing,
            "verify_pdf",
            return_value={
                "status": "valid",
                "signer": {
                    "user_id": self.owner_id,
                    "username": "signer_test",
                },
                "signed_at": SIGNED_AT,
                "fingerprint": "wrong-fingerprint",
                "document_digest": DOCUMENT_DIGEST,
            },
        ):
            with self.assertRaises(ValueError):
                document_signing.sign_archive(
                    self.owner_id,
                    self.original_file_id,
                    PASSWORD,
                    self.master_key,
                )

    def test_database_failure_removes_written_envelopes(self):
        connection = db.get_connection()

        try:
            connection.execute(
                """
                CREATE TRIGGER reject_signature_insert
                BEFORE INSERT ON document_signatures
                BEGIN
                    SELECT RAISE(ABORT, 'forced database failure');
                END;
                """
            )
            connection.commit()
        finally:
            connection.close()

        storage_dir = Path(self.temp_dir.name) / "storage"

        before = {
            path.name
            for path in storage_dir.glob("*.bin")
        }

        with self.assertRaises(Exception):
            document_signing.sign_archive(
                self.owner_id,
                self.original_file_id,
                PASSWORD,
                self.master_key,
            )

        after = {
            path.name
            for path in storage_dir.glob("*.bin")
        }

        # Only the original three encrypted copies may remain.
        self.assertEqual(after, before)

        connection = db.get_connection()

        try:
            signed_count = connection.execute(
                """
                SELECT COUNT(*)
                FROM document_signatures
                """
            ).fetchone()[0]

            medical_count = connection.execute(
                """
                SELECT COUNT(*)
                FROM medical_files
                """
            ).fetchone()[0]

        finally:
            connection.close()

        self.assertEqual(signed_count, 0)
        self.assertEqual(medical_count, 1)


if __name__ == "__main__":
    unittest.main()
