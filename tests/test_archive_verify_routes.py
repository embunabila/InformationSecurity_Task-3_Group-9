
"""Tests for verifying PDF archives."""

import importlib
import os
import unittest

from unittest.mock import patch


class TestArchiveVerifyRoutes(unittest.TestCase):

    USER_ID = 1
    FILE_ID = "signed-pdf-001"
    CSRF_TOKEN = "archive-verify-csrf-token"

    PDF_BYTES = b"%PDF-1.7\nPDF archive test content"

    RECORD = {
        "id": FILE_ID,
        "owner_id": USER_ID,
        "category": "document",
        "aes_storage_name": "test-aes-envelope",
        "des_storage_name": "test-des-envelope",
        "rc4_storage_name": "test-rc4-envelope",
    }

    VALID_RESULT = {
        "status": "valid",
        "signer": {
            "user_id": USER_ID,
            "username": "archive_owner",
        },
        "signed_at": "2026-11-28T10:00:00+00:00",
        "reason": "Approved document",
        "fingerprint": "abc123fingerprint",
        "document_digest": "def456digest",
    }

    NO_SIGNATURE_RESULT = {
        "status": "no_signature",
        "signer": None,
        "signed_at": None,
        "reason": None,
        "fingerprint": None,
        "document_digest": None,
    }

    @classmethod
    def setUpClass(cls):
        cls.env_patcher = patch.dict(
            os.environ,
            {
                "SECRET_KEY": "archive-verify-test-secret",
                "MASTER_KEY": "22" * 32,
            },
        )
        cls.env_patcher.start()

        cls.app_module = importlib.import_module("app")
        cls.app = cls.app_module.app

    @classmethod
    def tearDownClass(cls):
        cls.env_patcher.stop()

    def setUp(self):
        self.config_patcher = patch.dict(
            self.app.config,
            {
                "TESTING": True,
                "SECRET_KEY": "archive-verify-test-secret",
                "MASTER_KEY": b"test-master-key",
            },
        )
        self.config_patcher.start()
        self.addCleanup(self.config_patcher.stop)

        self.client = self.app.test_client()

    def login(self, user_id=USER_ID):
        with self.client.session_transaction() as session:
            session.clear()
            session["user_id"] = user_id
            session["csrf_token"] = self.CSRF_TOKEN

    def archive_url(self, file_id=None):
        if file_id is None:
            file_id = self.FILE_ID

        return f"/archives/{file_id}/verify"

    def assert_no_store(self, response):
        self.assertEqual(
            response.headers.get("Cache-Control"),
            "no-store",
        )

    def mock_archive_lookup(self, record=None):
        if record is None:
            record = self.RECORD

        return (
            patch(
                "verify_routes.get_user_by_id",
                return_value={"id": self.USER_ID},
            ),
            patch(
                "verify_routes.get_medical_file",
                return_value=record,
            ),
        )

    def mock_decryption(self):
        return (
            patch(
                "verify_routes.read_envelope",
                return_value=b"test-envelope",
            ),
            patch(
                "verify_routes.decrypt_blob",
                return_value=b"test-payload",
            ),
            patch(
                "verify_routes.unpack_file_payload",
                return_value=(
                    {
                        "filename": "medical-document.pdf",
                        "mime": "application/pdf",
                    },
                    self.PDF_BYTES,
                ),
            ),
        )

    # ========================================================
    # Authentication and ownership
    # ========================================================

    def test_archive_verification_requires_login(self):
        response = self.client.get(self.archive_url())

        self.assertIn(response.status_code, (302, 303))
        self.assertEqual(
            response.headers["Location"].split("?")[0],
            "/login",
        )
        self.assert_no_store(response)

    def test_deleted_account_is_rejected(self):
        self.login()

        with patch(
            "verify_routes.get_user_by_id",
            return_value=None,
        ):
            response = self.client.get(self.archive_url())

        self.assertIn(response.status_code, (302, 303))

        with self.client.session_transaction() as session:
            self.assertNotIn("user_id", session)

        self.assert_no_store(response)

    def test_archive_must_belong_to_current_user(self):
        self.login()

        with (
            patch(
                "verify_routes.get_user_by_id",
                return_value={"id": self.USER_ID},
            ),
            patch(
                "verify_routes.get_medical_file",
                return_value=None,
            ) as get_file,
            patch(
                "verify_routes.record_signature_event",
            ) as record_event,
        ):
            response = self.client.get(self.archive_url())

        get_file.assert_called_once_with(
            self.FILE_ID,
            self.USER_ID,
        )
        record_event.assert_not_called()

        self.assertEqual(response.status_code, 404)
        self.assert_no_store(response)

    # ========================================================
    # Archive eligibility
    # ========================================================

    def test_video_archive_cannot_be_verified(self):
        self.login()

        video_record = {
            **self.RECORD,
            "category": "video",
        }

        with (
            patch(
                "verify_routes.get_user_by_id",
                return_value={"id": self.USER_ID},
            ),
            patch(
                "verify_routes.get_medical_file",
                return_value=video_record,
            ),
            patch(
                "verify_routes.verify_pdf",
            ) as verify,
            patch(
                "verify_routes.record_signature_event",
            ) as record_event,
        ):
            response = self.client.get(self.archive_url())

        verify.assert_not_called()
        record_event.assert_not_called()

        self.assertEqual(response.status_code, 400)
        self.assert_no_store(response)

    def test_unsigned_archive_returns_no_signature(self):
        self.login()

        with (
            patch(
                "verify_routes.get_user_by_id",
                return_value={"id": self.USER_ID},
            ),
            patch(
                "verify_routes.get_medical_file",
                return_value=self.RECORD,
            ),
            patch(
                "verify_routes.read_envelope",
                return_value=b"test-envelope",
            ),
            patch(
                "verify_routes.decrypt_blob",
                return_value=b"test-payload",
            ),
            patch(
                "verify_routes.unpack_file_payload",
                return_value=(
                    {
                        "filename": "medical-document.pdf",
                        "mime": "application/pdf",
                    },
                    self.PDF_BYTES,
                ),
            ),
            patch(
                "verify_routes.verify_pdf",
                return_value=self.NO_SIGNATURE_RESULT,
            ) as verify,
            patch(
                "verify_routes.record_signature_event",
            ) as record_event,
        ):
            response = self.client.get(self.archive_url())

        verify.assert_called_once_with(self.PDF_BYTES)

        record_event.assert_called_once_with(
            self.USER_ID,
            self.FILE_ID,
            "verify_failed",
        )

        self.assertEqual(response.status_code, 200)

        html = response.get_data(as_text=True)
        self.assertIn("No digital signature found", html)
        self.assertNotIn('name="pdf_file"', html)

        self.assert_no_store(response)

    # ========================================================
    # PDF verification
    # ========================================================

    def test_signed_archive_is_decrypted_and_verified(self):
        self.login()

        with (
            patch(
                "verify_routes.get_user_by_id",
                return_value={"id": self.USER_ID},
            ),
            patch(
                "verify_routes.get_medical_file",
                return_value=self.RECORD,
            ),
            patch(
                "verify_routes.read_envelope",
                return_value=b"test-envelope",
            ) as read_file,
            patch(
                "verify_routes.decrypt_blob",
                return_value=b"test-payload",
            ) as decrypt,
            patch(
                "verify_routes.unpack_file_payload",
                return_value=(
                    {
                        "filename": "medical-document.pdf",
                        "mime": "application/pdf",
                    },
                    self.PDF_BYTES,
                ),
            ),
            patch(
                "verify_routes.verify_pdf",
                return_value=self.VALID_RESULT,
            ) as verify,
            patch(
                "verify_routes.record_signature_event",
            ) as record_event,
        ):
            response = self.client.get(self.archive_url())

        read_file.assert_called_once_with(
            self.RECORD["aes_storage_name"]
        )

        decrypt.assert_called_once_with(
            b"test-envelope",
            b"test-master-key",
            "AES",
            {
                "owner_id": self.USER_ID,
                "kind": "file",
                "item_id": self.FILE_ID,
            },
        )

        verify.assert_called_once_with(self.PDF_BYTES)

        record_event.assert_called_once_with(
            self.USER_ID,
            self.FILE_ID,
            "verified",
        )

        self.assertEqual(response.status_code, 200)

        html = response.get_data(as_text=True)
        self.assertIn("Signature valid", html)
        self.assertIn("archive_owner", html)
        self.assertIn(
            "28 November 2026, 17:00:00 WIB",
            html,
        )

        # Archive verification must not display the upload form.
        self.assertNotIn('name="pdf_file"', html)

        self.assert_no_store(response)

    def test_non_pdf_archive_is_rejected(self):
        self.login()

        with (
            patch(
                "verify_routes.get_user_by_id",
                return_value={"id": self.USER_ID},
            ),
            patch(
                "verify_routes.get_medical_file",
                return_value=self.RECORD,
            ),
            patch(
                "verify_routes.read_envelope",
                return_value=b"test-envelope",
            ),
            patch(
                "verify_routes.decrypt_blob",
                return_value=b"test-payload",
            ),
            patch(
                "verify_routes.unpack_file_payload",
                return_value=(
                    {
                        "filename": "medical-document.txt",
                        "mime": "text/plain",
                    },
                    b"Not a PDF",
                ),
            ),
            patch(
                "verify_routes.verify_pdf",
            ) as verify,
            patch(
                "verify_routes.record_signature_event",
            ) as record_event,
        ):
            response = self.client.get(self.archive_url())

        verify.assert_not_called()
        record_event.assert_not_called()

        self.assertEqual(response.status_code, 400)
        self.assertNotIn(
            'name="pdf_file"',
            response.get_data(as_text=True),
        )

        self.assert_no_store(response)

    # ========================================================
    # Audit logging
    # ========================================================

    def test_audit_failure_does_not_hide_verification_result(self):
        self.login()

        with (
            patch(
                "verify_routes.get_user_by_id",
                return_value={"id": self.USER_ID},
            ),
            patch(
                "verify_routes.get_medical_file",
                return_value=self.RECORD,
            ),
            patch(
                "verify_routes.read_envelope",
                return_value=b"test-envelope",
            ),
            patch(
                "verify_routes.decrypt_blob",
                return_value=b"test-payload",
            ),
            patch(
                "verify_routes.unpack_file_payload",
                return_value=(
                    {
                        "filename": "medical-document.pdf",
                        "mime": "application/pdf",
                    },
                    self.PDF_BYTES,
                ),
            ),
            patch(
                "verify_routes.verify_pdf",
                return_value=self.VALID_RESULT,
            ),
            patch(
                "verify_routes.record_signature_event",
                side_effect=RuntimeError("Audit database unavailable"),
            ) as record_event,
        ):
            response = self.client.get(self.archive_url())

        record_event.assert_called_once_with(
            self.USER_ID,
            self.FILE_ID,
            "verified",
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "Signature valid",
            response.get_data(as_text=True),
        )
        self.assert_no_store(response)

    # ========================================================
    # Error handling
    # ========================================================

    def test_database_error_returns_generic_server_error(self):
        self.login()

        with (
            patch(
                "verify_routes.get_user_by_id",
                return_value={"id": self.USER_ID},
            ),
            patch(
                "verify_routes.get_medical_file",
                side_effect=RuntimeError(
                    "Sensitive database details"
                ),
            ),
        ):
            response = self.client.get(self.archive_url())

        self.assertEqual(response.status_code, 503)
        self.assertNotIn(
            "Sensitive database details",
            response.get_data(as_text=True),
        )
        self.assert_no_store(response)

    def test_decryption_error_returns_generic_server_error(self):
        self.login()

        with (
            patch(
                "verify_routes.get_user_by_id",
                return_value={"id": self.USER_ID},
            ),
            patch(
                "verify_routes.get_medical_file",
                return_value=self.RECORD,
            ),
            patch(
                "verify_routes.read_envelope",
                side_effect=OSError("Sensitive storage details"),
            ),
            patch(
                "verify_routes.record_signature_event",
            ) as record_event,
        ):
            response = self.client.get(self.archive_url())

        record_event.assert_not_called()

        self.assertEqual(response.status_code, 503)
        self.assertNotIn(
            "Sensitive storage details",
            response.get_data(as_text=True),
        )
        self.assert_no_store(response)


if __name__ == "__main__":
    unittest.main()
