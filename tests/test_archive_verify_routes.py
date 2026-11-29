
"""Tests for verifying signed PDF archives."""

import importlib
import os
import unittest

from unittest.mock import patch


class TestArchiveVerifyRoutes(unittest.TestCase):

    USER_ID = 1
    FILE_ID = "signed-pdf-001"
    CSRF_TOKEN = "archive-verify-csrf-token"

    PDF_BYTES = b"%PDF-1.7\nSigned PDF test content"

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

    def mock_archive_access(self, record=None, signed_ids=None):
        if record is None:
            record = self.RECORD

        if signed_ids is None:
            signed_ids = {self.FILE_ID}

        return (
            patch(
                "verify_routes.get_user_by_id",
                return_value={"id": self.USER_ID},
            ),
            patch(
                "verify_routes.get_medical_file",
                return_value=record,
            ),
            patch(
                "verify_routes.get_signed_file_ids_for_owner",
                return_value=signed_ids,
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

    def assert_no_store(self, response):
        self.assertEqual(
            response.headers.get("Cache-Control"),
            "no-store",
        )

    # ========================================================
    # Authentication and ownership
    # ========================================================

    def test_archive_verification_requires_login(self):
        response = self.client.get(
            self.archive_url()
        )

        self.assertIn(
            response.status_code,
            (302, 303),
        )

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
            response = self.client.get(
                self.archive_url()
            )

        self.assertIn(
            response.status_code,
            (302, 303),
        )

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
                "verify_routes.get_signed_file_ids_for_owner",
            ) as get_signed_ids,
        ):
            response = self.client.get(
                self.archive_url()
            )

        get_file.assert_called_once_with(
            self.FILE_ID,
            self.USER_ID,
        )

        get_signed_ids.assert_not_called()

        self.assertEqual(
            response.status_code,
            404,
        )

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
                "verify_routes.get_signed_file_ids_for_owner",
            ) as get_signed_ids,
            patch(
                "verify_routes.verify_pdf",
            ) as verify,
        ):
            response = self.client.get(
                self.archive_url()
            )

        get_signed_ids.assert_not_called()
        verify.assert_not_called()

        self.assertEqual(
            response.status_code,
            400,
        )

        self.assert_no_store(response)

    def test_unsigned_archive_cannot_be_verified(self):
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
                "verify_routes.get_signed_file_ids_for_owner",
                return_value=set(),
            ),
            patch(
                "verify_routes.read_envelope",
            ) as read_file,
            patch(
                "verify_routes.verify_pdf",
            ) as verify,
        ):
            response = self.client.get(
                self.archive_url()
            )

        read_file.assert_not_called()
        verify.assert_not_called()

        self.assertEqual(
            response.status_code,
            404,
        )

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
                "verify_routes.get_signed_file_ids_for_owner",
                return_value={self.FILE_ID},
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
        ):
            response = self.client.get(
                self.archive_url()
            )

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

        verify.assert_called_once_with(
            self.PDF_BYTES
        )

        self.assertEqual(
            response.status_code,
            200,
        )

        html = response.get_data(as_text=True)

        self.assertIn(
            "Signature valid",
            html,
        )

        self.assertIn(
            "archive_owner",
            html,
        )

        self.assertIn(
            "28 November 2026, 17:00:00 WIB",
            html,
        )

        # Archive verification must not display the upload form.
        self.assertNotIn(
            'name="pdf_file"',
            html,
        )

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
                "verify_routes.get_signed_file_ids_for_owner",
                return_value={self.FILE_ID},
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
        ):
            response = self.client.get(
                self.archive_url()
            )

        verify.assert_not_called()

        self.assertEqual(
            response.status_code,
            400,
        )

        self.assertNotIn(
            'name="pdf_file"',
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
            response = self.client.get(
                self.archive_url()
            )

        self.assertEqual(
            response.status_code,
            503,
        )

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
                "verify_routes.get_signed_file_ids_for_owner",
                return_value={self.FILE_ID},
            ),
            patch(
                "verify_routes.read_envelope",
                side_effect=OSError("Sensitive storage details"),
            ),
        ):
            response = self.client.get(
                self.archive_url()
            )

        self.assertEqual(
            response.status_code,
            503,
        )

        self.assertNotIn(
            "Sensitive storage details",
            response.get_data(as_text=True),
        )

        self.assert_no_store(response)


if __name__ == "__main__":
    unittest.main()
