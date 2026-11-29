
"""Tests for the PDF verification routes."""

import importlib
import io
import os
import sqlite3
import unittest

from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlsplit

from werkzeug.security import generate_password_hash

import db


class TestVerifyRoutes(unittest.TestCase):

    USER_ID = 1
    USERNAME = "verify_route_user"
    PASSWORD = "VerifyRoutePassword123!"
    CSRF_TOKEN = "dummy-verify-csrf-token"

    VERIFY_URL = "/verify"

    @classmethod
    def setUpClass(cls):
        directory = TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)

        cls.seed_path = (
            Path(directory.name)
            / "seed_verify_routes.db"
        )

        with patch.object(
            db,
            "DB_PATH",
            cls.seed_path,
        ):
            db.init_db()

            with closing(db.get_connection()) as connection:
                with connection:
                    connection.execute(
                        """
                        INSERT INTO users (
                            id,
                            username,
                            password_hash
                        )
                        VALUES (?, ?, ?)
                        """,
                        (
                            cls.USER_ID,
                            cls.USERNAME,
                            generate_password_hash(
                                cls.PASSWORD
                            ),
                        ),
                    )

    def setUp(self):
        # Provide isolated environment variables for app import.
        env_patcher = patch.dict(
            os.environ,
            {
                "SECRET_KEY": "dummy-verify-route-secret",
                "MASTER_KEY": "22" * 32,
            },
        )

        env_patcher.start()
        self.addCleanup(env_patcher.stop)

        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.db_path = (
            Path(directory.name)
            / "test_verify_routes.db"
        )

        # Every test receives an isolated database.
        with closing(
            sqlite3.connect(self.seed_path)
        ) as source:
            with closing(
                sqlite3.connect(self.db_path)
            ) as destination:
                source.backup(destination)

        database_patcher = patch.object(
            db,
            "DB_PATH",
            self.db_path,
        )

        database_patcher.start()
        self.addCleanup(database_patcher.stop)

        self.app_module = importlib.import_module(
            "app"
        )

        self.app = self.app_module.app

        config_patcher = patch.dict(
            self.app.config,
            {
                "TESTING": True,
                "SECRET_KEY": "dummy-verify-route-secret",
            },
        )

        config_patcher.start()
        self.addCleanup(config_patcher.stop)

        self.client = self.app.test_client()

    # ========================================================
    # Helpers
    # ========================================================

    def login(self, user_id=None, *, with_csrf=True):
        if user_id is None:
            user_id = self.USER_ID

        with self.client.session_transaction() as session:
            session.clear()
            session["user_id"] = user_id

            if with_csrf:
                session["csrf_token"] = self.CSRF_TOKEN

    def upload_pdf(
        self,
        pdf_bytes=None,
        filename="document.pdf",
        csrf_token=None,
    ):
        if pdf_bytes is None:
            pdf_bytes = b"%PDF-1.7\nTest PDF content"

        if csrf_token is None:
            csrf_token = self.CSRF_TOKEN

        return self.client.post(
            self.VERIFY_URL,
            data={
                "csrf_token": csrf_token,
                "pdf_file": (
                    io.BytesIO(pdf_bytes),
                    filename,
                ),
            },
            content_type="multipart/form-data",
        )

    def assert_no_store(self, response):
        self.assertEqual(
            response.headers.get("Cache-Control"),
            "no-store",
        )

    def assert_login_redirect(self, response):
        self.assertIn(
            response.status_code,
            (302, 303),
        )

        self.assertEqual(
            urlsplit(
                response.headers["Location"]
            ).path,
            "/login",
        )

    # ========================================================
    # GET route
    # ========================================================

    def test_verify_page_requires_login(self):
        response = self.client.get(
            self.VERIFY_URL
        )

        self.assert_login_redirect(response)
        self.assert_no_store(response)

    def test_verify_page_renders_for_authenticated_user(self):
        self.login()

        response = self.client.get(
            self.VERIFY_URL
        )

        self.assertEqual(
            response.status_code,
            200,
        )

        html = response.get_data(as_text=True)

        self.assertIn(
            "Verify PDF",
            html,
        )

        self.assertIn(
            'name="pdf_file"',
            html,
        )

        self.assertIn(
            self.CSRF_TOKEN,
            html,
        )

        self.assert_no_store(response)

    def test_deleted_session_account_is_rejected(self):
        self.login(999999)

        response = self.client.get(
            self.VERIFY_URL
        )

        self.assert_login_redirect(response)

        with self.client.session_transaction() as session:
            self.assertNotIn(
                "user_id",
                session,
            )

        self.assert_no_store(response)

    # ========================================================
    # Upload validation
    # ========================================================

    def test_upload_requires_login(self):
        response = self.upload_pdf()

        self.assert_login_redirect(response)
        self.assert_no_store(response)

    def test_upload_without_file_is_rejected(self):
        self.login()

        response = self.client.post(
            self.VERIFY_URL,
            data={
                "csrf_token": self.CSRF_TOKEN,
            },
        )

        self.assertEqual(
            response.status_code,
            400,
        )

        self.assertIn(
            "valid PDF file",
            response.get_data(as_text=True),
        )

        self.assert_no_store(response)

    def test_non_pdf_extension_is_rejected(self):
        self.login()

        with patch(
            "verify_routes.verify_pdf"
        ) as verify:

            response = self.upload_pdf(
                filename="document.txt",
            )

            verify.assert_not_called()

        self.assertEqual(
            response.status_code,
            400,
        )

        self.assert_no_store(response)

    def test_invalid_pdf_header_is_rejected(self):
        self.login()

        with patch(
            "verify_routes.verify_pdf"
        ) as verify:

            response = self.upload_pdf(
                pdf_bytes=b"This is not a PDF",
            )

            verify.assert_not_called()

        self.assertEqual(
            response.status_code,
            400,
        )

        self.assert_no_store(response)

    def test_oversized_pdf_is_rejected(self):
        self.login()

        from verify_routes import MAX_VERIFY_FILE_SIZE

        oversized_pdf = (
            b"%PDF-1.7\n"
            + b"A" * MAX_VERIFY_FILE_SIZE
        )

        with patch(
            "verify_routes.verify_pdf"
        ) as verify:

            response = self.upload_pdf(
                pdf_bytes=oversized_pdf,
            )

            verify.assert_not_called()

        self.assertEqual(
            response.status_code,
            400,
        )

        self.assert_no_store(response)

    # ========================================================
    # CSRF validation
    # ========================================================

    def test_missing_csrf_token_is_rejected(self):
        self.login(with_csrf=False)

        with patch(
            "verify_routes.verify_pdf"
        ) as verify:

            response = self.upload_pdf(
                csrf_token="",
            )

            verify.assert_not_called()

        self.assertEqual(
            response.status_code,
            400,
        )

        self.assert_no_store(response)

    def test_invalid_csrf_token_is_rejected(self):
        self.login()

        with patch(
            "verify_routes.verify_pdf"
        ) as verify:

            response = self.upload_pdf(
                csrf_token="incorrect-token",
            )

            verify.assert_not_called()

        self.assertEqual(
            response.status_code,
            400,
        )

        self.assert_no_store(response)

    # ========================================================
    # PDF verification results
    # ========================================================

    def test_no_signature_result_is_displayed(self):
        self.login()

        expected_result = {
            "status": "no_signature",
            "signer": None,
            "signed_at": None,
            "reason": None,
            "fingerprint": None,
            "document_digest": None,
        }

        pdf_bytes = b"%PDF-1.7\nUnsigned document"

        with patch(
            "verify_routes.verify_pdf",
            return_value=expected_result,
        ) as verify:

            response = self.upload_pdf(
                pdf_bytes=pdf_bytes,
            )

            verify.assert_called_once_with(
                pdf_bytes
            )

        self.assertEqual(
            response.status_code,
            200,
        )

        self.assertIn(
            "No digital signature found",
            response.get_data(as_text=True),
        )

        self.assert_no_store(response)

    def test_valid_signature_result_is_displayed(self):
        self.login()

        expected_result = {
            "status": "valid",
            "signer": {
                "user_id": self.USER_ID,
                "username": self.USERNAME,
            },
            "signed_at": "2026-11-28T10:00:00+00:00",
            "reason": "Approved document",
            "fingerprint": "abc123fingerprint",
            "document_digest": "def456digest",
        }

        with patch(
            "verify_routes.verify_pdf",
            return_value=expected_result,
        ):
            response = self.upload_pdf()

        self.assertEqual(
            response.status_code,
            200,
        )

        html = response.get_data(as_text=True)

        for expected_text in (
            "Signature valid",
            self.USERNAME,
            "Approved document",
            "abc123fingerprint",
            "def456digest",
        ):
            with self.subTest(
                expected=expected_text
            ):
                self.assertIn(
                    expected_text,
                    html,
                )

        self.assert_no_store(response)

    def test_invalid_signature_result_is_displayed(self):
        self.login()

        expected_result = {
            "status": "invalid",
            "signer": None,
            "signed_at": None,
            "reason": None,
            "fingerprint": None,
            "document_digest": None,
        }

        with patch(
            "verify_routes.verify_pdf",
            return_value=expected_result,
        ):
            response = self.upload_pdf()

        self.assertEqual(
            response.status_code,
            200,
        )

        self.assertIn(
            "Invalid signature or document",
            response.get_data(as_text=True),
        )

        self.assert_no_store(response)

    def test_modified_document_result_is_displayed(self):
        self.login()

        expected_result = {
            "status": "modified",
            "signer": None,
            "signed_at": "2026-11-28T10:00:00+00:00",
            "reason": "Approved document",
            "fingerprint": "abc123fingerprint",
            "document_digest": "def456digest",
        }

        with patch(
            "verify_routes.verify_pdf",
            return_value=expected_result,
        ):
            response = self.upload_pdf()

        self.assertEqual(
            response.status_code,
            200,
        )

        html = response.get_data(as_text=True)

        self.assertIn(
            "Document modified",
            html,
        )

        self.assertIn(
            "abc123fingerprint",
            html,
        )

        self.assert_no_store(response)

    def test_unknown_signer_result_is_displayed(self):
        self.login()

        expected_result = {
            "status": "unknown_signer",
            "signer": None,
            "signed_at": "2026-11-28T10:00:00+00:00",
            "reason": None,
            "fingerprint": "unknownfingerprint",
            "document_digest": "def456digest",
        }

        with patch(
            "verify_routes.verify_pdf",
            return_value=expected_result,
        ):
            response = self.upload_pdf()

        self.assertEqual(
            response.status_code,
            200,
        )

        html = response.get_data(as_text=True)

        self.assertIn(
            "Unknown signer",
            html,
        )

        self.assertIn(
            "unknownfingerprint",
            html,
        )

        self.assert_no_store(response)

    def test_unsupported_signature_result_is_displayed(self):
        self.login()

        expected_result = {
            "status": "unsupported",
            "signer": None,
            "signed_at": None,
            "reason": None,
            "fingerprint": None,
            "document_digest": None,
        }

        with patch(
            "verify_routes.verify_pdf",
            return_value=expected_result,
        ):
            response = self.upload_pdf()

        self.assertEqual(
            response.status_code,
            200,
        )

        self.assertIn(
            "Unsupported signature",
            response.get_data(as_text=True),
        )

        self.assert_no_store(response)

    # ========================================================
    # Error handling
    # ========================================================

    def test_verification_internal_error_is_not_exposed(self):
        self.login()

        with patch(
            "verify_routes.verify_pdf",
            side_effect=RuntimeError(
                "Sensitive internal verification details"
            ),
        ):
            response = self.upload_pdf()

        self.assertEqual(
            response.status_code,
            503,
        )

        html = response.get_data(as_text=True)

        self.assertIn(
            "server error",
            html,
        )

        self.assertNotIn(
            "Sensitive internal verification details",
            html,
        )

        self.assert_no_store(response)


    def test_verification_does_not_modify_database(self):
        self.login()

        def snapshot_non_audit_tables():
            with closing(db.get_connection()) as connection:
                tables = connection.execute(
                    """
                    SELECT name
                    FROM sqlite_master
                    WHERE type = 'table'
                        AND name NOT LIKE 'sqlite_%'
                        AND name != 'signature_audit_log'
                    """
                ).fetchall()

                snapshot = {}

                for table_row in tables:
                    table_name = table_row[0]
                    escaped_name = table_name.replace('"', '""')

                    rows = connection.execute(
                        f'SELECT * FROM "{escaped_name}"'
                    ).fetchall()

                    snapshot[table_name] = tuple(
                        tuple(row) for row in rows
                    )

                audit_count = connection.execute(
                    """
                    SELECT COUNT(*)
                    FROM signature_audit_log
                    """
                ).fetchone()[0]

                return snapshot, audit_count

        before_tables, before_audit_count = (
            snapshot_non_audit_tables()
        )

        result = {
            "status": "no_signature",
            "signer": None,
            "signed_at": None,
            "reason": None,
            "fingerprint": None,
            "document_digest": None,
        }

        with patch(
            "verify_routes.verify_pdf",
            return_value=result,
        ):
            response = self.upload_pdf()

        after_tables, after_audit_count = (
            snapshot_non_audit_tables()
        )

        self.assertEqual(response.status_code, 200)

        # Verification must not modify any other database table.
        self.assertEqual(
            before_tables,
            after_tables,
        )

        # A no_signature result must create one verify_failed event.
        self.assertEqual(
            after_audit_count,
            before_audit_count + 1,
        )

        self.assert_no_store(response)



if __name__ == "__main__":
    unittest.main()
