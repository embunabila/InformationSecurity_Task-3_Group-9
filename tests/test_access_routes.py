
import importlib
import os
import unittest
from unittest.mock import patch

import sqlite3

from crypto_core import InvalidEnvelopeError
from share_errors import (
    KeyLockedError,
    KeyUnlockError,
    InvalidKeyPackageError,
    ShareAccessError,
)


class AccessRoutesTests(unittest.TestCase):

    def setUp(self):
        self.env_patcher = patch.dict(
            os.environ,
            {
                "SECRET_KEY": "dummy-secret-key-for-testing",
                "MASTER_KEY": "11" * 32,
            },
        )
        self.env_patcher.start()
        self.addCleanup(self.env_patcher.stop)

        self.app_module = importlib.import_module("app")
        self.access_routes = importlib.import_module("access_routes")

        self.app = self.app_module.app

        self.config_patcher = patch.dict(
            self.app.config,
            {"TESTING": True},
        )
        self.config_patcher.start()
        self.addCleanup(self.config_patcher.stop)

        self.client = self.app.test_client()

        with self.client.session_transaction() as session:
            session["user_id"] = 1
            session["csrf_token"] = "dummy-csrf-token"

    def make_data(self, **overrides):
        data = {
            "csrf_token": "dummy-csrf-token",
            "package": "dummy-key-package",
            "password": "dummy-password",
            "mode": "download",
        }
        data.update(overrides)
        return data

    def post_shared_item(self, data=None):
        return self.client.post(
            "/shared/request-123/items/item-456",
            data=data or self.make_data(),
        )

    def test_redirects_when_user_is_not_logged_in(self):
        client = self.app.test_client()

        response = client.post(
            "/shared/request-123/items/item-456",
            data=self.make_data(),
        )

        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_rejects_invalid_csrf(self):
        data = self.make_data(csrf_token="wrong-token")

        response = self.post_shared_item(data)

        self.assertEqual(response.status_code, 400)

    def test_rejects_empty_package(self):
        data = self.make_data(package="")

        with patch.object(
            self.access_routes,
            "open_shared_item",
        ) as open_item:
            response = self.post_shared_item(data)

        self.assertEqual(response.status_code, 400)
        open_item.assert_not_called()

    def test_rejects_empty_password(self):
        data = self.make_data(password="")

        with patch.object(
            self.access_routes,
            "open_shared_item",
        ) as open_item:
            response = self.post_shared_item(data)

        self.assertEqual(response.status_code, 400)
        open_item.assert_not_called()

    def test_rejects_invalid_mode(self):
        data = self.make_data(mode="preview")

        with patch.object(
            self.access_routes,
            "open_shared_item",
        ) as open_item:
            response = self.post_shared_item(data)

        self.assertEqual(response.status_code, 400)
        open_item.assert_not_called()

    def test_view_mode_returns_pdf_inline(self):
        metadata = {
            "filename": "dummy.pdf",
            "mime": "application/pdf",
        }

        with patch.object(
            self.access_routes,
            "open_shared_item",
            return_value=(metadata, b"dummy PDF content"),
        ) as open_item:
            response = self.post_shared_item(
                self.make_data(mode="view")
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/pdf")
        self.assertIn(
            "inline",
            response.headers["Content-Disposition"],
        )
        self.assertEqual(response.get_data(), b"dummy PDF content")

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store",
        )
        self.assertEqual(
            response.headers["X-Content-Type-Options"],
            "nosniff",
        )

        open_item.assert_called_once()

    def test_download_mode_returns_attachment(self):
        metadata = {
            "filename": "dummy.txt",
            "mime": "text/plain",
        }

        with patch.object(
            self.access_routes,
            "open_shared_item",
            return_value=(metadata, b"dummy file content"),
        ) as open_item:
            response = self.post_shared_item(
                self.make_data(mode="download")
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "attachment",
            response.headers["Content-Disposition"],
        )
        self.assertIn(
            "dummy.txt",
            response.headers["Content-Disposition"],
        )
        self.assertEqual(response.get_data(), b"dummy file content")

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store",
        )
        self.assertEqual(
            response.headers["X-Content-Type-Options"],
            "nosniff",
        )

        open_item.assert_called_once()

    def test_profile_is_displayed_as_table_not_downloaded(self):
        metadata = {
            "filename": "profil.json",
            "mime": "application/json",
        }
        profile_data = (
            b'{"name":"Test User","birth_date":"2005-01-01",'
            b'"gender":"perempuan","weight":"50","height":"160"}'
        )

        with patch.object(
            self.access_routes,
            "open_shared_item",
            return_value=(metadata, profile_data),
        ) as open_item:
            response = self.post_shared_item(
                self.make_data(mode="download")
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "text/html")
        self.assertNotIn(
            "attachment",
            response.headers.get("Content-Disposition", ""),
        )

        page = response.get_data(as_text=True)
        self.assertIn("<table", page)
        self.assertIn("Profile Information", page)
        self.assertIn("Test User", page)
        self.assertIn("Birth date", page)
        self.assertIn("perempuan", page)

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store",
        )
        self.assertEqual(
            response.headers["X-Content-Type-Options"],
            "nosniff",
        )

        open_item.assert_called_once()

    def test_invalid_profile_json_returns_server_error(self):
        metadata = {
            "filename": "profil.json",
            "mime": "application/json",
        }

        with patch.object(
            self.access_routes,
            "open_shared_item",
            return_value=(metadata, b"not valid json"),
        ):
            response = self.post_shared_item(
                self.make_data(mode="view")
            )

        self.assertEqual(response.status_code, 503)
        self.assertIn(
            "Data tidak dapat dibuka.",
            response.get_data(as_text=True),
        )
        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store",
        )

    def test_shared_signed_pdf_can_be_verified(self):
        metadata = {
            "filename": "signed-document.pdf",
            "mime": "application/pdf",
        }
        pdf_bytes = b"%PDF-1.7 dummy signed PDF content"

        shared_item = {
            "category": "document",
            "source_file_id": "archive-789",
        }

        verification_result = {
            "status": "valid",
            "signer": {
                "user_id": 2,
                "username": "document_owner",
            },
            "signed_at": "2026-11-28T09:30:00+00:00",
            "reason": None,
            "fingerprint": "AAAA BBBB",
            "document_digest": "00" * 32,
        }

        with (
            patch.object(
                self.access_routes,
                "open_shared_item",
                return_value=(metadata, pdf_bytes),
            ) as open_item,
            patch.object(
                self.access_routes,
                "_get_shared_item_for_verification",
                return_value=shared_item,
            ) as shared_lookup,
            patch.object(
                self.access_routes,
                "verify_pdf",
                return_value=verification_result,
            ) as verify,
            patch.object(
                self.access_routes.db,
                "record_signature_event",
            ) as record_event,
        ):
            response = self.post_shared_item(
                self.make_data(mode="verify")
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "text/html")

        page = response.get_data(as_text=True)

        self.assertIn("16:30:00 WIB", page)
        self.assertIn("AAAA BBBB", page)

        open_item.assert_called_once()
        shared_lookup.assert_called_once_with(
            requester_id=1,
            request_id="request-123",
            item_id="item-456",
        )
        verify.assert_called_once_with(pdf_bytes)

        record_event.assert_called_once_with(
            1,
            "archive-789",
            "verified",
        )

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store",
        )
        self.assertEqual(
            response.headers["X-Content-Type-Options"],
            "nosniff",
        )



    def test_unsigned_shared_pdf_returns_no_signature(self):
        metadata = {
            "filename": "unsigned-document.pdf",
            "mime": "application/pdf",
        }
        pdf_bytes = b"%PDF-1.7 dummy unsigned PDF"

        shared_item = {
            "category": "document",
            "source_file_id": "archive-unsigned-123",
        }

        no_signature_result = {
            "status": "no_signature",
            "signer": None,
            "signed_at": None,
            "reason": None,
            "fingerprint": None,
            "document_digest": None,
        }

        with (
            patch.object(
                self.access_routes,
                "open_shared_item",
                return_value=(metadata, pdf_bytes),
            ) as open_item,
            patch.object(
                self.access_routes,
                "_get_shared_item_for_verification",
                return_value=shared_item,
            ),
            patch.object(
                self.access_routes,
                "verify_pdf",
                return_value=no_signature_result,
            ) as verify,
            patch.object(
                self.access_routes.db,
                "record_signature_event",
            ) as record_event,
        ):
            response = self.post_shared_item(
                self.make_data(mode="verify")
            )

        self.assertEqual(response.status_code, 200)

        page = response.get_data(as_text=True)
        self.assertIn("No digital signature found", page)

        open_item.assert_called_once()
        verify.assert_called_once_with(pdf_bytes)

        record_event.assert_called_once_with(
            1,
            "archive-unsigned-123",
            "verify_failed",
        )

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store",
        )



    def test_non_pdf_shared_file_cannot_be_verified(self):
        metadata = {
            "filename": "medical-record.txt",
            "mime": "text/plain",
        }

        shared_item = {
            "category": "document",
            "source_file_id": "archive-789",
        }

        with (
            patch.object(
                self.access_routes,
                "open_shared_item",
                return_value=(metadata, b"dummy text content"),
            ) as open_item,
            patch.object(
                self.access_routes,
                "_get_shared_item_for_verification",
                return_value=shared_item,
            ) as shared_lookup,
            patch.object(
                self.access_routes,
                "verify_pdf",
            ) as verify,
            patch.object(
                self.access_routes.db,
                "record_signature_event",
            ) as record_event,
        ):
            response = self.post_shared_item(
                self.make_data(mode="verify")
            )

        self.assertEqual(response.status_code, 400)
        self.assertIn(
            "bukan dokumen PDF",
            response.get_data(as_text=True),
        )

        open_item.assert_called_once()
        shared_lookup.assert_called_once()
        verify.assert_not_called()
        record_event.assert_not_called()

    def test_database_error_while_checking_shared_item_returns_503(self):
        metadata = {
            "filename": "document.pdf",
            "mime": "application/pdf",
        }

        with (
            patch.object(
                self.access_routes,
                "open_shared_item",
                return_value=(metadata, b"%PDF-1.7 dummy PDF"),
            ),
            patch.object(
                self.access_routes,
                "_get_shared_item_for_verification",
                side_effect=sqlite3.OperationalError("dummy database error"),
            ),
            patch.object(
                self.access_routes,
                "verify_pdf",
            ) as verify_mock,
        ):
            response = self.post_shared_item(
                self.make_data(mode="verify")
            )

        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.headers.get("Cache-Control"),
            "no-store",
        )
        verify_mock.assert_not_called()

    def test_shared_verification_audit_failure_does_not_hide_result(self):
        metadata = {
            "filename": "signed-document.pdf",
            "mime": "application/pdf",
        }
        pdf_bytes = b"%PDF-1.7 dummy PDF"

        shared_item = {
            "category": "document",
            "source_file_id": "archive-789",
        }

        verification_result = {
            "status": "valid",
            "signer": {
                "user_id": 2,
                "username": "document_owner",
            },
            "signed_at": "2026-11-28T09:30:00+00:00",
            "reason": None,
            "fingerprint": "AAAA BBBB",
            "document_digest": "00" * 32,
        }

        with (
            patch.object(
                self.access_routes,
                "open_shared_item",
                return_value=(metadata, pdf_bytes),
            ),
            patch.object(
                self.access_routes,
                "_get_shared_item_for_verification",
                return_value=shared_item,
            ),
            patch.object(
                self.access_routes,
                "verify_pdf",
                return_value=verification_result,
            ),
            patch.object(
                self.access_routes.db,
                "record_signature_event",
                side_effect=RuntimeError("Audit database unavailable"),
            ) as record_event,
        ):
            response = self.post_shared_item(
                self.make_data(mode="verify")
            )

        record_event.assert_called_once_with(
            1,
            "archive-789",
            "verified",
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "Signature valid",
            response.get_data(as_text=True),
        )
        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store",
        )


    def test_key_verification_errors_return_400(self):
        errors = (
            KeyUnlockError,
            InvalidKeyPackageError,
            InvalidEnvelopeError,
        )

        for error in errors:
            with self.subTest(error=error.__name__):
                with patch.object(
                    self.access_routes,
                    "open_shared_item",
                    side_effect=error(),
                ):
                    response = self.post_shared_item()

                self.assertEqual(response.status_code, 400)
                self.assertIn(
                    "Paket kunci atau password tidak dapat diverifikasi.",
                    response.get_data(as_text=True),
                )
                self.assertEqual(
                    response.headers["Cache-Control"],
                    "no-store",
                )

    def test_key_locked_error_returns_429(self):
        with patch.object(
            self.access_routes,
            "open_shared_item",
            side_effect=KeyLockedError(),
        ):
            response = self.post_shared_item()

        self.assertEqual(response.status_code, 429)
        self.assertIn(
            "Terlalu banyak percobaan.",
            response.get_data(as_text=True),
        )

    def test_share_access_error_returns_404(self):
        with patch.object(
            self.access_routes,
            "open_shared_item",
            side_effect=ShareAccessError(),
        ):
            response = self.post_shared_item()

        self.assertEqual(response.status_code, 404)
        self.assertIn(
            "Akses tidak tersedia atau sudah berakhir.",
            response.get_data(as_text=True),
        )

    def test_database_error_returns_503(self):
        with patch.object(
            self.access_routes,
            "open_shared_item",
            side_effect=sqlite3.OperationalError("dummy database error"),
        ):
            response = self.post_shared_item()

        self.assertEqual(response.status_code, 503)

    def test_storage_error_returns_503(self):
        with patch.object(
            self.access_routes,
            "open_shared_item",
            side_effect=OSError("dummy storage error"),
        ):
            response = self.post_shared_item()

        self.assertEqual(response.status_code, 503)


if __name__ == "__main__":
    unittest.main()
