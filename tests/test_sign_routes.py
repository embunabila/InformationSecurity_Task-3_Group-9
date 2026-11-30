
import importlib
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

from share_errors import (
    AlreadySignedError,
    InvalidPdfError,
    KeyExpiredError,
    KeyLockedError,
    KeyUnlockError,
)


class TestSignRoutes(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.user_id = 1
        cls.other_user_id = 2

        cls.password = "MedimoDummyPassword123!"
        cls.csrf_token = "dummy-csrf-token-for-testing"

        cls.password_hash = generate_password_hash(
            cls.password,
            method="scrypt:131072:8:1",
        )

    def setUp(self):
        self.env_patch = patch.dict(
            os.environ,
            {
                "SECRET_KEY": "dummy-secret-key-for-testing",
                "MASTER_KEY": "11" * 32,
            },
        )
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

        self.temp_dir = TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.db_path = (
            Path(self.temp_dir.name) / "test_medimo.db"
        )

        self.db_patch = patch.object(
            db,
            "DB_PATH",
            self.db_path,
        )
        self.db_patch.start()
        self.addCleanup(self.db_patch.stop)

        db.init_db()

        with closing(db.get_connection()) as connection:
            with connection:
                connection.executemany(
                    """
                    INSERT INTO users (
                        id, username, password_hash
                    )
                    VALUES (?, ?, ?)
                    """,
                    [
                        (
                            self.user_id,
                            "dummy_sign_user",
                            self.password_hash,
                        ),
                        (
                            self.other_user_id,
                            "other_sign_user",
                            self.password_hash,
                        ),
                    ],
                )

        db.create_medical_file(
            file_id="owned-file",
            owner_id=self.user_id,
            category="document",
            aes_storage_name="owned-aes.enc",
            des_storage_name="owned-des.enc",
            rc4_storage_name="owned-rc4.enc",
        )

        db.create_medical_file(
            file_id="other-file",
            owner_id=self.other_user_id,
            category="document",
            aes_storage_name="other-aes.enc",
            des_storage_name="other-des.enc",
            rc4_storage_name="other-rc4.enc",
        )

        db.create_medical_file(
            file_id="video-file",
            owner_id=self.user_id,
            category="video",
            aes_storage_name="video-aes.enc",
            des_storage_name="video-des.enc",
            rc4_storage_name="video-rc4.enc",
        )

        self.app_module = importlib.import_module("app")
        self.app = self.app_module.app

        self.config_patch = patch.dict(
            self.app.config,
            {
                "TESTING": True,
                "SECRET_KEY": "dummy-secret-key-for-testing",
            },
        )
        self.config_patch.start()
        self.addCleanup(self.config_patch.stop)

        self.client = self.app.test_client()

    def _login(self, user_id=1, with_csrf=True):
        with self.client.session_transaction() as session:
            session.clear()
            session["user_id"] = user_id

            if with_csrf:
                session["csrf_token"] = self.csrf_token

    def _post_sign(
        self,
        file_id="owned-file",
        password=None,
        csrf_token=None,
    ):
        data = {
            "file_id": file_id,
            "password": (
                self.password
                if password is None
                else password
            ),
            "csrf_token": (
                self.csrf_token
                if csrf_token is None
                else csrf_token
            ),
        }

        return self.client.post(
            f"/archives/{file_id}/sign",
            data=data,
        )

    def _assert_login_redirect(self, response):
        self.assertIn(
            response.status_code,
            (302, 303),
        )

        self.assertEqual(
            urlsplit(response.headers["Location"]).path,
            "/login",
        )

    # =============================================
    # GET /sign TESTS
    # =============================================

    def test_get_sign_page_requires_login(self):
        response = self.client.get("/sign")

        self._assert_login_redirect(response)

    def test_get_sign_page_success(self):
        self._login()

        response = self.client.get("/sign")
        html = response.get_data(as_text=True)

        self.assertEqual(response.status_code, 200)

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store",
        )

        self.assertIn("owned-file", html)
        self.assertNotIn("other-file", html)

    def test_get_sign_page_rejects_stale_session(self):
        self._login(999)

        response = self.client.get("/sign")

        self._assert_login_redirect(response)

        with self.client.session_transaction() as session:
            self.assertNotIn("user_id", session)

    # =============================================
    # POST /archives/<file_id>/sign TESTS
    # =============================================

    def test_post_sign_requires_login(self):
        with patch(
            "sign_routes.sign_archive"
        ) as mocked_sign:

            response = self._post_sign()

            self._assert_login_redirect(response)
            mocked_sign.assert_not_called()

    def test_post_sign_rejects_invalid_csrf(self):
        self._login()

        with patch(
            "sign_routes.sign_archive"
        ) as mocked_sign:

            response = self._post_sign(
                csrf_token="invalid-token",
            )

            self.assertEqual(response.status_code, 400)
            mocked_sign.assert_not_called()

    def test_post_sign_rejects_missing_csrf(self):
        self._login()

        with patch(
            "sign_routes.sign_archive"
        ) as mocked_sign:

            response = self.client.post(
                "/archives/owned-file/sign",
                data={
                    "password": self.password,
                },
            )

            self.assertEqual(response.status_code, 400)
            mocked_sign.assert_not_called()

    def test_post_sign_rejects_missing_password(self):
        self._login()

        with patch(
            "sign_routes.sign_archive"
        ) as mocked_sign:

            response = self._post_sign(
                password="",
            )

            self.assertEqual(response.status_code, 400)
            mocked_sign.assert_not_called()

    def test_post_sign_rejects_non_owner_file(self):
        self._login()

        with patch(
            "sign_routes.sign_archive"
        ) as mocked_sign:

            response = self._post_sign(
                file_id="other-file",
            )

            self.assertEqual(response.status_code, 404)
            mocked_sign.assert_not_called()

    def test_post_sign_rejects_video_category(self):
        self._login()

        with patch(
            "sign_routes.sign_archive"
        ) as mocked_sign:

            response = self._post_sign(
                file_id="video-file",
            )

            self.assertEqual(response.status_code, 400)
            mocked_sign.assert_not_called()

    # =============================================
    # SIGNING RESULT TESTS
    # =============================================

    def test_post_sign_success(self):
        self._login()

        result = "signed-file"

        with patch(
            "sign_routes.sign_archive",
            return_value=result,
        ) as mocked_sign:

            response = self._post_sign()

            mocked_sign.assert_called_once_with(
                owner_id=self.user_id,
                file_id="owned-file",
                password=self.password,
                master_key=self.app.config["MASTER_KEY"],
            )

        self.assertEqual(response.status_code, 201)

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store",
        )

        data = response.get_json()

        self.assertEqual(
            data["message"],
            "Dokumen berhasil ditandatangani.",
        )

        self.assertEqual(
            data["signed_file_id"],
            "signed-file",
        )

    def test_post_sign_handles_key_unlock_error(self):
        self._login()

        with patch(
            "sign_routes.sign_archive",
            side_effect=KeyUnlockError(),
        ):
            response = self._post_sign()

        self.assertEqual(response.status_code, 400)

        self.assertEqual(
            response.get_json()["error"],
            "Password tidak dapat diverifikasi.",
        )

    def test_post_sign_handles_key_locked_error(self):
        self._login()

        with patch(
            "sign_routes.sign_archive",
            side_effect=KeyLockedError(),
        ):
            response = self._post_sign()

        self.assertEqual(response.status_code, 429)

        self.assertEqual(
            response.get_json()["error"],
            "Terlalu banyak percobaan. Coba lagi dalam 15 menit.",
        )

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store",
        )

    def test_post_sign_handles_expired_key(self):
        self._login()

        with patch(
            "sign_routes.sign_archive",
            side_effect=KeyExpiredError(),
        ):
            response = self._post_sign()

        self.assertEqual(response.status_code, 400)

        self.assertEqual(
            response.get_json()["error"],
            "Kunci tanda tangan Anda sudah kedaluwarsa. Medimo belum mendukung pembuatan kunci baru.",
        )

    def test_post_sign_handles_already_signed_pdf(self):
        self._login()

        with patch(
            "sign_routes.sign_archive",
            side_effect=AlreadySignedError(),
        ):
            response = self._post_sign()

        self.assertEqual(response.status_code, 409)

        self.assertEqual(
            response.get_json()["error"],
            "Dokumen ini sudah memiliki tanda tangan.",
        )

    def test_post_sign_handles_invalid_pdf(self):
        self._login()

        with patch(
            "sign_routes.sign_archive",
            side_effect=InvalidPdfError(),
        ):
            response = self._post_sign()

        self.assertEqual(response.status_code, 400)

        self.assertEqual(
            response.get_json()["error"],
            "Berkas bukan PDF yang valid atau terkunci password.",
        )

    def test_post_sign_handles_database_error(self):
        self._login()

        with patch(
            "sign_routes.sign_archive",
            side_effect=sqlite3.OperationalError(
                "Simulated database error"
            ),
        ):
            response = self._post_sign()

        self.assertEqual(response.status_code, 503)

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store",
        )

        self.assertNotIn(
            "Simulated database error",
            response.get_data(as_text=True),
        )

    def test_post_sign_handles_runtime_error(self):
        self._login()

        with patch(
            "sign_routes.sign_archive",
            side_effect=RuntimeError(
                "Simulated internal error"
            ),
        ):
            response = self._post_sign()

        self.assertEqual(response.status_code, 500)

        self.assertEqual(
            response.get_json()["error"],
            "Dokumen tidak dapat ditandatangani. Coba lagi nanti.",
        )

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store",
        )

        self.assertNotIn(
            "Simulated internal error",
            response.get_data(as_text=True),
        )

    def test_post_sign_handles_unexpected_value_error(self):
        self._login()

        with patch(
            "sign_routes.sign_archive",
            side_effect=ValueError(
                "Simulated internal error"
            ),
        ):
            response = self._post_sign()

        self.assertEqual(response.status_code, 503)

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store",
        )

        self.assertNotIn(
            "Simulated internal error",
            response.get_data(as_text=True),
        )


if __name__ == "__main__":
    unittest.main()
