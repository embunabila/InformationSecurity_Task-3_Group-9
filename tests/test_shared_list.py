
import importlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class SharedListTests(unittest.TestCase):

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
        self.db = importlib.import_module("db")
        self.access_routes = importlib.import_module("access_routes")

        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.db_path_patcher = patch.object(
            self.db,
            "DB_PATH",
            Path(self.temp_dir.name) / "test.db",
        )
        self.db_path_patcher.start()
        self.addCleanup(self.db_path_patcher.stop)

        self.db.init_db()

        self.app = self.app_module.app
        self.app.config.update(TESTING=True)
        self.client = self.app.test_client()

        with self.client.session_transaction() as session:
            session["user_id"] = 1
            session["csrf_token"] = "dummy-csrf-token"

        self.create_test_data()

    def create_test_data(self):
        connection = self.db.get_connection()

        try:
            connection.executemany(
                """
                INSERT INTO users (id, username, password_hash)
                VALUES (?, ?, ?)
                """,
                [
                    (1, "requester", "dummy-hash"),
                    (2, "owner", "dummy-hash"),
                    (3, "another_requester", "dummy-hash"),
                ],
            )

            connection.executemany(
                """
                INSERT INTO share_requests (
                    id,
                    requester_id,
                    owner_id,
                    category,
                    reason,
                    status,
                    expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        "request-for-user-1",
                        1,
                        2,
                        "profile",
                        "Profile access",
                        "approved",
                        "2099-12-31 23:59:59",
                    ),
                    (
                        "request-for-user-3",
                        3,
                        2,
                        "video",
                        "Video access",
                        "approved",
                        "2099-12-31 23:59:59",
                    ),
                    (
                        "request-document-user-1",
                        1,
                        2,
                        "document",
                        "Document access",
                        "approved",
                        "2099-12-31 23:59:59",
                    ),
                    (
                        "request-video-user-1",
                        1,
                        2,
                        "video",
                        "Video access",
                        "approved",
                        "2099-12-31 23:59:59",
                    ),
                ],
            )

            # Create source files for the shared documents and video.
            connection.executemany(
                """
                INSERT INTO medical_files (
                    id,
                    owner_id,
                    category,
                    aes_storage_name,
                    des_storage_name,
                    rc4_storage_name
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        "signed-document",
                        2,
                        "document",
                        "signed-aes",
                        "signed-des",
                        "signed-rc4",
                    ),
                    (
                        "unsigned-document",
                        2,
                        "document",
                        "unsigned-aes",
                        "unsigned-des",
                        "unsigned-rc4",
                    ),
                    (
                        "shared-video",
                        2,
                        "video",
                        "video-aes",
                        "video-des",
                        "video-rc4",
                    ),
                ],
            )

            # Only the signed document has a signature record.
            connection.execute(
                """
                INSERT INTO document_signatures (
                    id,
                    signed_file_id,
                    source_file_id,
                    signer_id,
                    fingerprint,
                    document_digest,
                    signed_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "signature-signed-document",
                    "signed-document",
                    None,
                    2,
                    "AAAA BBBB",
                    "00" * 32,
                    "2026-11-28T09:30:00+00:00",
                ),
            )

            connection.executemany(
                """
                INSERT INTO shared_items (
                    id,
                    request_id,
                    source_file_id,
                    category,
                    storage_name
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (
                        "item-for-user-1",
                        "request-for-user-1",
                        None,
                        "profile",
                        "a" * 32 + ".bin",
                    ),
                    (
                        "item-for-user-3",
                        "request-for-user-3",
                        None,
                        "video",
                        "b" * 32 + ".bin",
                    ),
                    (
                        "signed-document-item",
                        "request-document-user-1",
                        "signed-document",
                        "document",
                        "c" * 32 + ".bin",
                    ),
                    (
                        "unsigned-document-item",
                        "request-document-user-1",
                        "unsigned-document",
                        "document",
                        "d" * 32 + ".bin",
                    ),
                    (
                        "video-item-user-1",
                        "request-video-user-1",
                        "shared-video",
                        "video",
                        "e" * 32 + ".bin",
                    ),
                ],
            )

            connection.commit()

        finally:
            connection.close()

    def test_redirects_when_user_is_not_logged_in(self):
        client = self.app.test_client()

        response = client.get("/shared")

        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_shows_only_items_shared_with_current_user(self):
        with patch.object(
            self.access_routes,
            "expire_old_requests",
        ) as expire_requests:
            response = self.client.get("/shared")

        self.assertEqual(response.status_code, 200)

        page = response.get_data(as_text=True)

        self.assertIn("owner", page)
        self.assertIn("Health Profile", page)
        self.assertIn("Medical Document", page)
        self.assertIn("Medical Video", page)
        self.assertNotIn("another_requester", page)

        expire_requests.assert_called_once()

    def test_only_signed_documents_are_labelled_and_verifiable(self):
        with patch.object(
            self.access_routes,
            "expire_old_requests",
        ):
            response = self.client.get("/shared")

        self.assertEqual(response.status_code, 200)

        page = response.get_data(as_text=True)

        # There is exactly one signed document in the test data.
        self.assertEqual(page.count("Digitally signed"), 1)
        self.assertEqual(page.count("Verify signature"), 1)

        # Unsigned documents and videos remain visible.
        self.assertIn("Medical Document", page)
        self.assertIn("Medical Video", page)

    def test_shared_page_has_no_store_headers(self):
        with patch.object(
            self.access_routes,
            "expire_old_requests",
        ):
            response = self.client.get("/shared")

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store",
        )
        self.assertEqual(
            response.headers["X-Content-Type-Options"],
            "nosniff",
        )

    def test_creates_csrf_token_when_session_has_none(self):
        with self.client.session_transaction() as session:
            session.pop("csrf_token", None)

        with patch.object(
            self.access_routes,
            "expire_old_requests",
        ):
            response = self.client.get("/shared")

        self.assertEqual(response.status_code, 200)

        with self.client.session_transaction() as session:
            csrf_token = session.get("csrf_token")

        self.assertIsNotNone(csrf_token)
        self.assertEqual(len(csrf_token), 64)

        # Confirm that the token contains valid hexadecimal characters.
        int(csrf_token, 16)


if __name__ == "__main__":
    unittest.main()
