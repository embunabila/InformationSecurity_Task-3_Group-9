
import hmac
import sqlite3

from flask import (
    Blueprint,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from db import (
    get_user_by_id,
    get_medical_files_for_owner,
    get_medical_file,
    get_signed_file_ids_for_owner,
)
from document_signing import sign_archive
from share_errors import (
    AlreadySignedError,
    InvalidPdfError,
    KeyExpiredError,
    KeyLockedError,
    KeyUnlockError,
)

sign_bp = Blueprint("sign", __name__)


def _no_store(response):
    response.headers["Cache-Control"] = "no-store"
    return response


def _error(message, status):
    return _no_store(jsonify({"error": message})), status


@sign_bp.route("/sign", methods=["GET"])
def sign_page():
    user_id = session.get("user_id")

    if user_id is None:
        return redirect(url_for("login"))

    try:
        user = get_user_by_id(user_id)

        if user is None:
            session.clear()
            return redirect(url_for("login"))

        records = get_medical_files_for_owner(user_id)
        signed_ids = get_signed_file_ids_for_owner(user_id)

    except sqlite3.Error:
        return _no_store(
            current_app.make_response(
                ("Daftar dokumen tidak dapat diakses. Coba lagi nanti.", 503)
            )
        )

    documents = [
        {
            "id": record["id"],
            "category": record["category"],
            "created_at": record["created_at"],
            "signed": record["id"] in signed_ids,
        }
        for record in records
    ]

    response = current_app.make_response(
        render_template(
            "sign.html",
            documents=documents,
            csrf_token=session.get("csrf_token"),
        )
    )

    return _no_store(response)


@sign_bp.route(
    "/archives/<file_id>/sign",
    methods=["POST"],
)
def sign_document(file_id):
    user_id = session.get("user_id")

    # 1. Authentication
    if user_id is None:
        return redirect(url_for("login"))

    try:
        user = get_user_by_id(user_id)
    except sqlite3.Error:
        return _error("Akun tidak dapat diperiksa.", 503)

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    # 2. CSRF validation
    expected_token = session.get("csrf_token")
    submitted_token = request.form.get("csrf_token", "")

    if (
        not isinstance(expected_token, str)
        or not hmac.compare_digest(
            submitted_token.encode("utf-8"),
            expected_token.encode("utf-8"),
        )
    ):
        return _error(
            "Form tidak valid. Muat ulang halaman dan coba lagi.",
            400,
        )

    # 3. Validate password
    password = request.form.get("password", "")

    if not password:
        return _error("Password signing wajib diisi.", 400)

    # 4. Verify archive ownership
    try:
        archive = get_medical_file(file_id, user_id)
    except sqlite3.Error:
        return _error("Arsip tidak dapat diakses.", 503)

    if archive is None:
        return _error("Arsip tidak ditemukan.", 404)

    # 5. Reject unsupported category
    if archive["category"] not in {"identity", "document"}:
        return _error(
            "Kategori video tidak dapat ditandatangani.",
            400,
        )

    # 6. Sign archive
    try:
        signed_file_id = sign_archive(
            owner_id=user_id,
            file_id=file_id,
            password=password,
            master_key=current_app.config["MASTER_KEY"],
        )

    except KeyLockedError:
        return _error(
            "Terlalu banyak percobaan. Coba lagi dalam 15 menit.",
            429,
        )

    except KeyUnlockError:
        return _error(
            "Password tidak dapat diverifikasi.",
            400,
        )

    except KeyExpiredError:
        return _error(
            "Kunci tanda tangan Anda sudah kedaluwarsa. Medimo belum mendukung pembuatan kunci baru.",
            400,
        )

    except AlreadySignedError:
        return _error(
            "Dokumen ini sudah memiliki tanda tangan.",
            409,
        )

    except InvalidPdfError:
        return _error(
            "Berkas bukan PDF yang valid atau terkunci password.",
            400,
        )

    except sqlite3.Error:
        current_app.logger.exception("Document signing database error.")
        return _error(
            "Dokumen tidak dapat ditandatangani. Coba lagi nanti.",
            503,
        )

    except RuntimeError:
        current_app.logger.exception("Document signing internal error.")
        return _error(
            "Dokumen tidak dapat ditandatangani. Coba lagi nanti.",
            500,
        )

    except (ValueError, OSError):
        current_app.logger.exception("Document signing failed.")
        return _error(
            "Dokumen tidak dapat ditandatangani. Coba lagi nanti.",
            503,
        )

    # 7. Return signed archive ID
    return _no_store(
        jsonify(
            {
                "message": "Dokumen berhasil ditandatangani.",
                "signed_file_id": signed_file_id,
            }
        )
    ), 201
