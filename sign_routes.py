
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
                ("The document list cannot be loaded. Please try again later.", 503)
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
        return _error("Your account cannot be checked. Please try again later.", 503)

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
            "Invalid form. Reload the page and try again.",
            400,
        )

    # 3. Validate password
    password = request.form.get("password", "")

    if not password:
        return _error("The password is required.", 400)

    # 4. Verify archive ownership
    try:
        archive = get_medical_file(file_id, user_id)
    except sqlite3.Error:
        return _error("The archive cannot be accessed. Please try again later.", 503)

    if archive is None:
        return _error("Archive not found.", 404)

    # 5. Reject unsupported category
    if archive["category"] not in {"identity", "document"}:
        return _error(
            "Video files cannot be signed.",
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
            "Too many attempts. Try again in 15 minutes.",
            429,
        )

    except KeyUnlockError:
        return _error(
            "The password could not be verified.",
            400,
        )

    except KeyExpiredError:
        return _error(
            "Your signing key has expired. Medimo does not support creating a new signing key yet.",
            400,
        )

    except AlreadySignedError:
        return _error(
            "This document already has a signature.",
            409,
        )

    except InvalidPdfError:
        return _error(
            "The file is not a valid PDF or is password-protected.",
            400,
        )

    except sqlite3.Error:
        current_app.logger.exception("Document signing database error.")
        return _error(
            "The document could not be signed. Please try again later.",
            503,
        )

    except RuntimeError:
        current_app.logger.exception("Document signing internal error.")
        return _error(
            "The document could not be signed. Please try again later.",
            500,
        )

    except (ValueError, OSError):
        current_app.logger.exception("Document signing failed.")
        return _error(
            "The document could not be signed. Please try again later.",
            503,
        )

    # 7. Return signed archive ID
    return _no_store(
        jsonify(
            {
                "message": "Document signed successfully.",
                "signed_file_id": signed_file_id,
            }
        )
    ), 201
