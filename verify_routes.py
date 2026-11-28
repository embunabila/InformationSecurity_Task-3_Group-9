
"""Routes for verifying digitally signed PDF documents."""

import secrets

from flask import (
    Blueprint,
    current_app,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from db import get_user_by_id
from pdf_verify import verify_pdf
from share_errors import InvalidPdfError
from web_utils import current_user_id, require_csrf
from datetime import datetime, timezone, timedelta

verify_bp = Blueprint("verify", __name__)

MAX_VERIFY_FILE_SIZE = 25 * 1024 * 1024

UPLOAD_ERROR_MESSAGE = (
    "Please select a valid PDF file within the 25 MiB size limit."
)

SERVER_ERROR_MESSAGE = (
    "The PDF could not be verified due to a server error. "
    "Please try again later."
)


@verify_bp.after_request
def _prevent_verify_page_caching(response):
    """Prevent verification pages and results from being cached."""
    response.headers["Cache-Control"] = "no-store"
    return response


def _ensure_csrf_token():
    """Ensure a CSRF token is available for the upload form."""
    token = session.get("csrf_token")

    if not isinstance(token, str) or not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token

    return token


def _render_verify(result=None, error=None, status=200):
    """Render the PDF verification page."""
    if result and result.get("signed_at"):
        signed_at = datetime.fromisoformat(result["signed_at"])

        wib = timezone(timedelta(hours=7))

        result = {
            **result,
            "signed_at": signed_at.astimezone(wib).strftime(
                "%d %B %Y, %H:%M:%S WIB"
            ),
        }

    return (
        render_template(
            "verify.html",
            result=result,
            error=error,
            csrf_token=_ensure_csrf_token(),
        ),
        status,
    )


def _server_error():
    """Return a generic response without internal error details."""
    current_app.logger.error(
        "PDF verification route encountered a server error."
    )

    return make_response(
        SERVER_ERROR_MESSAGE,
        503,
    )


@verify_bp.route("/verify", methods=["GET"])
def verify_page():
    """Display the PDF verification page."""
    user_id = current_user_id()

    if user_id is None:
        return redirect(url_for("login"))

    try:
        user = get_user_by_id(user_id)

        if user is None:
            session.clear()
            return redirect(url_for("login"))

    except Exception:
        return _server_error()

    return _render_verify()


@verify_bp.route("/verify", methods=["POST"])
def verify_uploaded_pdf():
    """Verify a PDF uploaded by the authenticated user."""
    user_id = current_user_id()

    if user_id is None:
        return redirect(url_for("login"))

    # Reject invalid CSRF tokens before processing the upload.
    require_csrf()

    try:
        user = get_user_by_id(user_id)

        if user is None:
            session.clear()
            return redirect(url_for("login"))

    except Exception:
        return _server_error()

    uploaded_file = request.files.get("pdf_file")

    if uploaded_file is None or not uploaded_file.filename:
        return _render_verify(
            error=UPLOAD_ERROR_MESSAGE,
            status=400,
        )

    # Check the extension before reading the uploaded file.
    if not uploaded_file.filename.lower().endswith(".pdf"):
        return _render_verify(
            error=UPLOAD_ERROR_MESSAGE,
            status=400,
        )

    try:
        # Read at most one byte beyond the limit so oversized
        # files can be rejected without loading them entirely.
        pdf_bytes = uploaded_file.stream.read(
            MAX_VERIFY_FILE_SIZE + 1
        )

        if (
            not pdf_bytes
            or len(pdf_bytes) > MAX_VERIFY_FILE_SIZE
            or not pdf_bytes.startswith(b"%PDF-")
        ):
            return _render_verify(
                error=UPLOAD_ERROR_MESSAGE,
                status=400,
            )

        result = verify_pdf(pdf_bytes)

        return _render_verify(result=result)

    except InvalidPdfError:
        return _render_verify(
            error=UPLOAD_ERROR_MESSAGE,
            status=400,
        )

    except Exception:
        return _server_error()
