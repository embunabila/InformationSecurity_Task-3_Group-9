
"""Routes for verifying digitally signed PDF documents."""

import secrets
from datetime import datetime, timedelta, timezone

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

from crypto_core import InvalidEnvelopeError, decrypt_blob
from db import (
    get_medical_file,
    get_user_by_id,
    record_signature_event,
)
from file_payload import unpack_file_payload
from pdf_verify import verify_pdf
from share_errors import InvalidPdfError
from storage import read_envelope
from web_utils import current_user_id, require_csrf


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


def _render_verify(
    result=None,
    error=None,
    status=200,
    show_upload_form=True,
):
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
            show_upload_form=show_upload_form,
        ),
        status,
    )


def _record_verification_event(actor_id, file_id, result=None):
    """Record a verification attempt without interrupting its result."""
    action = (
        "verified"
        if result is not None and result.get("status") == "valid"
        else "verify_failed"
    )

    try:
        record_signature_event(
            actor_id,
            file_id,
            action,
        )

    except Exception:
        current_app.logger.error(
            "PDF verification completed but audit recording failed."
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

        try:
            result = verify_pdf(pdf_bytes)
        except InvalidPdfError:
            _record_verification_event(user_id, None)
            raise

        _record_verification_event(user_id, None, result)

        return _render_verify(result=result)

    except InvalidPdfError:
        return _render_verify(
            error=UPLOAD_ERROR_MESSAGE,
            status=400,
        )

    except Exception:
        return _server_error()


@verify_bp.route(
    "/archives/<file_id>/verify",
    methods=["GET"],
)
def verify_archive(file_id):
    """Verify a PDF stored in the current user's archives."""
    user_id = current_user_id()

    if user_id is None:
        return redirect(url_for("login"))

    try:
        user = get_user_by_id(user_id)

        if user is None:
            session.clear()
            return redirect(url_for("login"))

        # The owner_id condition prevents access to another user's archive.
        record = get_medical_file(file_id, user_id)

        if record is None:
            return "Archive not found.", 404

        # Only identity and medical document archives can be verified.
        if record["category"] not in {"identity", "document"}:
            return "This archive category cannot be verified.", 400

    except Exception:
        return _server_error()

    context = {
        "owner_id": user_id,
        "kind": "file",
        "item_id": record["id"],
    }

    try:
        # Archives are stored as encrypted envelope sets.
        # AES is the default algorithm for retrieval.
        envelope = read_envelope(
            record["aes_storage_name"]
        )

        payload = decrypt_blob(
            envelope,
            current_app.config["MASTER_KEY"],
            "AES",
            context,
        )

        metadata, file_bytes = unpack_file_payload(payload)

        filename = metadata.get("filename")

        if (
            not isinstance(filename, str)
            or not filename.lower().endswith(".pdf")
            or not isinstance(file_bytes, bytes)
            or not file_bytes
            or len(file_bytes) > MAX_VERIFY_FILE_SIZE
            or not file_bytes.startswith(b"%PDF-")
        ):
            return _render_verify(
                error=UPLOAD_ERROR_MESSAGE,
                status=400,
                show_upload_form=False,
            )

        try:
            result = verify_pdf(file_bytes)
        except InvalidPdfError:
            _record_verification_event(user_id, record["id"])
            raise

        _record_verification_event(
            user_id,
            record["id"],
            result,
        )

        return _render_verify(
            result=result,
            show_upload_form=False,
        )

    except InvalidPdfError:
        return _render_verify(
            error=UPLOAD_ERROR_MESSAGE,
            status=400,
            show_upload_form=False,
        )

    except (
        OSError,
        InvalidEnvelopeError,
        ValueError,
        TypeError,
        KeyError,
    ):
        return _server_error()

    except Exception:
        return _server_error()
