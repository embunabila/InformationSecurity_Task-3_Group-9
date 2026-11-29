
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
import logging
import sqlite3
import uuid

from pypdf import PdfReader
from pypdf.errors import PdfReadError

from crypto_core import (
    ALGORITHMS,
    InvalidEnvelopeError,
    decrypt_blob,
    encrypt_blob,
)
from db import (
    get_connection,
    get_medical_file,
    get_user_by_id,
    record_signature_event,
)
from file_payload import pack_file_payload, unpack_file_payload
from pdf_sign import sign_pdf
from pdf_verify import extract_signatures, verify_pdf
from share_errors import InvalidPdfError, AlreadySignedError
from signing_keys import generate_signing_keypair, get_signing_key
from storage import (
    read_envelope,
    write_envelope_set,
    delete_envelope,
)


logger = logging.getLogger(__name__)

MAX_PDF_SIZE = (25 * 1024 * 1024) - (64 * 1024)


def validate_pdf(file_bytes: bytes) -> None:
    """
    Validate PDF before digital signing.

    Raises:
        InvalidPdfError: PDF tidak valid, rusak, terenkripsi,
                         atau ukuran tidak sesuai.
        AlreadySignedError: PDF sudah memiliki tanda tangan.
    """

    if not isinstance(file_bytes, bytes):
        raise InvalidPdfError("File PDF tidak valid.")

    if len(file_bytes) == 0 or len(file_bytes) > MAX_PDF_SIZE:
        raise InvalidPdfError("Ukuran file PDF tidak valid.")

    if b"%PDF-" not in file_bytes[:1024]:
        raise InvalidPdfError("File bukan PDF yang valid.")

    try:
        reader = PdfReader(BytesIO(file_bytes), strict=True)

        if reader.is_encrypted:
            raise InvalidPdfError(
                "PDF terenkripsi tidak diperbolehkan."
            )

        reader.trailer

    except InvalidPdfError:
        raise
    except (
        PdfReadError,
        ValueError,
        TypeError,
        KeyError,
        OSError,
    ):
        raise InvalidPdfError(
            "PDF rusak atau tidak dapat dibaca."
        ) from None

    try:
        signatures = extract_signatures(file_bytes)

    except InvalidPdfError:
        raise
    except (
        PdfReadError,
        ValueError,
        TypeError,
        KeyError,
        OSError,
    ):
        raise InvalidPdfError(
            "Tanda tangan PDF gagal diperiksa."
        ) from None

    if signatures:
        raise AlreadySignedError(
            "PDF sudah memiliki tanda tangan digital."
        )


def _utc_now():
    """Return an explicit UTC ISO-8601 timestamp."""
    return datetime.now(timezone.utc).isoformat()


def _get_safe_filename(filename):
    """Remove directory components from the original filename."""
    filename = str(filename).replace("\\", "/")
    return filename.rsplit("/", 1)[-1]


def _ensure_signing_key(owner_id, password, file_id):
    """
    Ensure the owner has a signing key.

    If another concurrent request creates the key first,
    continue using the existing key.
    """

    signing_key = get_signing_key(owner_id)

    if signing_key is not None:
        return signing_key

    try:
        generate_signing_keypair(owner_id, password)

    except ValueError as exc:
        if "already has a signing keypair" not in str(exc):
            raise

        # Another concurrent request may have created the key.
        signing_key = get_signing_key(owner_id)

        if signing_key is None:
            raise

        return signing_key

    record_signature_event(
        owner_id,
        file_id,
        "key_generated",
    )

    signing_key = get_signing_key(owner_id)

    if signing_key is None:
        raise RuntimeError("Signing key generation failed.")

    return signing_key


def _cleanup_written_envelopes(storage_names):
    """Attempt to delete every written envelope independently."""

    if not storage_names:
        return

    for storage_name in storage_names.values():
        try:
            delete_envelope(storage_name)

        except (OSError, ValueError):
            logger.exception(
                "Failed to clean up a signed archive envelope."
            )


def sign_archive(owner_id, file_id, password, master_key) -> str:
    """
    Sign an owner's PDF archive and save it as a new encrypted archive.

    Returns:
        str: ID of the newly created signed archive.

    The original archive is never overwritten.
    """

    # 1. Check archive ownership.
    original = get_medical_file(file_id, owner_id)

    if original is None:
        raise ValueError("Arsip tidak ditemukan.")

    if original["category"] not in {"identity", "document"}:
        raise ValueError("Kategori arsip ini tidak dapat ditandatangani.")

    # 2. Decrypt the original AES archive.
    context = {
        "owner_id": owner_id,
        "kind": "file",
        "item_id": file_id,
    }

    envelope = read_envelope(original["aes_storage_name"])

    payload = decrypt_blob(
        envelope,
        master_key,
        "AES",
        context,
    )

    metadata, original_bytes = unpack_file_payload(payload)

    # 3. Validate the PDF.
    validate_pdf(original_bytes)

    # 4. Generate a signing key if one does not exist.
    signing_key = _ensure_signing_key(
        owner_id,
        password,
        file_id,
    )

    # 5. Sign the PDF.
    signed_bytes = sign_pdf(
        original_bytes,
        owner_id,
        password,
    )

    # 6. Verify the signed PDF.
    verification = verify_pdf(signed_bytes)

    if verification.get("status") != "valid":
        raise ValueError(
            "Hasil tanda tangan PDF tidak dapat diverifikasi."
        )

    signer = verification.get("signer")

    if not isinstance(signer, dict):
        raise ValueError("Identitas penanda tangan tidak valid.")

    if signer.get("user_id") != owner_id:
        raise ValueError("Penanda tangan tidak sesuai pemilik arsip.")

    fingerprint = verification.get("fingerprint")

    if (
        not fingerprint
        or fingerprint != signing_key["fingerprint"]
    ):
        raise ValueError("Fingerprint tanda tangan tidak cocok.")

    signed_at = verification.get("signed_at")
    document_digest = verification.get("document_digest")

    if not signed_at or not document_digest:
        raise ValueError("Metadata tanda tangan tidak lengkap.")

    # 7. Prepare metadata for the new signed PDF.
    original_filename = _get_safe_filename(
        metadata["filename"]
    )

    filename_stem = Path(original_filename).stem

    signed_metadata = {
        "filename": f"{filename_stem}-ttd.pdf",
        "mime": "application/pdf",
    }

    signed_payload = pack_file_payload(
        signed_metadata,
        signed_bytes,
    )

    # 8. Encrypt the signed PDF using all three algorithms.
    signed_file_id = str(uuid.uuid4())

    signed_context = {
        "owner_id": owner_id,
        "kind": "file",
        "item_id": signed_file_id,
    }

    envelopes = {
        algorithm: encrypt_blob(
            signed_payload,
            master_key,
            algorithm,
            signed_context,
        )
        for algorithm in ALGORITHMS
    }

    # 9. Write encrypted copies to storage.
    storage_names = write_envelope_set(envelopes)

    # 10. Save medical_files and document_signatures
    #     in one database transaction.
    created_at = _utc_now()
    signature_id = str(uuid.uuid4())

    connection = get_connection()

    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")

            connection.execute(
                """
                INSERT INTO medical_files (
                    id,
                    owner_id,
                    category,
                    aes_storage_name,
                    des_storage_name,
                    rc4_storage_name,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    signed_file_id,
                    owner_id,
                    original["category"],
                    storage_names["AES"],
                    storage_names["DES"],
                    storage_names["RC4"],
                    created_at,
                ),
            )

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
                    signature_id,
                    signed_file_id,
                    file_id,
                    owner_id,
                    fingerprint,
                    document_digest,
                    signed_at,
                ),
            )

    except Exception:
        # If the database transaction fails,
        # remove every encrypted copy already written.
        _cleanup_written_envelopes(storage_names)
        raise

    finally:
        connection.close()

    # 11. Record the signing event.
    record_signature_event(
        owner_id,
        signed_file_id,
        "signed",
    )

    return signed_file_id
