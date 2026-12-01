import hmac
import io
import os
import re
import secrets
import sqlite3
import uuid
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from zoneinfo import ZoneInfo
from config import load_master_key

from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

from werkzeug.security import (
    check_password_hash,
    generate_password_hash,
)


import json

from crypto_core import (
    ALGORITHMS,
    InvalidEnvelopeError,
    decrypt_blob,
    encrypt_blob,
)
from db import (
    create_medical_file,
    get_medical_file,
    create_user,
    get_health_profile_envelopes,
    get_user_by_id,
    get_user_by_username,
    save_health_profile,
    delete_medical_file_record,
    get_medical_files_for_owner,
    get_signed_file_ids_for_owner,
)

from file_payload import pack_file_payload, unpack_file_payload
from access_routes import access_bp
from grant_routes import grant_bp
from keys_routes import keys_bp
from request_routes import requests_bp
from sign_routes import sign_bp
from verify_routes import verify_bp
from storage import (
    delete_envelope,
    delete_envelope_set,
    read_envelope,
    write_envelope_set,
)
app = Flask(__name__)

secret_key = os.environ.get("SECRET_KEY")
if not secret_key:
    raise RuntimeError("SECRET_KEY is not configured in the environment.")

app.config["SECRET_KEY"] = secret_key
MASTER_KEY = load_master_key()
app.config["MASTER_KEY"] = MASTER_KEY

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

MAX_UPLOAD_FILE_SIZE = 25 * 1024 * 1024 
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_FILE_SIZE + 128 * 1024 

app.register_blueprint(keys_bp)
app.register_blueprint(requests_bp)
app.register_blueprint(grant_bp)
app.register_blueprint(access_bp)
app.register_blueprint(sign_bp)
app.register_blueprint(verify_bp)

@app.route("/")
def home():
    return redirect(url_for("login"))


USERNAME_PATTERN = re.compile(r"[a-z0-9_]{3,30}")

# scrypt N=2^17, r=8, p=1: OWASP Password Storage minimum (default Werkzeug only N=2^15)
PASSWORD_HASH_METHOD = "scrypt:131072:8:1"

PROFILE_FIELDS = (
    "name",
    "birth_date",
    "gender",
    "weight",
    "height",
    "phone",
    "emergency_contact",
    "allergies",
    "health_conditions",
    "routine_medication",
)


def today_jakarta():
    return datetime.now(ZoneInfo("Asia/Jakarta")).date()


def calculate_age(birth_date, today):
    return (
        today.year
        - birth_date.year
        - (
            (today.month, today.day)
            < (birth_date.month, birth_date.day)
        )
    )


def validate_profile(form, today):
    profile = {
        field: form.get(field, "").strip()
        for field in PROFILE_FIELDS
    }
    errors = {}
    age = None

    if not profile["name"]:
        errors["name"] = "Name is required."
    elif len(profile["name"]) > 100:
        errors["name"] = "Name must be at most 100 characters."

    birth_date_text = profile["birth_date"]

    if not birth_date_text:
        errors["birth_date"] = "Date of birth is required."
    elif not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", birth_date_text):
        errors["birth_date"] = "Date of birth must use the YYYY-MM-DD format."
    else:
        try:
            birth_date = date.fromisoformat(birth_date_text)
        except ValueError:
            errors["birth_date"] = "Date of birth is not valid."
        else:
            if birth_date > today:
                errors["birth_date"] = "Date of birth cannot be in the future."
            else:
                age = calculate_age(birth_date, today)

    if profile["gender"] not in {
        "perempuan",
        "laki-laki",
        "tidak disebutkan",
    }:
        errors["gender"] = "Choose one of the available gender options."

    for field, label in (
        ("weight", "Weight"),
        ("height", "Height"),
    ):
        value = profile[field]

        if not value:
            profile[field] = None
            continue

        # Bentuk angka desimal biasa, misalnya 60 atau 60.5.
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value):
            errors[field] = f"{label} must be a positive number."
            continue

        try:
            number = Decimal(value)
        except InvalidOperation:
            errors[field] = f"{label} is not valid."
        else:
            if not number.is_finite() or number <= 0:
                errors[field] = f"{label} must be a positive number."

    phone = profile["phone"]

    if not phone:
        errors["phone"] = "Phone number is required."
    elif not re.fullmatch(r"[0-9]{1,20}", phone):
        errors["phone"] = "Phone number must contain 1–20 digits."

    for field, label, max_length in (
        ("emergency_contact", "Emergency contact", 200),
        ("allergies", "Allergies", 1000),
        ("health_conditions", "Health conditions", 1000),
        ("routine_medication", "Routine medication", 1000),
    ):
        if len(profile[field]) > max_length:
            errors[field] = f"{label} must be at most {max_length} characters."
        elif not profile[field]:
            profile[field] = None

    return profile, errors, age

def read_upload_file(uploaded_file):
    file_bytes = uploaded_file.stream.read(MAX_UPLOAD_FILE_SIZE + 1)

    if len(file_bytes) > MAX_UPLOAD_FILE_SIZE:
        raise ValueError("Ukuran file maksimal 25 MiB.")

    if not file_bytes:
        raise ValueError("The file must not be empty.")

    return file_bytes

@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    username = ""

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    if request.method == "POST":
        submitted_token = request.form.get("csrf_token", "")

        if not hmac.compare_digest(
            submitted_token,
            session["csrf_token"],
        ):
            return "Invalid form. Reload the page and try again.", 400

        username = request.form.get("username", "")
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not USERNAME_PATTERN.fullmatch(username):
            error = (
                "Username must be 3–30 characters and may only "
                "contain lowercase letters, numbers, or underscores."
            )
        elif len(password) < 15:
            error = "Password minimal 15 karakter."
        elif password != confirm_password:
            error = "Password confirmation does not match."
        else:
            password_hash = generate_password_hash(
                password,
                method=PASSWORD_HASH_METHOD,
            )

            try:
                create_user(username, password_hash)
            except sqlite3.IntegrityError as exc:
                if exc.sqlite_errorcode == sqlite3.SQLITE_CONSTRAINT_UNIQUE:
                    error = "Username is already taken."
                else:
                    raise
            else:
                session["csrf_token"] = secrets.token_hex(32)
                return redirect(url_for("register", success="1"))

    return render_template(
        "register.html",
        error=error,
        username=username,
        success=request.args.get("success") == "1",
        csrf_token=session["csrf_token"],
    )

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    username = ""

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    if request.method == "POST":
        submitted_token = request.form.get("csrf_token", "")

        if not hmac.compare_digest(
            submitted_token,
            session["csrf_token"],
        ):
            return "Invalid form. Reload the page and try again.", 400

        username = request.form.get("username", "")
        password = request.form.get("password", "")

        if not username or not password:
            error = "Username and password are required."
        else:
            user = get_user_by_username(username)

            if user is None:
                error = "Username atau password salah."
            elif not check_password_hash(user["password_hash"], password):
                error = "Username atau password salah."
            else:
                session.clear()
                session["user_id"] = user["id"]

                return redirect(url_for("dashboard"))

    return render_template(
        "login.html",
        error=error,
        username=username,
        csrf_token=session["csrf_token"],
    )


@app.route("/dashboard")
def dashboard():
    user_id = session.get("user_id")

    if user_id is None:
        return redirect(url_for("login"))

    user = get_user_by_id(user_id)

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    return render_template(
        "dashboard.html",
        user=user,
        csrf_token=session["csrf_token"],
    )

@app.route("/logout", methods=["POST"])
def logout():
    submitted_token = request.form.get("csrf_token", "")
    expected_token = session.get("csrf_token")

    if (
        expected_token is None
        or not hmac.compare_digest(submitted_token, expected_token)
    ):
        return "Invalid form. Reload the page and try again.", 400

    session.clear()

    return redirect(url_for("login"))

def profile_context(user_id):
    return {
        "owner_id": user_id,
        "kind": "profile",
        "item_id": "profile",
    }


def encrypt_profile(profile, user_id):
    plaintext = json.dumps(
        profile,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")

    context = profile_context(user_id)

    return {
        algorithm: encrypt_blob(
            plaintext,
            MASTER_KEY,
            algorithm,
            context,
        )
        for algorithm in ALGORITHMS
    }



def decrypt_profile(envelopes, user_id):
    context = profile_context(user_id)

    plaintext = decrypt_blob(
        envelopes["aes_envelope"],
        MASTER_KEY,
        "AES",
        context,
    )

    profile = json.loads(plaintext.decode("utf-8"))

    if not isinstance(profile, dict):
        raise ValueError("The profile format is not valid.")

    return profile


@app.route("/profile", methods=["GET", "POST"])
def health_profile():
    user_id = session.get("user_id")

    if user_id is None:
        return redirect(url_for("login"))

    user = get_user_by_id(user_id)

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    errors = {}
    valid = False
    age = None
    today = today_jakarta()
    profile = None
    storage_error = False

    try:
        envelopes = get_health_profile_envelopes(user_id)
    except sqlite3.Error: 
        return "Profile data cannot be accessed. Please try again later.", 503

    if envelopes is not None:
        try:
            profile = decrypt_profile(envelopes, user_id)
            birth_date_text = profile.get("birth_date") or ""

            if birth_date_text:
                birth_date = date.fromisoformat(birth_date_text)
                age = calculate_age(birth_date, today)

        except (
            InvalidEnvelopeError,
            ValueError,
            UnicodeDecodeError,
            KeyError,
            TypeError,
        ):
            storage_error = True
            profile = None
            age = None

    if request.method == "POST":
        submitted_token = request.form.get("csrf_token", "")

        if not hmac.compare_digest(
            submitted_token.encode("utf-8"),
            session["csrf_token"].encode("utf-8"),
        ):
            return "Invalid form. Reload the page and try again.", 400

        if storage_error:
            response = app.make_response((
                "Profile data could not be verified. Please try again later.", 503
            ))
            response.headers["Cache-Control"] = "no-store"
            return response
        
        profile, errors, age = validate_profile(request.form, today)
        valid = not errors

        if valid:
            try:
                encrypted = encrypt_profile(profile, user_id)

                save_health_profile(
                    user_id,
                    encrypted["AES"],
                    encrypted["DES"],
                    encrypted["RC4"],
                )
            except (ValueError, TypeError, sqlite3.Error):
                storage_error = True
                valid = False
            else:
                return redirect(url_for("health_profile", saved="1"))

    response = app.make_response(
        render_template(
            "profile.html",
            errors=errors,
            valid=valid,
            age=age,
            today=today.isoformat(),
            csrf_token=session["csrf_token"],
            profile=profile or {},
            saved=request.args.get("saved") == "1",
            storage_error=storage_error,
        )
    )
    response.headers["Cache-Control"] = "no-store"
    return response

@app.route("/archives/upload", methods=["POST"])
def upload_archive():
    user_id = session.get("user_id")

    if user_id is None:
        return redirect(url_for("login"))

    try:
        user = get_user_by_id(user_id)
    except sqlite3.Error:
        return "Your account cannot be checked. Please try again later.", 503

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    expected_token = session.get("csrf_token")
    submitted_token = request.form.get("csrf_token", "")

    if (
        not isinstance(expected_token, str)
        or not hmac.compare_digest(
            submitted_token.encode("utf-8"),
            expected_token.encode("utf-8"),
        )
    ):
        return "Invalid form. Reload the page and try again.", 400

    category = request.form.get("category", "")
    uploaded_file = request.files.get("file")

    if category not in {"identity", "document", "video"}:
        return "The file category is not valid.", 400

    if uploaded_file is None or not uploaded_file.filename:
        return "Choose a file to upload.", 400

    try:
        file_bytes = read_upload_file(uploaded_file)

        metadata = {
            "filename": uploaded_file.filename,
            "mime": uploaded_file.mimetype or "application/octet-stream",
        }
        payload = pack_file_payload(metadata, file_bytes)

        file_id = str(uuid.uuid4())
        context = {
            "owner_id": user_id,
            "kind": "file",
            "item_id": file_id,
        }

        envelopes = {
            algorithm: encrypt_blob(
                payload,
                MASTER_KEY,
                algorithm,
                context,
            )
            for algorithm in ALGORITHMS
        }
    except ValueError:
        return "The file is not valid or exceeds the size limit.", 400

    try:
        storage_names = write_envelope_set(envelopes)
    except (OSError, ValueError, TypeError):
        return "The file cannot be saved. Please try again later.", 503

    try:
        create_medical_file(
            file_id,
            user_id,
            category,
            storage_names["AES"],
            storage_names["DES"],
            storage_names["RC4"],
        )
    except (sqlite3.Error, ValueError, TypeError):
        # Coba hapus setiap salinan yang sudah ditulis.
        for storage_name in storage_names.values():
            try:
                delete_envelope(storage_name)
            except (OSError, ValueError):
                app.logger.error(
                    "Failed to clean up archive files after a failed save."
                )

        return "The file cannot be saved. Please try again later.", 503

    return "File uploaded successfully.", 201

@app.route("/archives/<file_id>/download", methods=["GET"])
def download_archive(file_id):
    user_id = session.get("user_id")

    if user_id is None:
        return redirect(url_for("login"))

    try:
        user = get_user_by_id(user_id)
    except sqlite3.Error:
        return "Your account cannot be checked. Please try again later.", 503

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    algorithm = request.args.get("algorithm", "AES")

    storage_columns = {
        "AES": "aes_storage_name",
        "DES": "des_storage_name",
        "RC4": "rc4_storage_name",
    }

    if algorithm not in storage_columns:
        return "The algorithm is not valid.", 400

    try:
        record = get_medical_file(file_id, user_id)
    except sqlite3.Error:
        return "The archive cannot be accessed. Please try again later.", 503

    if record is None:
        return "Archive not found.", 404

    context = {
        "owner_id": user_id,
        "kind": "file",
        "item_id": record["id"],
    }

    try:
        envelope = read_envelope(record[storage_columns[algorithm]])

        payload = decrypt_blob(
            envelope,
            MASTER_KEY,
            algorithm,
            context,
        )

        metadata, file_bytes = unpack_file_payload(payload)

        response = send_file(
            io.BytesIO(file_bytes),
            mimetype="application/octet-stream",
            as_attachment=True,
            download_name=metadata["filename"],
        )
    except (OSError, InvalidEnvelopeError, ValueError, TypeError, KeyError):
        return "The file cannot be opened or verified.", 503

    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response

@app.route("/archives", methods=["GET"])
def list_archives():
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
        return "The archive list cannot be accessed.", 503

    archives = [
        {
            "id": record["id"],
            "category": record["category"],
            "created_at": record["created_at"],
            "signed": record["id"] in signed_ids,
        }
        for record in records
    ]

    response = jsonify({"archives": archives})
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/archives/<file_id>/delete", methods=["POST"])
def delete_archive(file_id):
    user_id = session.get("user_id")

    if user_id is None:
        return redirect(url_for("login"))

    try:
        user = get_user_by_id(user_id)
    except sqlite3.Error:
        return "Your account cannot be checked. Please try again later.", 503

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    expected_token = session.get("csrf_token")
    submitted_token = request.form.get("csrf_token", "")

    if (
        not isinstance(expected_token, str)
        or not hmac.compare_digest(
            submitted_token.encode("utf-8"),
            expected_token.encode("utf-8"),
        )
    ):
        return "Invalid form. Reload the page and try again.", 400

    try:
        record = get_medical_file(file_id, user_id)
    except sqlite3.Error:
        return "The archive cannot be accessed. Please try again later.", 503

    if record is None:
        return "Archive not found.", 404

    # Hapus semua salinan sebelum menghapus catatan database.
    try:
        for column in (
            "aes_storage_name",
            "des_storage_name",
            "rc4_storage_name",
        ):
            delete_envelope(record[column])
    except (OSError, ValueError):
        app.logger.error("Failed to delete archive copies.")
        return "The archive could not be deleted. Please try again later.", 503

    try:
        deleted = delete_medical_file_record(file_id, user_id)
    except sqlite3.Error:
        return "The archive record could not be deleted. Please try again later.", 503

    if not deleted:
        return "Archive not found.", 404

    return "Archive deleted successfully.", 200

if __name__ == "__main__":
    app.run()