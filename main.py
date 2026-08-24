import os
import uuid
import json
import secrets
import bcrypt
import resend
import hashlib
import traceback
import asyncio
from datetime import datetime, timezone, timedelta
from typing import Dict, List

from fastapi import FastAPI, HTTPException, status, File, Form, UploadFile, WebSocket, WebSocketDisconnect, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles  
from pydantic import BaseModel, Field, EmailStr
from contextlib import asynccontextmanager
from bson import ObjectId
from pymongo import MongoClient
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
DB_NAME = os.getenv("DB_NAME", "gym_db")
RESEND_API_KEY = os.getenv("RESEND_API_KEY")
SENDER_EMAIL = os.getenv("SENDER_EMAIL", "")
ADMIN_ID = os.getenv("ADMIN_ID", "")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
OTP_EXPIRY_MINUTES = 10

if RESEND_API_KEY:
    resend.api_key = RESEND_API_KEY

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

# Global variables for database
client: MongoClient = None
db = None

PASSWORD_HASH_ITERATIONS = 600_000


def compare_strings(val1: str, val2: str) -> bool:
    """Constant-time string comparison."""
    if len(val1) != len(val2):
        return False
    result = 0
    for x, y in zip(val1.encode("utf-8"), val2.encode("utf-8")):
        result |= x ^ y
    return result == 0


def hash_password(password: str) -> str:
    """Create a password hash without bcrypt's 72-byte input limit."""
    password_bytes = password.encode("utf-8")
    salt = os.urandom(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password_bytes,
        salt,
        PASSWORD_HASH_ITERATIONS,
    )
    return (
        f"pbkdf2_sha256${PASSWORD_HASH_ITERATIONS}$"
        f"{salt.hex()}${password_hash.hex()}"
    )


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        if hashed_password.startswith(("$2a$", "$2b$", "$2y$")):
            password_bytes = plain_password.encode("utf-8")
            password_bytes = password_bytes[:72]  # Truncate to 72 bytes for bcrypt
            return bcrypt.checkpw(
                password_bytes, hashed_password.encode("utf-8")
            )

        scheme, iterations, salt_hex, expected_hash = hashed_password.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            plain_password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iterations),
        ).hex()
        return compare_strings(password_hash, expected_hash)
    except Exception:
        return False


def generate_otp() -> str:
    """Generate a cryptographically secure 6-digit OTP."""
    return f"{secrets.randbelow(900000) + 100000:06d}"



def _utc_now():
    return datetime.now(timezone.utc)


def _as_utc(value):
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def sync_expired_payment_status():
    """Expire paid memberships whose 30-day window has ended."""
    if db is None:
        return 0
    now = _utc_now()
    result = db.users.update_many(
        {
            "payment_status": "paid",
            "payment_expires_at": {"$lte": now},
        },
        {
            "$set": {
                "payment_status": "unpaid",
                "payment_expires_at": None,
            }
        },
    )
    return result.modified_count


def require_admin(request: Request):
    """Validate the admin credentials sent by the admin UI for protected actions."""
    admin_id = request.headers.get("X-Admin-ID", "").strip()
    admin_password = request.headers.get("X-Admin-Password", "")
    if not ADMIN_ID or not ADMIN_PASSWORD:
        raise HTTPException(status_code=500, detail="Admin credentials are not configured.")
    if not compare_strings(admin_id, ADMIN_ID) or not compare_strings(admin_password, ADMIN_PASSWORD):
        raise HTTPException(status_code=403, detail="Admin authentication required.")
    return True


async def payment_expiry_worker():
    while True:
        try:
            sync_expired_payment_status()
        except Exception as exc:
            print(f"Payment expiry worker error: {exc}")
        await asyncio.sleep(60)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global client, db
    try:
        client = MongoClient(
            MONGO_URI,
            serverSelectionTimeoutMS=5000,
            connectTimeoutMS=5000
        )
        db = client[DB_NAME]
        
        # Test connection
        db.command("ping")
        
        # Create indexes
        def ensure_unique_index(collection, field):
            for index_name, index in collection.index_information().items():
                if index.get("key") == [(field, 1)] and not index.get("unique", False):
                    collection.drop_index(index_name)
            collection.create_index(field, unique=True)

        db.users.create_index("username", unique=True)
        ensure_unique_index(db.users, "email")
        ensure_unique_index(db.otps, "email")
        db.products.create_index("name")
        db.payments.create_index("username")
        db.profiles.create_index("username", unique=True)
        print(f"✓ Connected to MongoDB database: {DB_NAME}")
    except Exception as exc:
        client = None
        db = None
        print(f"✗ MongoDB connection error: {exc}")
        raise RuntimeError("MongoDB connection failed. Check MONGO_URI and MongoDB Atlas network access.") from exc

    expiry_task = asyncio.create_task(payment_expiry_worker())
    try:
        yield
    finally:
        expiry_task.cancel()
        try:
            await expiry_task
        except asyncio.CancelledError:
            pass
        if client:
            client.close()
            print("✓ MongoDB connection closed.")


app = FastAPI(title="MAX FITNESS GYM Management", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/uploads", StaticFiles(directory=UPLOAD_DIR), name="uploads")



def _get_static_file(filename: str):
    target = os.path.join(BASE_DIR, filename)
    if not os.path.exists(target):
        raise HTTPException(status_code=404, detail=f"{filename} not found.")
    return FileResponse(target)


@app.get("/")
async def read_root():
    return _get_static_file("dashboard.html")


@app.get("/dashboard.html")
async def serve_dashboard():
    return _get_static_file("dashboard.html")


@app.get("/signin.html")
async def serve_signin():
    return _get_static_file("signin.html")


@app.get("/registration.html")
async def serve_registration():
    return _get_static_file("registration.html")


@app.get("/forgot.html")
async def serve_forgot():
    return _get_static_file("forgot.html")


@app.get("/admin.html")
async def serve_admin():
    return _get_static_file("admin.html")


@app.get("/member-dashboard.html")
async def serve_member_dashboard():
    return _get_static_file("member-dashboard.html")


@app.get("/profile.html")
async def serve_profile():
    return _get_static_file("profile.html")


@app.get("/payment.html")
async def serve_payment_page():
    return _get_static_file("payment.html")


@app.get("/products.html")
async def serve_products_page():
    return _get_static_file("products.html")


@app.get("/users_catalog.html")
async def serve_users_catalog_page():
    return _get_static_file("users_catalog.html")


@app.get("/admin_verification.html")
async def serve_admin_verification_page():
    return _get_static_file("admin_verification.html")


async def send_otp_email(to_email: str, otp: str):
    if not RESEND_API_KEY or not SENDER_EMAIL:
        raise HTTPException(
            status_code=500,
            detail="Resend is not configured. Set RESEND_API_KEY and SENDER_EMAIL.",
        )

    def _send():
        resend.api_key = RESEND_API_KEY
        resend.Emails.send(
            {
                "from": SENDER_EMAIL,
                "to": [to_email],
                "subject": "MAX FITNESS GYM Verification Code",
                "html": f"""
                    <div style="font-family: Arial, sans-serif; background: #0f172a; color: #e2e8f0; padding: 30px; border-radius: 12px;">
                        <h2 style="color: #a5b4fc;">Welcome to MAX FITNESS</h2>
                        <p>Your OTP is:</p>
                        <h1 style="letter-spacing: 6px; color: #c4b5fd;">{otp}</h1>
                        <p>This code is valid for {OTP_EXPIRY_MINUTES} minutes.</p>
                    </div>
                """,
            }
        )

    try:
        await asyncio.to_thread(_send)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to send OTP: {str(exc)}")


async def save_uploaded_file(file: UploadFile, folder: str) -> str:
    filename = file.filename or ""
    file_extension = ""
    if "." in filename:
        ext = filename.rsplit(".", 1)[-1].lower()
        ext_clean = "".join(c for c in ext if c.isalnum())
        if ext_clean:
            file_extension = f".{ext_clean}"

    unique_name = f"{uuid.uuid4().hex}{file_extension}"
    target_dir = os.path.join(UPLOAD_DIR, folder)
    os.makedirs(target_dir, exist_ok=True)

    file_path = os.path.join(target_dir, unique_name)
    try:
        with open(file_path, "wb") as destination:
            while chunk := await file.read(1024 * 1024):
                destination.write(chunk)
    finally:
        await file.close()

    return f"/uploads/{folder}/{unique_name}"


def verify_otp(email: str, input_otp: str):
    otp_record = db.otps.find_one({"email": email})
    if not otp_record:
        raise HTTPException(status_code=400, detail="OTP not requested or expired.")

    now = datetime.now(timezone.utc)
    record_expiry = otp_record.get("expires_at")
    if record_expiry is None:
        raise HTTPException(status_code=400, detail="OTP expired. Please request a new one.")
    if record_expiry.tzinfo is None:
        record_expiry = record_expiry.replace(tzinfo=timezone.utc)

    if now > record_expiry:
        raise HTTPException(status_code=400, detail="OTP has expired. Please request a new one.")

    stored_otp = str(otp_record.get("otp", ""))
    submitted_otp = input_otp.strip()
    if not compare_strings(stored_otp, submitted_otp):
        raise HTTPException(status_code=400, detail="Invalid OTP code.")


class SendOTPRequest(BaseModel):
    email: EmailStr


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=1)
    email: EmailStr
    otp: str
    password: str
    confirm_password: str


class SignInRequest(BaseModel):
    username: str
    password: str


class AdminLoginRequest(BaseModel):
    admin_id: str
    password: str


class ForgotPasswordRequest(BaseModel):
    email: EmailStr
    otp: str
    new_password: str


@app.get("/health")
async def health_check():
    if db is None:
        return {"status": "error", "database": DB_NAME, "db_status": "disconnected"}
    try:
        db.command("ping")
        return {"status": "ok", "database": DB_NAME, "db_status": "connected"}
    except Exception as exc:
        return {"status": "error", "database": DB_NAME, "db_status": "disconnected", "detail": str(exc)}


@app.post("/api/send-otp")
async def request_otp(payload: SendOTPRequest):
    try:
        if db is None:
            raise HTTPException(status_code=500, detail="Database connection not initialized.")

        email = str(payload.email).lower().strip()
        otp = generate_otp()
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=OTP_EXPIRY_MINUTES)

        db.otps.update_one(
            {"email": email},
            {
                "$set": {
                    "email": email,
                    "otp": otp,
                    "expires_at": expires_at,
                    "created_at": datetime.now(timezone.utc),
                }
            },
            upsert=True,
        )

        try:
            await send_otp_email(email, otp)
        except Exception:
            db.otps.delete_one({"email": email, "otp": otp})
            raise
        print(f"OTP sent to {email}: {otp}")
        return {"message": f"OTP sent successfully. It is valid for {OTP_EXPIRY_MINUTES} minutes."}

    except HTTPException:
        raise
    except Exception as e:
        print(f"Send OTP error: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Failed to send OTP: {str(e)}")


@app.post("/api/register")
async def register_user(payload: RegisterRequest):
    try:
        if db is None:
            raise HTTPException(status_code=500, detail="Database connection not initialized.")

        username = payload.username.strip()
        email = str(payload.email).lower().strip()

        if not username or not email:
            raise HTTPException(status_code=400, detail="Username and email are required.")

        if payload.password != payload.confirm_password:
            raise HTTPException(status_code=400, detail="Password and confirm password do not match.")

        existing_user = db.users.find_one({"$or": [{"username": username}, {"email": email}]})
        if existing_user:
            raise HTTPException(status_code=400, detail="Username or email already registered.")

        verify_otp(email, payload.otp)

        now = datetime.now(timezone.utc)
        new_user = {
            "username": username,
            "email": email,
            "password": hash_password(payload.password),
            "role": "user",
            "payment_status": "unpaid",
            "payment_expires_at": None,
            "created_at": now,
        }

        result = db.users.insert_one(new_user)
        print(f"User registered successfully: {username} (ID: {result.inserted_id})")
        
        db.otps.delete_one({"email": email})
        return {"message": "Registration successful! You can now sign in."}

    except HTTPException:
        raise
    except Exception as e:
        print(f"Registration error: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Registration failed: {str(e)}")


@app.post("/api/signin")
async def signin(payload: SignInRequest):
    try:
        if db is None:
            raise HTTPException(status_code=500, detail="Database connection not initialized.")

        login_value = payload.username.strip()
        user = db.users.find_one({
            "$or": [
                {"username": login_value},
                {"email": login_value.lower()},
            ]
        })
        if not user or not verify_password(payload.password, user["password"]):
            raise HTTPException(status_code=401, detail="Invalid username or password.")

        sync_expired_payment_status()
        user = db.users.find_one({"_id": user["_id"]}) or user
        print(f"User signed in: {login_value}")
        return {
            "message": "Sign-in successful!",
            "user": {
                "username": user["username"],
                "email": user["email"],
                "role": user.get("role", "user"),
                "payment_status": user.get("payment_status", "unpaid"),
                "payment_expires_at": user.get("payment_expires_at"),
            },
        }

    except HTTPException:
        raise
    except Exception as e:
        print(f"Sign in error: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Sign in failed: {str(e)}")


@app.post("/api/admin-login")
async def admin_login(payload: AdminLoginRequest):
    if not ADMIN_ID or not ADMIN_PASSWORD:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Admin credentials not configured on the server."
        )

    is_id_correct = compare_strings(payload.admin_id.strip(), ADMIN_ID)
    is_pw_correct = compare_strings(payload.password, ADMIN_PASSWORD)

    if is_id_correct and is_pw_correct:
        return {
            "message": "Admin login successful!",
            "admin": {"admin_id": payload.admin_id, "role": "admin"},
        }
    raise HTTPException(status_code=401, detail="Invalid admin ID or password.")


@app.post("/api/forgot-password")
async def forgot_password(payload: ForgotPasswordRequest):
    try:
        if db is None:
            raise HTTPException(status_code=500, detail="Database connection not initialized.")

        email = str(payload.email).lower().strip()
        user = db.users.find_one({"email": email})
        if not user:
            raise HTTPException(status_code=404, detail="No user found with this email.")

        verify_otp(email, payload.otp)

        db.users.update_one({"email": email}, {"$set": {"password": hash_password(payload.new_password)}})
        db.otps.delete_one({"email": email})
        
        print(f"Password reset for user: {email}")
        return {"message": "Password updated successfully! You can now sign in."}

    except HTTPException:
        raise
    except Exception as e:
        print(f"Forgot password error: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Password reset failed: {str(e)}")


@app.post("/api/profile-upload")
async def upload_profile(
    username: str = Form(...),
    full_name: str = Form(...),
    phone: str = Form(...),
    profile_image: UploadFile = File(...),
):
    try:
        if db is None:
            raise HTTPException(status_code=500, detail="Database connection not initialized.")

        clean_username = username.strip()
        user = db.users.find_one({"username": clean_username})
        if not user:
            raise HTTPException(status_code=404, detail="User not found.")

        image_url = await save_uploaded_file(profile_image, "profiles")
        now = datetime.now(timezone.utc)

        db.profiles.update_one(
            {"username": clean_username},
            {
                "$set": {
                    "username": clean_username,
                    "full_name": full_name.strip(),
                    "phone": phone.strip(),
                    "profile_image": image_url,
                    "profile_status": "completed" if full_name.strip() and phone.strip() and image_url else "incomplete",
                    "updated_at": now,
                }
            },
            upsert=True,
        )
        
        profile_completed = bool(full_name.strip() and phone.strip() and image_url)
        print(f"Profile uploaded for user: {clean_username} (status={"completed" if profile_completed else "incomplete"})")
        return {
            "message": "Profile submitted successfully.",
            "image_url": image_url,
            "profile_status": "completed" if profile_completed else "incomplete",
        }

    except HTTPException:
        raise
    except Exception as e:
        print(f"Profile upload error: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Profile upload failed: {str(e)}")


@app.get("/api/profile/{username}")
async def get_profile(username: str):
    try:
        if db is None:
            raise HTTPException(status_code=500, detail="Database connection not initialized.")
        
        profile = db.profiles.find_one({"username": username.strip()})
        if not profile:
            return {"profile": None}
        profile["profile_status"] = (
            "completed"
            if profile.get("full_name", "").strip()
            and profile.get("phone", "").strip()
            and profile.get("profile_image")
            else "incomplete"
        )
        profile["_id"] = str(profile["_id"])
        return {"profile": profile}
    
    except HTTPException:
        raise
    except Exception as e:
        print(f"Get profile error: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Failed to fetch profile: {str(e)}")


@app.post("/api/payment-submit")
async def submit_payment(
    username: str = Form(...),
    amount: float = Form(...),
    payment_method: str = Form(...),
    payment_image: UploadFile = File(...),
):
    try:
        if db is None:
            raise HTTPException(status_code=500, detail="Database connection not initialized.")
        if amount <= 0:
            raise HTTPException(status_code=400, detail="Payment amount must be greater than zero.")

        clean_username = username.strip()
        user = db.users.find_one({"username": clean_username})
        if not user:
            raise HTTPException(status_code=404, detail="User not found.")

        image_url = await save_uploaded_file(payment_image, "payments")
        now = _utc_now()

        payment_doc = {
            "username": clean_username,
            "amount": amount,
            "payment_method": payment_method.strip(),
            "payment_image": image_url,
            "status": "unverified",
            "verified": False,
            "submitted_at": now,
            "verified_at": None,
            "expires_at": None,
        }
        result = db.payments.insert_one(payment_doc)

        # Keep the user's membership state explicitly unpaid until an admin verifies it.
        db.users.update_one(
            {"_id": user["_id"]},
            {"$set": {"payment_status": "unpaid", "payment_expires_at": None}},
        )

        print(f"Payment submitted by {clean_username}: {amount} via {payment_method} (ID: {result.inserted_id})")
        return {
            "message": "Payment submitted. Please wait for admin verification.",
            "status": "unverified",
            "payment_id": str(result.inserted_id),
        }

    except HTTPException:
        raise
    except Exception as e:
        print(f"Payment submit error: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Payment submission failed: {str(e)}")


@app.get("/api/payments")
async def get_payments(request: Request):
    require_admin(request)
    try:
        if db is None:
            raise HTTPException(status_code=500, detail="Database connection not initialized.")

        sync_expired_payment_status()
        payments = []
        for payment in db.payments.find({}).sort("submitted_at", -1):
            payment["_id"] = str(payment["_id"])
            payments.append(payment)
        return {"payments": payments}

    except HTTPException:
        raise
    except Exception as e:
        print(f"Get payments error: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Failed to fetch payments: {str(e)}")


@app.post("/api/payments/{payment_id}/verify")
async def verify_payment(payment_id: str, request: Request):
    require_admin(request)
    try:
        if db is None:
            raise HTTPException(status_code=500, detail="Database connection not initialized.")
        if not ObjectId.is_valid(payment_id):
            raise HTTPException(status_code=400, detail="Invalid payment ID format.")

        payment = db.payments.find_one({"_id": ObjectId(payment_id)})
        if not payment:
            raise HTTPException(status_code=404, detail="Payment not found.")

        now = _utc_now()
        expires_at = now + timedelta(days=30)

        payment_update = {
            "status": "verified",
            "verified": True,
            "verified_at": now,
            "expires_at": expires_at,
        }
        result = db.payments.update_one(
            {"_id": ObjectId(payment_id)},
            {"$set": payment_update},
        )
        if result.matched_count == 0:
            raise HTTPException(status_code=404, detail="Payment not found.")

        user_result = db.users.update_one(
            {"username": payment["username"]},
            {
                "$set": {
                    "payment_status": "paid",
                    "payment_expires_at": expires_at,
                }
            },
        )
        if user_result.matched_count == 0:
            raise HTTPException(status_code=404, detail="User linked to payment not found.")

        print(f"Payment verified: {payment_id} for {payment['username']} until {expires_at.isoformat()}")
        return {
            "message": "Payment verified. Membership is paid for 30 days.",
            "payment_status": "paid",
            "payment_expires_at": expires_at,
        }

    except HTTPException:
        raise
    except Exception as e:
        print(f"Payment verification error: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Verification failed: {str(e)}")


@app.get("/api/payment-status/{username}")
async def payment_status(username: str):
    """Return membership payment status directly from the payments collection.

    The dashboard must use the payment record that an admin actually verified,
    rather than copying a potentially stale payment_status value from users.
    """
    try:
        if db is None:
            raise HTTPException(status_code=500, detail="Database connection not initialized.")

        clean_username = username.strip()
        if not clean_username:
            raise HTTPException(status_code=400, detail="Username is required.")

        now = _utc_now()
        payment = db.payments.find_one(
            {"username": clean_username},
            sort=[("submitted_at", -1)],
        )

        # Only an admin-verified payment is considered paid.
        if not payment:
            return {
                "username": clean_username,
                "payment_status": "unpaid",
                "payment_expires_at": None,
                "verified": False,
            }

        expires_at = _as_utc(payment.get("expires_at"))
        verified = bool(payment.get("verified") is True or payment.get("status") == "verified")
        active = verified and expires_at is not None and expires_at > now

        return {
            "username": clean_username,
            "payment_status": "paid" if active else "unpaid",
            "payment_expires_at": expires_at if active else None,
            "verified": verified,
            "payment_id": str(payment.get("_id")),
        }
    except HTTPException:
        raise
    except Exception as e:
        print(f"Payment status error: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Failed to fetch payment status: {str(e)}")



@app.delete("/api/products/{product_id}")
async def delete_product(product_id: str, request: Request):
    require_admin(request)
    if db is None:
        raise HTTPException(status_code=500, detail="Database not connected.")
    try:
        oid = ObjectId(product_id)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid product ID.")
    product = db.products.find_one({"_id": oid})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found.")
    result = db.products.delete_one({"_id": oid})
    if result.deleted_count != 1:
        raise HTTPException(status_code=500, detail="Product could not be deleted.")
    image_path = product.get("image_url") or product.get("image")
    if image_path and str(image_path).startswith("/uploads/"):
        try:
            old_file = os.path.join(BASE_DIR, str(image_path).lstrip("/").replace("/", os.sep))
            if os.path.isfile(old_file):
                os.remove(old_file)
        except Exception:
            pass
    return {"message": "Product deleted successfully.", "product_id": product_id}

@app.get("/api/products")
async def list_products():
    try:
        if db is None:
            raise HTTPException(status_code=500, detail="Database connection not initialized.")

        products = []
        for product in db.products.find({}).sort("updated_at", -1):
            product["_id"] = str(product["_id"])
            products.append(product)
        return {"products": products}

    except HTTPException:
        raise
    except Exception as e:
        print(f"List products error: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Failed to fetch products: {str(e)}")


@app.post("/api/products")
async def add_or_update_product(
    request: Request,
    product_name: str = Form(...),
    price: float = Form(...),
    product_id: str = Form(default=""),
    product_image: UploadFile = File(default=None),
):
    try:
        require_admin(request)
        if db is None:
            raise HTTPException(status_code=500, detail="Database connection not initialized.")

        if price <= 0:
            raise HTTPException(status_code=400, detail="Product price must be greater than zero.")

        clean_name = product_name.strip()
        now = datetime.now(timezone.utc)

        if product_id and product_id.strip():
            clean_product_id = product_id.strip()
            if not ObjectId.is_valid(clean_product_id):
                raise HTTPException(status_code=400, detail="Invalid product ID format.")

            existing = db.products.find_one({"_id": ObjectId(clean_product_id)})
            if not existing:
                raise HTTPException(status_code=404, detail="Product not found.")
            
            image_url = existing.get("image_url")
            if product_image is not None and product_image.filename:
                image_url = await save_uploaded_file(product_image, "products")

            db.products.update_one(
                {"_id": ObjectId(clean_product_id)},
                {"$set": {"name": clean_name, "price": price, "image_url": image_url, "updated_at": now}},
            )
            print(f"Product updated: {clean_product_id}")
            return {"message": "Product updated successfully.", "image_url": image_url}

        if product_image is None or not product_image.filename:
            raise HTTPException(status_code=400, detail="Product image is required.")

        image_url = await save_uploaded_file(product_image, "products")
        result = db.products.insert_one({
            "name": clean_name,
            "price": price,
            "image_url": image_url,
            "created_at": now,
            "updated_at": now,
        })
        
        print(f"Product added: {clean_name} (ID: {result.inserted_id})")
        return {"message": "Product added successfully.", "image_url": image_url}

    except HTTPException:
        raise
    except Exception as e:
        print(f"Add/update product error: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Product operation failed: {str(e)}")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="0.0.0.0", port=int(os.getenv("PORT", "8000")))