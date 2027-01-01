import hashlib
import io
import os
import json
import math
import secrets
import string
from datetime import datetime, timezone
from typing import Optional

import numpy as np
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi import Request
from PIL import Image, UnidentifiedImageError
from sqlalchemy import DateTime, Integer, LargeBinary, String, Text, create_engine, desc, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

# -----------------------------
# Configuration
# -----------------------------
MAX_UPLOAD_BYTES = 8 * 1024 * 1024
MAX_IMAGE_PIXELS = 25_000_000
MOD = 256
K = np.array([[3, 2], [5, 7]], dtype=np.int64)
K_INV = np.array([[7, -2], [-5, 3]], dtype=np.int64) * pow(11, -1, MOD) % MOD

database_url = os.getenv("DATABASE_URL", "sqlite:///./mathguard.db")
if database_url.startswith("postgres://"):
    database_url = database_url.replace("postgres://", "postgresql+psycopg://", 1)
elif database_url.startswith("postgresql://") and "+psycopg" not in database_url:
    database_url = database_url.replace("postgresql://", "postgresql+psycopg://", 1)

connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
engine = create_engine(database_url, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Base(DeclarativeBase):
    pass


class RegistryRecord(Base):
    __tablename__ = "registry_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(24), unique=True, index=True)
    kind: Mapped[str] = mapped_column(String(24), index=True)
    title: Mapped[str] = mapped_column(String(180))
    owner: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    issue_date: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    protected_image: Mapped[Optional[bytes]] = mapped_column(LargeBinary, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


Base.metadata.create_all(bind=engine)

app = FastAPI(title="MathGuard", description="Digital Copyright Protection and Verification")
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")


# -----------------------------
# Shared helpers
# -----------------------------
def make_code(prefix: str) -> str:
    alphabet = string.ascii_uppercase + string.digits
    return prefix + "-" + "".join(secrets.choice(alphabet) for _ in range(10))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


async def read_upload(upload: UploadFile) -> bytes:
    data = await upload.read(MAX_UPLOAD_BYTES + 1)
    if not data:
        raise HTTPException(400, "กรุณาเลือกไฟล์ก่อน")
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "ไฟล์มีขนาดเกิน 8 MB")
    return data


def hill_encrypt(message: str) -> bytes:
    raw = message.encode("utf-8")
    padded = raw + (b"\x00" if len(raw) % 2 else b"")
    result = bytearray()
    for i in range(0, len(padded), 2):
        p = np.array([padded[i], padded[i + 1]], dtype=np.int64)
        c = (K @ p) % MOD
        result.extend(c.astype(np.uint8).tobytes())
    return bytes(result)


def hill_decrypt(cipher: bytes, original_length: int) -> str:
    if len(cipher) % 2:
        raise ValueError("ข้อมูลเข้ารหัสไม่สมบูรณ์")
    result = bytearray()
    for i in range(0, len(cipher), 2):
        c = np.array([cipher[i], cipher[i + 1]], dtype=np.int64)
        p = (K_INV @ c) % MOD
        result.extend(p.astype(np.uint8).tobytes())
    return bytes(result[:original_length]).decode("utf-8")


def image_quality(original_bytes: bytes, protected_bytes: bytes) -> tuple[float, float]:
    with Image.open(io.BytesIO(original_bytes)) as a, Image.open(io.BytesIO(protected_bytes)) as b:
        x = np.asarray(a.convert("RGB"), dtype=np.float64)
        y = np.asarray(b.convert("RGB"), dtype=np.float64)
    if x.shape != y.shape:
        raise ValueError("ภาพมีขนาดไม่ตรงกัน")
    mse = float(np.mean((x - y) ** 2))
    psnr = float("inf") if mse == 0 else 10 * math.log10((255 ** 2) / mse)
    return mse, psnr


def embed_lsb(image_bytes: bytes, message: str) -> bytes:
    try:
        with Image.open(io.BytesIO(image_bytes)) as source:
            if source.width * source.height > MAX_IMAGE_PIXELS:
                raise HTTPException(413, "ภาพมีขนาดพิกเซลมากเกินไป")
            image = source.convert("RGB")
    except (UnidentifiedImageError, OSError):
        raise HTTPException(400, "ไฟล์นี้ไม่ใช่ภาพที่รองรับ")

    raw = message.encode("utf-8")
    cipher = hill_encrypt(message)
    payload = len(raw).to_bytes(4, "big") + cipher
    bits = np.unpackbits(np.frombuffer(payload, dtype=np.uint8))

    array = np.asarray(image).copy()
    flat = array.reshape(-1)
    if len(bits) > len(flat):
        raise HTTPException(
            400,
            "ภาพมีพื้นที่ไม่เพียงพอสำหรับซ่อนข้อมูล กรุณาเลือกภาพที่มีขนาดใหญ่ขึ้นหรือใช้ข้อมูลสั้นลง"
        )

    flat[:len(bits)] = (flat[:len(bits)] & 0xFE) | bits
    output = io.BytesIO()
    Image.fromarray(array, mode="RGB").save(output, format="PNG", optimize=True)
    return output.getvalue()


def extract_lsb(image_bytes: bytes) -> str:
    try:
        with Image.open(io.BytesIO(image_bytes)) as source:
            if source.width * source.height > MAX_IMAGE_PIXELS:
                raise ValueError("ภาพมีขนาดพิกเซลมากเกินไป")
            array = np.asarray(source.convert("RGB"))
    except (UnidentifiedImageError, OSError):
        raise ValueError("ไม่สามารถอ่านภาพได้")

    flat = array.reshape(-1)
    if len(flat) < 32:
        raise ValueError("ภาพมีขนาดไม่เพียงพอ")

    header = np.packbits((flat[:32] & 1).astype(np.uint8)).tobytes()
    original_length = int.from_bytes(header, "big")
    cipher_length = original_length + (original_length % 2)
    total_bits = 32 + cipher_length * 8

    # Prevent malformed headers from requesting unreasonable extraction.
    if original_length > 2_000_000 or total_bits > len(flat):
        raise ValueError("ไม่พบข้อมูลลิขสิทธิ์ที่สมบูรณ์ในภาพ")

    cipher_bits = (flat[32:total_bits] & 1).astype(np.uint8)
    cipher = np.packbits(cipher_bits).tobytes()
    return hill_decrypt(cipher, original_length)


def safe_public_record(record: RegistryRecord) -> dict:
    # Do not expose personal student data. This app stores no student holder name.
    return {
        "code": record.code,
        "kind": record.kind,
        "title": record.title,
        "issue_date": record.issue_date,
        "created_at": record.created_at.isoformat() if record.created_at else None,
        "sha256": record.sha256,
    }


# -----------------------------
# Pages
# -----------------------------
@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    with SessionLocal() as db:
        recent = db.scalars(select(RegistryRecord).order_by(desc(RegistryRecord.id)).limit(8)).all()
    return templates.TemplateResponse(
        "index.html",
        {"request": request, "recent": [safe_public_record(r) for r in recent]}
    )


@app.get("/health")
def health():
    return {"status": "ok", "service": "MathGuard"}


@app.get("/api/registry")
def public_registry(limit: int = 30):
    limit = max(1, min(limit, 100))
    with SessionLocal() as db:
        records = db.scalars(select(RegistryRecord).order_by(desc(RegistryRecord.id)).limit(limit)).all()
    return {"records": [safe_public_record(r) for r in records]}


# -----------------------------
# Image registration and verification
# -----------------------------
@app.post("/api/register/image")
async def register_image(
    title: str = Form(...),
    owner: str = Form(...),
    issue_date: str = Form(...),
    file: UploadFile = File(...)
):
    title, owner, issue_date = title.strip(), owner.strip(), issue_date.strip()
    if not title or not owner or not issue_date:
        raise HTTPException(400, "กรุณากรอกข้อมูลให้ครบ")
    if len(title) > 180 or len(owner) > 120:
        raise HTTPException(400, "ข้อความยาวเกินกำหนด")

    original = await read_upload(file)
    metadata = json.dumps({"system": "MathGuard", "owner": owner, "title": title, "date": issue_date}, ensure_ascii=False)
    protected = embed_lsb(original, metadata)
    mse, psnr = image_quality(original, protected)
    digest = sha256_bytes(protected)
    code = make_code("IMG")

    with SessionLocal() as db:
        record = RegistryRecord(
            code=code, kind="image", title=title, owner=owner,
            issue_date=issue_date, sha256=digest, protected_image=protected
        )
        db.add(record)
        db.commit()

    return {
        "success": True,
        "message": "ลงทะเบียนภาพสำเร็จ",
        "code": code,
        "sha256": digest,
        "mse": mse,
        "psnr_db": psnr,
        "download_url": f"/download/{code}",
        "note": "บันทึกทะเบียนไว้ในฐานข้อมูลแล้ว โปรดเก็บรหัสทะเบียนไว้สำหรับตรวจสอบ"
    }


@app.get("/download/{code}")
def download_protected_image(code: str):
    with SessionLocal() as db:
        record = db.scalar(select(RegistryRecord).where(RegistryRecord.code == code, RegistryRecord.kind == "image"))
        if not record or not record.protected_image:
            raise HTTPException(404, "ไม่พบภาพที่ลงทะเบียน")
        data = record.protected_image
    return StreamingResponse(
        io.BytesIO(data),
        media_type="image/png",
        headers={"Content-Disposition": f'attachment; filename="MathGuard_{code}.png"'}
    )


@app.post("/api/verify/image")
async def verify_image(
    code: str = Form(...),
    file: UploadFile = File(...)
):
    data = await read_upload(file)
    with SessionLocal() as db:
        record = db.scalar(select(RegistryRecord).where(RegistryRecord.code == code.strip(), RegistryRecord.kind == "image"))
        if not record:
            raise HTTPException(404, "ไม่พบรหัสทะเบียนภาพนี้")

        uploaded_hash = sha256_bytes(data)
        hash_match = secrets.compare_digest(uploaded_hash, record.sha256)

        try:
            embedded = extract_lsb(data)
            recovered = json.loads(embedded)
            embedded_ok = isinstance(recovered, dict) and recovered.get("system") == "MathGuard"
            if not embedded_ok:
                recovered = {}
        except Exception:
            embedded_ok = False
            recovered = {}

        return {
            "success": True,
            "hash_match": hash_match,
            "embedded_data_recovered": embedded_ok,
            "registered": {
                "code": record.code,
                "title": record.title,
                "owner": record.owner,
                "issue_date": record.issue_date
            },
            "recovered": recovered if embedded_ok else None,
            "sha256_uploaded": uploaded_hash,
            "sha256_registered": record.sha256,
            "result": "ไฟล์ตรงกับทะเบียน" if hash_match else "ไฟล์ไม่ตรงกับทะเบียน แต่ระบบจะแสดงผลการกู้คืนข้อมูลแยกต่างหาก"
        }


# -----------------------------
# PDF, certificate and student ID registry
# These register file fingerprints; they do not embed data into PDFs.
# -----------------------------
ALLOWED_KINDS = {"pdf": "PDF", "certificate": "เกียรติบัตร", "student": "บัตรนักเรียน"}


@app.post("/api/register/document")
async def register_document(
    kind: str = Form(...),
    title: str = Form(...),
    issue_date: str = Form(""),
    file: UploadFile = File(...)
):
    if kind not in ALLOWED_KINDS:
        raise HTTPException(400, "ประเภทเอกสารไม่ถูกต้อง")
    title = title.strip()
    if not title or len(title) > 180:
        raise HTTPException(400, "กรุณาระบุชื่อเอกสารไม่เกิน 180 ตัวอักษร")

    data = await read_upload(file)
    filename = (file.filename or "").lower()

    if kind == "pdf":
        if not filename.endswith(".pdf") or not data.startswith(b"%PDF-"):
            raise HTTPException(400, "กรุณาอัปโหลดไฟล์ PDF ที่ถูกต้อง")
    elif kind == "certificate":
        if not (filename.endswith(".pdf") or filename.endswith((".png", ".jpg", ".jpeg"))):
            raise HTTPException(400, "เกียรติบัตรต้องเป็น PDF หรือภาพ PNG/JPG")
    elif kind == "student":
        if not filename.endswith((".png", ".jpg", ".jpeg")):
            raise HTTPException(400, "บัตรนักเรียนตัวอย่างต้องเป็นภาพ PNG/JPG")

    digest = sha256_bytes(data)
    prefix = {"pdf": "PDF", "certificate": "CER", "student": "STU"}[kind]
    code = make_code(prefix)

    with SessionLocal() as db:
        db.add(RegistryRecord(
            code=code, kind=kind, title=title,
            owner=None, issue_date=issue_date.strip() or None,
            sha256=digest, protected_image=None
        ))
        db.commit()

    return {
        "success": True,
        "code": code,
        "sha256": digest,
        "message": f"ลงทะเบียน{ALLOWED_KINDS[kind]}สำเร็จ",
        "note": "ระบบเก็บเฉพาะค่าแฮชและข้อมูลทะเบียน ไม่เก็บไฟล์ต้นฉบับ"
    }


@app.post("/api/verify/document")
async def verify_document(
    code: str = Form(...),
    file: UploadFile = File(...)
):
    data = await read_upload(file)
    uploaded_hash = sha256_bytes(data)

    with SessionLocal() as db:
        record = db.scalar(select(RegistryRecord).where(RegistryRecord.code == code.strip()))
        if not record or record.kind == "image":
            raise HTTPException(404, "ไม่พบทะเบียนเอกสารนี้")

        match = secrets.compare_digest(uploaded_hash, record.sha256)

        return {
            "success": True,
            "match": match,
            "code": record.code,
            "kind": ALLOWED_KINDS.get(record.kind, record.kind),
            "title": record.title,
            "issue_date": record.issue_date,
            "sha256_uploaded": uploaded_hash,
            "sha256_registered": record.sha256,
            "result": "ไฟล์ตรงกับทะเบียน" if match else "ไฟล์ไม่ตรงกับทะเบียน"
        }
