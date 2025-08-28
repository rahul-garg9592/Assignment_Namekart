# main.py
from datetime import datetime, timedelta, UTC
from typing import Optional, List
from fastapi import FastAPI, Depends, HTTPException, Header, Response
from fastapi.security import OAuth2PasswordRequestForm, OAuth2PasswordBearer
from pydantic import BaseModel, EmailStr, Field
from jose import jwt, JWTError
from passlib.context import CryptContext
from sqlalchemy import (create_engine, Column, Integer, String, DateTime,
                        ForeignKey, Text)
from sqlalchemy.orm import sessionmaker, declarative_base, relationship, Session
from sqlalchemy.exc import IntegrityError

# -------- config --------
SECRET_KEY = "change-me"   # set from env in real apps
ALGO = "HS256"
ACCESS_MIN = 60
DB_URL = "sqlite:///./notes.db"

engine = create_engine(DB_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()
pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2 = OAuth2PasswordBearer(tokenUrl="/auth/login")

# -------- models --------
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(UTC))

class Note(Base):
    __tablename__ = "notes"
    id = Column(Integer, primary_key=True)
    owner_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    title = Column(String, nullable=False)
    content = Column(Text, default="")
    version = Column(Integer, default=1, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(UTC))
    updated_at = Column(DateTime, default=lambda: datetime.now(UTC))
    owner = relationship("User")

Base.metadata.create_all(bind=engine)

# -------- schemas --------
class SignupIn(BaseModel):
    email: EmailStr
    password: str

class UserOut(BaseModel):
    id: int
    email: EmailStr
    created_at: datetime
    class Config: from_attributes = True

class NoteIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    content: Optional[str] = ""

class NotePatch(BaseModel):
    title: Optional[str] = Field(default=None, min_length=1, max_length=200)
    content: Optional[str] = None

class NoteOut(BaseModel):
    id: int
    title: str
    content: str
    owner_id: int
    version: int
    created_at: datetime
    updated_at: datetime
    class Config: from_attributes = True

class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"

# -------- utils --------
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def hash_pw(p: str) -> str: return pwd.hash(p)
def verify_pw(p: str, h: str) -> bool: return pwd.verify(p, h)

def create_token(sub: str) -> str:
    payload = {"sub": sub, "exp": datetime.now(UTC) + timedelta(minutes=ACCESS_MIN)}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGO)

def get_current_user(token: str = Depends(oauth2), db: Session = Depends(get_db)) -> User:
    cred_exc = HTTPException(status_code=401, detail="Invalid credentials",
                             headers={"WWW-Authenticate": "Bearer"})
    try:
        data = jwt.decode(token, SECRET_KEY, algorithms=[ALGO])
        email = data.get("sub")
        if not email: raise cred_exc
    except JWTError:
        raise cred_exc
    user = db.query(User).filter_by(email=email).first()
    if not user: raise cred_exc
    return user

# -------- app --------
app = FastAPI(title="Notes CRUD (FastAPI + JWT)")

# Auth
@app.post("/auth/signup", response_model=UserOut, status_code=201)
def signup(body: SignupIn, db: Session = Depends(get_db)):
    user = User(email=body.email, password_hash=hash_pw(body.password))
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Email already registered")
    db.refresh(user)
    return user

@app.post("/auth/login", response_model=TokenOut)
def login(form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(User).filter_by(email=form.username).first()
    if not user or not verify_pw(form.password, user.password_hash):
        raise HTTPException(401, "Invalid email/password")
    return TokenOut(access_token=create_token(user.email))

# Notes
@app.post("/notes", response_model=NoteOut, status_code=201)
def create_note(body: NoteIn, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    note = Note(owner_id=me.id, title=body.title, content=body.content or "")
    db.add(note); db.commit(); db.refresh(note)
    return note

@app.get("/notes", response_model=List[NoteOut])
def list_notes(limit: int = 20, offset: int = 0,
               me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    limit = min(max(limit, 1), 100)
    offset = max(offset, 0)
    return (db.query(Note)
            .filter_by(owner_id=me.id)
            .order_by(Note.updated_at.desc())
            .limit(limit).offset(offset).all())

@app.get("/notes/{note_id}", response_model=NoteOut)
def get_note(note_id: int,
             me: User = Depends(get_current_user),
             db: Session = Depends(get_db),
             response: Response = None):
    note = db.query(Note).filter_by(id=note_id, owner_id=me.id).first()
    if not note: raise HTTPException(404, "Not found")
    # just return note; FastAPI will handle datetime serialization
    response.headers["ETag"] = f'W/"{note.version}"'
    return note

@app.patch("/notes/{note_id}", response_model=NoteOut)
def update_note(
    note_id: int,
    body: NotePatch,
    if_match: Optional[str] = Header(None, convert_underscores=False, alias="If-Match"),
    me: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    note = db.query(Note).filter_by(id=note_id, owner_id=me.id).first()
    if not note: raise HTTPException(404, "Not found")

    # optimistic locking via ETag/If-Match
    expected = None
    if if_match and if_match.startswith('W/"') and if_match.endswith('"'):
        expected = int(if_match[3:-1])
    if expected is None or expected != note.version:
        raise HTTPException(status_code=409, detail="Version conflict")

    if body.title is not None: note.title = body.title
    if body.content is not None: note.content = body.content
    note.version += 1
    note.updated_at = datetime.now(UTC)
    db.add(note); db.commit(); db.refresh(note)
    return note

@app.delete("/notes/{note_id}")
def delete_note(note_id: int, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    note = db.query(Note).filter_by(id=note_id, owner_id=me.id).first()
    if note:
        db.delete(note); db.commit()
    # idempotent delete: ok even if already gone
    return {"ok": True}
