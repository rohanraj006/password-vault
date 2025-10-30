import os
import bcrypt
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Body, Depends
from fastapi.responses import FileResponse, HTMLResponse
from pymongo import MongoClient
from pydantic import BaseModel, EmailStr, Field
from typing import List, Optional

from encryption import derive_key, encrypt, decrypt

load_dotenv()

MONGO_DETAILS = os.getenv("MONGODB_URL")
if not MONGO_DETAILS:
    raise ValueError("MONGO_DETAILS not set in .env file")

app = FastAPI(title="Password Vault")

client = MongoClient(MONGO_DETAILS)
db = client.password_vault_db
users_collection = db.users
vault_collection = db.vault

users_collection.create_index("username", unique=True)



def verify_password(plain_password, hashed_password):
    try:
        # We must truncate the *exact same way* we will when hashing
        password_bytes = plain_password.encode('utf-8')
        if len(password_bytes) > 72:
            password_bytes = password_bytes[:72]

        # bcrypt.checkpw expects both arguments to be bytes
        hashed_password_bytes = hashed_password.encode('utf-8')

        return bcrypt.checkpw(password_bytes, hashed_password_bytes)
    except Exception:
        # Catches invalid hash formats, etc.
        return False

def get_password_hash(password):
    # bcrypt has a 72-byte limit. We must truncate.
    password_bytes = password.encode('utf-8')
    if len(password_bytes) > 72:
        password_bytes = password_bytes[:72]

    # bcrypt.gensalt() creates a random salt for us
    salt = bcrypt.gensalt()

    # bcrypt.hashpw hashes the password and *embeds the salt* in the hash
    hashed = bcrypt.hashpw(password_bytes, salt)

    # Return the hash as a storable string
    return hashed.decode('utf-8')

class UserCreate(BaseModel):
    username: EmailStr
    master_password: str

class AuthRequest(BaseModel):
    username: EmailStr
    master_password: str

class PasswordItemCreate(AuthRequest):
    service: str
    service_username: str
    password_to_save: str

class PasswordItemResponse(BaseModel):
    service: str
    service_username: str
    decrypted_password: str

def authenticate_and_get_key(auth: AuthRequest) -> bytes:
    user = users_collection.find_one({"username": auth.username})
    
    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    
    if not verify_password(auth.master_password, user["hashed_master_password"]):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    
    salt = user["salt"]
    encryption_key = derive_key(auth.master_password, salt)
    return encryption_key

@app.post("/register", status_code=201)
async def register_user(user: UserCreate):
    existing_user = users_collection.find_one({"username": user.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already registered")
    
    hashed_password = get_password_hash(user.master_password)
    
    salt = os.urandom(16)
    
    users_collection.insert_one({
        "username": user.username,
        "hashed_master_password": hashed_password,
        "salt": salt
    })
    
    return {"message": "User registered successfully"}

@app.post("/add-password", status_code=201)
async def add_password(item: PasswordItemCreate):
    encryption_key = authenticate_and_get_key(item)
    
    encrypted_password = encrypt(item.password_to_save, encryption_key)
    
    vault_collection.insert_one({
        "owner_username": item.username,
        "service": item.service,
        "service_username": item.service_username,
        "encrypted_password": encrypted_password
    })
    
    return {"message": "Password saved successfully"}

@app.post("/get-passwords", response_model=List[PasswordItemResponse])
async def get_passwords(auth: AuthRequest):
    encryption_key = authenticate_and_get_key(auth)
    
    items = vault_collection.find({"owner_username": auth.username})
    
    decrypted_list = []
    for item in items:
        decrypted_pw = decrypt(item["encrypted_password"], encryption_key)
        
        decrypted_list.append(PasswordItemResponse(
            service=item["service"],
            service_username=item["service_username"],
            decrypted_password=decrypted_pw
        ))
        
    return decrypted_list

@app.get("/", response_class=HTMLResponse)
async def get_frontend():
    try:
        with open("index.html", "r") as f:
            return HTMLResponse(content=f.read())
    except FileNotFoundError:
        return HTMLResponse(content="<h1>Frontend file 'index.html' not found.</h1>", status_code=404)